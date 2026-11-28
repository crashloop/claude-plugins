"""Deep parsers: file inventory, setuid and capability files, package verify, web and rsync
traffic, web roots and a vmstat sample. `deep.du` is parsed in `parsers/storage.py`."""
import heapq
import io
import re

from facts import ParseError, parts
from parsers import parser

FILELIST_HEADER = (b'type\tperm\tmode\tuid\tgid\tsize\tinode\tnlink\tbirth\tmodify\tchange'
                   b'\taccess\tpath\tlink_target')
TRAILER = re.compile(rb'^# END entries=(\d+) errors=(\d+)$')
KEEP = 200
LS_ROW = re.compile(r'^(\S+)\s+\d+\s+(\d+)\s+(\d+)\s+(\d+)\s+\S+\s+\S+\s+\S+\s(.+)$')
PKG_VERIFY = re.compile(r'^(\S+)\s+(?:(c)\s+)?(/.*)$')
DAY = re.compile(r'^\d{4}-\d\d-\d\d$')
HOUR = re.compile(r'^\d{4}-\d\d-\d\d \d\d$')
SHA_ROW = re.compile(r'^(\\?)([0-9a-f]{64}) [ *](.+)$')
PHP_COUNT = re.compile(r'^(php files|php changed in 30 days|php in upload, cache and temp '
                       r'folders) (\d+)$')
PHP_KEYS = {'php files': ('php_files', None),
            'php changed in 30 days': ('php_recent', 'php_recent_paths'),
            'php in upload, cache and temp folders': ('php_in_upload', 'php_in_upload_paths')}


def _rows(part):
    """(line number, text) of each line of a part."""
    return [(part.line + 1 + i, text) for i, text in enumerate(part.lines)]


def _int(text, number):
    if not text.isdigit():
        raise ParseError(number, 'expected a number')
    return int(text)


def _read_part(title, word):
    """The path of a `## <word> <path>` header with nothing after it, else None."""
    head, _, rest = title.partition(' ')
    if head != word or not rest.startswith('/') or ' ' in rest:
        return None
    return rest


# deep.filelist


def _folder(path):
    """The top two levels of a file's folder: `/a/b/c/f` -> `/a/b`, `/f` -> `/`."""
    segs = path.split(b'/', 3)
    if len(segs) == 4:
        return b'/' + segs[1] + b'/' + segs[2]
    return b'/' + segs[1] if len(segs) == 3 else b'/'


def _file_entry(item):
    size, modify, path, uid = item
    return {'path': path.decode('utf-8', errors='replace'), 'size': size,
            'modify': modify[:19].decode('ascii', errors='replace') + 'Z', 'uid': uid}


@parser('deep.filelist')
def filelist(section, ctx):
    """`file_summary:S`: totals, `by_folder`, 200 largest and newest regular files.

    Reads the rows one by one and keeps only aggregates (facts-contract decision 8).
    """
    text = section.text
    start, number, header = 0, 0, False
    while start < len(text) and not header:
        end = text.find(b'\n', start)
        end = len(text) if end < 0 else end
        line, start, number = text[start:end], end + 1, number + 1
        if line.startswith(b'## '):
            continue
        if line != FILELIST_HEADER:
            raise ParseError(number, 'filelist: unexpected header')
        header = True
    if not header:
        return
    types, folders, largest, newest = {}, {}, [], []
    files = size_sum = rows = 0
    trailer, pending = None, None
    # Hot loop: bytes only, aggregates in dicts, two bounded heaps; decode the kept rows.
    stream = io.BytesIO(text)  # shares the bytes: no copy, no list of rows
    stream.seek(start)
    for line in stream:
        number += 1
        line = line[:-1] if line[-1:] == b'\n' else line
        if not line:
            continue
        if pending is not None:
            raise ParseError(pending, 'filelist: bad row')
        if trailer is not None:
            raise ParseError(number, 'filelist: row after the trailer')
        if line[0] == 35:  # '#'
            m = TRAILER.match(line)
            if m is None:
                raise ParseError(number, 'filelist: bad trailer')
            trailer = (int(m[1]), int(m[2]))
            continue
        f = line.split(b'\t')
        if not 13 <= len(f) <= 14 or not f[5].isdigit():
            pending = number
            continue
        rows += 1
        kind = f[0]
        types[kind] = types.get(kind, 0) + 1
        if kind != b'f':
            continue
        size, modify, path = int(f[5]), f[9], f[12]
        files += 1
        size_sum += size
        folder = _folder(path)
        acc = folders.get(folder)
        if acc is None:
            folders[folder] = [1, size]
        else:
            acc[0] += 1
            acc[1] += size
        if len(largest) < KEEP:
            heapq.heappush(largest, (size, rows, (size, modify, path, f[3])))
        elif size > largest[0][0]:
            heapq.heapreplace(largest, (size, rows, (size, modify, path, f[3])))
        if len(newest) < KEEP:
            heapq.heappush(newest, (modify, rows, (size, modify, path, f[3])))
        elif modify > newest[0][0]:
            heapq.heapreplace(newest, (modify, rows, (size, modify, path, f[3])))
    if trailer is None:
        ctx.note('no END trailer: the list was cut')
    elif pending is not None:
        raise ParseError(pending, 'filelist: bad row')

    def entries(heap):
        out = []
        for _, _, (size, modify, path, uid) in sorted(heap, reverse=True):
            out.append(_file_entry((size, modify, path, int(uid) if uid.isdigit() else None)))
        return out

    ctx.add('file_summary', (), {
        'files': files, 'bytes': size_sum, 'rows': rows,
        'entries': trailer[0] if trailer else None, 'errors': trailer[1] if trailer else None,
        'types': {k.decode('ascii', errors='replace'): n for k, n in sorted(types.items())},
        'by_folder': {k.decode('utf-8', errors='replace'): {'files': v[0], 'bytes': v[1]}
                      for k, v in sorted(folders.items())},
        'largest': entries(largest), 'newest': entries(newest)})


# deep.suid, deep.caps, deep.pkg_verify


def _add_check(ctx, items, **extra):
    ctx.add('check', (ctx.probe,), {'items': items, 'count': len(items), **extra})


@parser('deep.suid')
def suid(section, ctx):
    """`check:S/deep.suid`: owner package, mode, uid, gid, size and path per file."""
    items, pruned = [], None
    for part in parts(section.text):
        if part.title.startswith('pruned '):
            pruned = part.title[len('pruned '):].rsplit(' (daemon.json ', 1)[0].split()
        for number, text in _rows(part):
            owner, tab, listing = text.partition('\t')
            m = LS_ROW.match(listing)
            if not tab or m is None:
                raise ParseError(number, 'suid: unexpected row')
            items.append({'part': part.title, 'text': text, 'owner': owner, 'perm': m[1],
                          'uid': int(m[2]), 'gid': int(m[3]), 'size': int(m[4]),
                          'path': m[5]})
    extra = {'pruned': pruned} if pruned is not None else {}
    _add_check(ctx, items, **extra)


@parser('deep.caps')
def caps(section, ctx):
    """`check:S/deep.caps`: path and capability text per file (both getcap forms)."""
    items = []
    for part in parts(section.text):
        for number, text in _rows(part):
            if ' = ' in text:
                path, _, value = text.rpartition(' = ')
            else:
                path, _, value = text.rpartition(' ')
            if not path.startswith('/') or not value:
                raise ParseError(number, 'caps: unexpected row')
            items.append({'part': part.title, 'text': text, 'path': path, 'caps': value})
    _add_check(ctx, items)


@parser('deep.pkg_verify')
def pkg_verify(section, ctx):
    """`check:S/deep.pkg_verify`: dpkg verify flags, conffile and path per file."""
    items = []
    for part in parts(section.text):
        for number, text in _rows(part):
            m = PKG_VERIFY.match(text)
            if m is None:
                raise ParseError(number, 'pkg_verify: unexpected row')
            items.append({'part': part.title, 'text': text, 'flags': m[1],
                          'conffile': m[2] == 'c', 'path': m[3]})
    _add_check(ctx, items)


# deep.web_traffic, deep.rsync_traffic


def _count_rows(part, name, hour_fields):
    """Parses `total`, `unparsed`, `withheld`, `day`, `hour`, `status`, `segment` rows.

    `hour_fields` is the count name of day and hour rows (`requests` or `transfers`).
    """
    out = {hour_fields: 0, 'bytes': 0, 'unparsed': 0, 'by_day': {}, 'by_hour': {}}
    for number, text in _rows(part):
        f = text.split(' ')
        word = f[0]
        if word in ('unparsed', 'withheld') and len(f) == 2:
            out[word] = _int(f[1], number)
        elif word == 'total' and len(f) == 3:
            out[hour_fields], out['bytes'] = _int(f[1], number), _int(f[2], number)
        elif word == 'day' and len(f) in (4, 5) and DAY.match(f[1]):
            out['by_day'][f[1]] = {hour_fields: _int(f[2], number),
                                   'bytes': _int(f[3], number)}
            if len(f) == 5:
                out.setdefault('clients_by_day', {})[f[1]] = _int(f[4], number)
        elif word == 'hour' and len(f) == 5 and HOUR.match(f'{f[1]} {f[2]}'):
            out['by_hour'][f'{f[1]} {f[2]}'] = {hour_fields: _int(f[3], number),
                                                'bytes': _int(f[4], number)}
        elif word == 'status' and len(f) == 3:
            out.setdefault('status', {})[f[1]] = _int(f[2], number)
        elif word == 'segment' and len(f) >= 5:
            out.setdefault('segments', []).append((_int(f[1], number), {
                'segment': ' '.join(f[4:]), 'requests': _int(f[2], number),
                'bytes': _int(f[3], number)}))
        else:
            raise ParseError(number, f'{name}: unexpected row')
    if 'segments' in out:
        out['segments'] = [s for _, s in sorted(out['segments'], key=lambda r: r[0])]
    return out


@parser('deep.web_traffic')
def web_traffic(section, ctx):
    """The `traffic` of `log_summary:S//<path>`, kind `web`, per access log read."""
    for part in parts(section.text):
        path = _read_part(part.title, 'log')
        if path is None:
            continue
        traffic = {'withheld': 0, 'clients_by_day': {}, 'status': {}, 'segments': [],
                   **_count_rows(part, 'web_traffic', 'requests')}
        ctx.merge('log_summary', (path,), {'kind': 'web', 'traffic': traffic})


@parser('deep.rsync_traffic')
def rsync_traffic(section, ctx):
    """`metric:S/rsync`: transfers and bytes sent in total, by day and by hour."""
    logs, total = [], {'transfers': 0, 'bytes': 0, 'unparsed': 0, 'by_day': {}, 'by_hour': {}}
    for part in parts(section.text):
        path = _read_part(part.title, 'log')
        if path is None:
            continue
        logs.append(path)
        got = _count_rows(part, 'rsync_traffic', 'transfers')
        for key in ('transfers', 'bytes', 'unparsed'):
            total[key] += got[key]
        for key in ('by_day', 'by_hour'):
            for when, row in got[key].items():
                acc = total[key].setdefault(when, {'transfers': 0, 'bytes': 0})
                acc['transfers'] += row['transfers']
                acc['bytes'] += row['bytes']
    if logs:
        ctx.add('metric', ('rsync',), {'name': 'rsync', 'values': {'logs': logs, **total}})


# deep.web_php, deep.web_hash


@parser('deep.web_php')
def web_php(section, ctx):
    """`webroot:S//<root>`: PHP file counts and the listed paths, per web root read."""
    for part in parts(section.text):
        root = _read_part(part.title, 'root')
        if root is None:
            continue
        data, paths = {}, None
        for number, text in _rows(part):
            m = PHP_COUNT.match(text)
            if m:
                count_key, paths_key = PHP_KEYS[m[1]]
                data[count_key] = int(m[2])
                paths = data.setdefault(paths_key, []) if paths_key else None
            elif text.startswith('/') and paths is not None:
                paths.append(text)
            else:
                raise ParseError(number, 'web_php: unexpected row')
        ctx.merge('webroot', (root,), data)


@parser('deep.web_hash')
def web_hash(section, ctx):
    """The `hashes` {path: sha256} of `webroot:S//<root>`, per web root read."""
    for part in parts(section.text):
        root = _read_part(part.title, 'root')
        if root is None:
            continue
        hashes = {}
        for number, text in _rows(part):
            m = SHA_ROW.match(text)
            if m is None:
                raise ParseError(number, 'web_hash: unexpected row')
            path = m[3]
            if m[1]:  # sha256sum escapes a name holding a backslash or a newline
                path = re.sub(r'\\(.)', lambda c: '\n' if c[1] == 'n' else c[1], path)
            hashes[path] = m[2]
        ctx.merge('webroot', (root,), {'hashes': hashes})


# deep.cpu_sample


@parser('deep.cpu_sample')
def cpu_sample(section, ctx):
    """`metric:S/vmstat`: column names, the since-boot row and the interval samples."""
    columns, samples = None, []
    for part in parts(section.text):
        for number, text in _rows(part):
            f = text.split()
            if not f or (columns is None and f[0] == 'procs'):
                continue
            if columns is None:
                if f[0] != 'r':
                    raise ParseError(number, 'cpu_sample: no column header')
                columns = f
                continue
            if len(f) != len(columns):
                raise ParseError(number, 'cpu_sample: row and header differ')
            samples.append({c: _int(v, number) for c, v in zip(columns, f)})
    if columns is None or not samples:
        return
    ctx.add('metric', ('vmstat',), {'name': 'vmstat', 'values': {
        'columns': columns, 'since_boot': samples[0], 'samples': samples[1:]}})
