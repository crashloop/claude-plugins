"""Storage parsers: mounts, file systems, disks and SMART, RAID, LVM, swap, folder sizes.

Sizes are bytes: `df -k`, /proc/mdstat, /proc/swaps, meminfo and `deep.du` print KB.
"""
import json
import re

from facts import ParseError, parts
from parsers import parser

KB = 1024
OCTAL = re.compile(r'\\([0-7]{3})')
MD_NAME = re.compile(r'(?<![a-z0-9])(md\d+)(?![0-9])')
MD_LINE = re.compile(r'^(md\d+) : (\S+)(?: \(([^)]*)\))?((?: \S+)*)$')
MD_DEVICE = re.compile(r'^(.+)\[\d+\]((?:\([A-Z]\))*)$')
MD_BLOCKS = re.compile(r'^\s+(\d+) blocks.*\[(\d+)/(\d+)\] \[[U_]+\]')
MD_SYNC = re.compile(r'\b(resync|recovery|reshape|check|repair)\s*=\s*([\d.]+)%')
MD_SYNC_STATUS = re.compile(r'\b(resync|recovery|reshape|check|repair)=([A-Z]+)')
MD_FLAGS = {'F': 'faulty', 'S': 'spare', 'W': 'write-mostly', 'R': 'replacement'}
DETAIL_INTS = {'Raid Devices': 'raid_devices', 'Active Devices': 'active_devices',
               'Working Devices': 'working_devices', 'Failed Devices': 'failed_devices',
               'Spare Devices': 'spare_devices'}
SMART_ATTRS = {5: 'reallocated', 9: 'power_on_hours', 197: 'pending', 198: 'uncorrectable',
               194: 'temp194', 190: 'temp190'}
LEADING_INT = re.compile(r'^(\d+)')


def _numbered(part):
    """(1-based section line, text) of each line of a part."""
    return [(part.line + i, text) for i, text in enumerate(part.lines, 1)]


def _unescape(text):
    """Decodes the `\\040`-style octal escapes of /proc/mounts and /proc/swaps."""
    return OCTAL.sub(lambda m: chr(int(m[1], 8)), text)


def _int_or_none(text, line):
    if text == '-':
        return None
    if not text.isdigit():
        raise ParseError(line, 'number expected')
    return int(text)


def _kb(text, line):
    """A KB count as bytes; anything but digits raises."""
    if not text.isdigit():
        raise ParseError(line, 'KB count expected')
    return int(text) * KB


def _findmnt(nodes, out):
    for node in nodes:
        out.append((node['target'], node['source'], node['fstype'], node['options']))
        _findmnt(node.get('children') or [], out)


def _mount_rows(part):
    """(target, source, fstype, options) of each mount, in printed order."""
    body = '\n'.join(part.lines)
    if body.lstrip().startswith('{'):
        try:
            doc = json.loads(body)
            out = []
            _findmnt(doc['filesystems'], out)
            return out
        except (ValueError, KeyError, TypeError):
            raise ParseError(part.line, 'findmnt JSON not readable') from None
    out = []
    for line, text in _numbered(part):
        fields = text.split()
        if not fields:
            continue
        if len(fields) < 4:
            raise ParseError(line, 'mounts row too short')
        out.append(tuple(_unescape(f) for f in (fields[1], fields[0], fields[2], fields[3])))
    return out


def _df_rows(part, width):
    """{mount point: fields} of `df -P` rows; the mount point is the last field."""
    rows = {}
    for line, text in _numbered(part)[1:]:
        if not text.strip():
            continue
        fields = text.split(None, width - 1)
        if len(fields) != width:
            raise ParseError(line, 'df row has too few columns')
        rows[fields[-1]] = (line, fields)
    return rows


@parser('base.mounts')
def mounts(section, ctx):
    """`mount:S//<path>` per mount; `filesystem:S//<path>` per df space row."""
    found = {p.title: p for p in parts(section.text)}
    if 'mounts' not in found:
        return
    rows, printed = {}, _mount_rows(found['mounts'])
    for target, source, fstype, options in printed:
        if not target.startswith('/'):
            raise ParseError(found['mounts'].line, 'mount point is not absolute')
        rows[target] = {'source': source, 'fstype': fstype, 'options': options}
    if len(rows) < len(printed):
        ctx.note('stacked mounts: the last one kept')
    for target, row in rows.items():
        ctx.add('mount', (target,), row)
    if 'space' not in found:
        return
    inodes = _df_rows(found['inodes'], 6) if 'inodes' in found else {}
    for path, (line, f) in _df_rows(found['space'], 7).items():
        size, used, avail = (_int_or_none(v, line) for v in f[2:5])
        ino = inodes.get(path)
        ino_total = _int_or_none(ino[1][1], ino[0]) if ino else None
        ino_used = _int_or_none(ino[1][2], ino[0]) if ino else None
        ctx.add('filesystem', (path,), {
            'source': f[0], 'fstype': f[1],
            'size': size and size * KB, 'used': used and used * KB,
            'avail': avail and avail * KB, 'inodes': ino_total, 'inodes_used': ino_used})


def _lsblk_int(value):
    return None if value is None else int(value)


def _lsblk_bool(value):
    if value is None or isinstance(value, bool):
        return value
    return str(value) == '1'


def _children(node, out):
    for child in node.get('children') or []:
        out.append({'name': child['name'], 'type': child.get('type'),
                    'size': _lsblk_int(child.get('size')), 'fstype': child.get('fstype'),
                    'mountpoint': child.get('mountpoint'), 'parent': node['name']})
        _children(child, out)
    return out


@parser('base.blockdev')
def blockdev(section, ctx):
    """`disk:H/<name>` per whole disk of `lsblk -J -b`, its tree flattened as children."""
    text = section.text.decode('utf-8', errors='replace')
    if not text.lstrip().startswith('{'):
        ctx.note('lsblk without JSON not parsed')
        return
    try:
        devices = json.loads(text)['blockdevices']
        for dev in devices:
            if dev.get('type') != 'disk':
                continue
            ctx.merge('disk', (dev['name'],), {
                'size': _lsblk_int(dev.get('size')), 'model': dev.get('model'),
                'serial': dev.get('serial'), 'rotational': _lsblk_bool(dev.get('rota')),
                'children': _children(dev, [])})
    except (ValueError, KeyError, TypeError):
        raise ParseError(None, 'lsblk JSON not readable') from None


def _health(word):
    word = word.strip().rstrip('!')
    if word in ('PASSED', 'OK'):
        return 'passed'
    if word.startswith('FAILED'):
        return 'failed'
    return word.lower()


def _colon_int(text):
    """The integer after `Key:` (`12,345`, `36 Celsius`), or None."""
    m = LEADING_INT.match(text.split(':', 1)[1].strip().replace(',', ''))
    return int(m[1]) if m else None


def _self_test(lines, i):
    """Status column of the first row under the self-test header at `lines[i]`."""
    head = lines[i]
    start = head.index('Status')
    nxt = re.search(r'\S', head[start + len('Status'):])
    end = start + len('Status') + nxt.start() if nxt else None
    for row in lines[i + 1:]:
        if row.strip():
            return row[start:end].strip() or None
    return None


def _smart(lines):
    """The `smart` dict of one disk's smartctl output."""
    if any('Device is in STANDBY mode' in t for t in lines):
        return {'state': 'standby'}
    smart, attrs, nvme = {}, {}, False
    for i, text in enumerate(lines):
        if text.startswith(('SMART overall-health self-assessment test result:',
                            'SMART Health Status:')):
            smart['health'] = _health(text.split(':', 1)[1])
        elif text.startswith('SMART/Health Information (NVMe'):
            nvme = True
        elif re.match(r'^\s*\d+ \S+\s+0x[0-9a-f]{4}\s', text):
            fields = text.split()
            if int(fields[0]) in SMART_ATTRS and len(fields) >= 10:
                m = LEADING_INT.match(fields[9])
                attrs[SMART_ATTRS[int(fields[0])]] = int(m[1]) if m else None
        elif text.startswith('Temperature:'):
            smart['temperature'] = _colon_int(text)
        elif text.startswith('Power On Hours:'):
            smart['power_on_hours'] = _colon_int(text)
        elif text.startswith('Media and Data Integrity Errors:'):
            smart['media_errors'] = _colon_int(text)
        elif text.startswith('Error Information Log Entries:'):
            smart['errors'] = _colon_int(text)
        elif text.startswith('ATA Error Count:'):
            smart['errors'] = _colon_int(text)
        elif text.strip() == 'No Errors Logged' and not nvme:
            smart['errors'] = 0
        elif text.startswith('Num ') and 'Status' in text:
            smart['self_test'] = _self_test(lines, i)
    if 'health' not in smart:
        return {'state': 'unavailable'}
    out = {'state': 'read', 'health': smart['health']}
    if nvme:
        out.update({'power_on_hours': smart.get('power_on_hours'), 'reallocated': None,
                    'pending': None, 'uncorrectable': None,
                    'temperature': smart.get('temperature'), 'errors': smart.get('errors'),
                    'media_errors': smart.get('media_errors')})
    else:
        temp = attrs.get('temp194', attrs.get('temp190'))
        out.update({k: attrs.get(k) for k in ('power_on_hours', 'reallocated', 'pending',
                                              'uncorrectable')})
        out.update({'temperature': temp, 'errors': smart.get('errors')})
    out['self_test'] = smart.get('self_test')
    return out


@parser('storage.smart')
def smart(section, ctx):
    """Merges `smart` into `disk:H/<name>` per `## <disk>` part."""
    for part in parts(section.text):
        if not part.title or ' ' in part.title:
            continue
        value = _smart(part.lines)
        if value['state'] == 'standby':
            ctx.note('disk in standby: SMART not read')
        ctx.merge('disk', (part.title,), {'smart': value})


def _md_device(token, line):
    m = MD_DEVICE.match(token)
    if not m:
        raise ParseError(line, 'mdstat device not readable')
    flags = re.findall(r'\(([A-Z])\)', m[2])
    state = next((MD_FLAGS[f] for f in flags if f in MD_FLAGS), 'active')
    return {'name': m[1], 'state': state}


@parser('storage.mdstat')
def mdstat(section, ctx):
    """`array:H/<mdN>` level, state, size, devices, degraded and sync from /proc/mdstat."""
    arrays, current = {}, None
    for line, text in enumerate(section.text.decode('utf-8', errors='replace').split('\n'), 1):
        m = MD_LINE.match(text)
        if m:
            tokens = m[4].split()
            level = tokens.pop(0) if tokens and '[' not in tokens[0] else None
            current = arrays[m[1]] = {
                'level': level, 'state': m[2], 'size': None,
                'devices': [_md_device(t, line) for t in tokens],
                'degraded': False, 'sync': None}
            continue
        if current is None or not text.startswith(' '):
            current = None
            continue
        blocks = MD_BLOCKS.match(text)
        sync, status = MD_SYNC.search(text), MD_SYNC_STATUS.search(text)
        if blocks:
            current['size'] = int(blocks[1]) * KB
            current['degraded'] = int(blocks[3]) < int(blocks[2])
        elif sync:
            current['sync'] = {'action': sync[1], 'percent': float(sync[2])}
        elif status:
            current['sync'] = {'action': status[1], 'status': status[2]}
    for name, data in arrays.items():
        ctx.merge('array', (name,), data)


def _detail(part):
    """The `detail` dict of one `mdadm --detail` output."""
    out, members, in_table = {'state': None, 'uuid': None}, [], False
    for line, text in _numbered(part):
        if in_table:
            fields = text.split()
            if not fields:
                continue
            if len(fields) < 5:
                raise ParseError(line, 'mdadm member row too short')
            device = fields[-1] if fields[-1].startswith('/') else None
            words = fields[4:-1] if device else fields[4:]
            members.append({'number': _int_or_none(fields[0], line),
                            'raid_device': _int_or_none(fields[3], line),
                            'state': ' '.join(words), 'device': device})
        elif text.split()[:2] == ['Number', 'Major']:
            in_table = True
        elif ' : ' in text:
            key, value = (s.strip() for s in text.split(' : ', 1))
            if key == 'State':
                out['state'] = value
            elif key == 'UUID':
                out['uuid'] = value
            elif key in DETAIL_INTS:
                out[DETAIL_INTS[key]] = _int_or_none(value, line)
    out['members'] = members
    return out


@parser('storage.md_detail')
def md_detail(section, ctx):
    """`array:H/<mdN>` detail and kernel_lines; other kernel lines to a check fact."""
    found = parts(section.text)
    details = {}
    for part in found:
        words = part.title.split()
        if len(words) == 2 and words[0] == 'detail':
            detail = _detail(part)
            # An mdadm error (no State, no members) is no array detail.
            if detail['state'] is not None or detail['members']:
                details[words[1]] = detail
    lines = {name: [] for name in details}
    items = None
    for part in found:
        if part.title != 'kernel':
            continue
        items = []
        for text in part.lines:
            names = [n for n in dict.fromkeys(MD_NAME.findall(text)) if n in details]
            for name in names:
                lines[name].append(text)
            if not names:
                items.append({'part': 'kernel', 'text': text})
    for name, detail in details.items():
        ctx.merge('array', (name,), {'detail': detail, 'kernel_lines': lines[name]})
    if items is not None:
        ctx.add('check', ('storage.md_detail',), {'items': items, 'count': len(items)})


def _lvm_rows(part, name):
    """Rows of one lvm report part after its header; warnings are skipped."""
    rows, header = [], False
    for line, text in _numbered(part):
        fields = text.split()
        if not fields or fields[0].startswith('WARNING'):
            continue
        if not header:
            header = fields[0] == name
            continue
        rows.append((line, fields))
    return rows


def _lvm_size(text, line):
    try:
        return int(float(text))
    except ValueError:
        raise ParseError(line, 'lvm size not a number') from None


@parser('storage.lvm')
def lvm(section, ctx):
    """`lvm:H/<vg>` size, free, pvs and lvs from pvs, vgs and lvs in bytes."""
    found = {p.title: p for p in parts(section.text)}
    groups = {}
    if 'volume groups' in found:
        for line, f in _lvm_rows(found['volume groups'], 'VG'):
            if len(f) < 7:
                raise ParseError(line, 'vgs row too short')
            groups[f[0]] = {'size': _lvm_size(f[5], line), 'free': _lvm_size(f[6], line),
                            'pvs': [], 'lvs': []}
    if 'physical volumes' in found:
        for line, f in _lvm_rows(found['physical volumes'], 'PV'):
            if len(f) == 5:
                ctx.note('physical volume in no volume group')
                continue
            if len(f) < 6:
                raise ParseError(line, 'pvs row too short')
            pv = {'name': f[0], 'size': _lvm_size(f[4], line), 'free': _lvm_size(f[5], line)}
            groups.setdefault(f[1], {'size': None, 'free': None, 'pvs': [], 'lvs': []})
            groups[f[1]]['pvs'].append(pv)
    if 'logical volumes' in found:
        for line, f in _lvm_rows(found['logical volumes'], 'LV'):
            if len(f) < 4:
                raise ParseError(line, 'lvs row too short')
            groups.setdefault(f[1], {'size': None, 'free': None, 'pvs': [], 'lvs': []})
            groups[f[1]]['lvs'].append(
                {'name': f[0], 'size': _lvm_size(f[3], line), 'attr': f[2]})
    for vg, data in groups.items():
        ctx.add('lvm', (vg,), data)


@parser('storage.swap')
def swap(section, ctx):
    """`metric:S/swap` and `host.swap_bytes` from /proc/swaps, meminfo and fstab."""
    found = {p.title: p for p in parts(section.text)}
    devices, meminfo, fstab = [], {}, []
    if 'swaps' in found:
        for line, text in _numbered(found['swaps'])[1:]:
            f = text.split()
            if not f:
                continue
            if len(f) < 4:
                raise ParseError(line, 'swaps row too short')
            devices.append({'name': _unescape(f[0]), 'size': _kb(f[2], line),
                            'used': _kb(f[3], line)})
    if 'meminfo' in found:
        for line, text in _numbered(found['meminfo']):
            f = text.replace(':', ' ').split()
            if len(f) >= 2:
                meminfo[f[0]] = _kb(f[1], line)
    if 'fstab' in found:
        fstab = [_unescape(t.split()[0]) for t in found['fstab'].lines if t.split()]
    total = meminfo.get('SwapTotal', sum(d['size'] for d in devices))
    free = meminfo.get('SwapFree', total - sum(d['used'] for d in devices))
    ctx.add('metric', ('swap',), {'name': 'swap', 'values': {
        'total_bytes': total, 'free_bytes': free, 'devices': devices, 'fstab': fstab}})
    ctx.merge('host', (), {'swap_bytes': total})


@parser('deep.du')
def du(section, ctx):
    """`dir_size:S//<path>` per row; when two starts give one path, the deeper start wins."""
    sizes = {}
    for part in parts(section.text):
        words = part.title.split(' ')
        if words[0] != 'start' or len(words) != 2 or not words[1].startswith('/'):
            continue
        start = words[1].rstrip('/') or '/'
        for line, text in _numbered(part):
            if not text:
                continue
            kb, sep, rel = text.partition('\t')
            if not sep or not kb.isdigit() or not rel:
                raise ParseError(line, 'du row is not KB, tab, path')
            path = start if rel == '.' else f'{start.rstrip("/")}/{rel}'
            depth = len(start)
            if path not in sizes or sizes[path][0] < depth:
                sizes[path] = (depth, int(kb) * KB)
    for path, (_, size) in sizes.items():
        ctx.add('dir_size', (path,), {'bytes': size})
