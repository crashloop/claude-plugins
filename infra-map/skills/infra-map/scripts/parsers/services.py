"""Parsers of the service probes: nginx, web logs, TLS files, PHP, MySQL, PostgreSQL,
Redis, RabbitMQ, OpenVPN and the rsync daemon (`svc.supervisor` belongs to the job
parsers).
"""
import hashlib
import json
import posixpath
import re
import shlex
from datetime import datetime, timedelta, timezone

from facts import MONTHS, NOTE, ParseError, parts
from parsers import nginxconf, parser

MODE = re.compile(r'^[-dlbcps]([-r][-w][-xsS])([-r][-w][-xsS])([-r][-w][-xtT])[.+@]?$')
X509_DATE = re.compile(r'^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) (\d{4})(?: GMT)?$')
ACCESS_TIME = re.compile(r'^(\d{1,2})/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) [-+]\d{4}$')
ERROR_TIME = re.compile(r'^(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)$')
ISO_TIME = re.compile(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$')
OFFSET = re.compile(r'^([-+])(\d\d)(\d\d)$')
# A tool's own stderr line (`xargs: zcat: terminated by signal 13`) the stream mixed in.
TOOL_MESSAGE = re.compile(r'^[a-z][\w.-]*: ')
PHP_STARTUP = re.compile(r'^(PHP Warning|PHP Notice|Warning:)')
VPN_HOOKS = ('up', 'down', 'client-connect', 'client-disconnect', 'learn-address',
             'auth-user-pass-verify', 'tls-verify', 'ipchange')
VPN_FLAGS = ('client-to-client', 'duplicate-cn')
MYSQL_COLUMNS = {'version': 2, 'size per schema': 2, 'tables by engine': 3,
                 'largest tables': 6, 'remote accounts': 2, 'counters': 2, 'settings': 2}
# The db.pl sidecar's mysql parts (#31) and their columns; `replica` has 33 or more.
MYSQL_SIDECAR = {'sizes': 2, 'engines': 3, 'largest': 10, 'no_pk': 3, 'myisam': 2,
                 'status': 2, 'variables': 2, 'digests': 5, 'accounts': 9}
MYSQL_LOCAL_HOSTS = ('localhost', '127.0.0.1', '::1')
MYSQL_ESCAPE = re.compile(r'\\([\\tn0])')
MYSQL_NEW = ('tables_no_pk', 'myisam', 'accounts', 'replica', 'digests', 'endpoint',
             'identity', 'credential', 'failed_logins', 'not_queried')
FPM_INI = ((re.compile(r'^(/etc/php/[^/]+/fpm)/pool\.d/'), r'\1/php.ini'),
           (re.compile(r'^/usr/local/etc/php-fpm\.d/'), '/usr/local/etc/php/php.ini'),
           (re.compile(r'^/etc/php-fpm\.d/'), '/etc/php.ini'))


def _read(part):
    """True when a part holds output, false for a fallback header (`not read` and such)."""
    return not NOTE.search(part.title)


def _numbered(part):
    """The part's lines with their 1-based section line numbers."""
    return enumerate(part.lines, part.line + 1)


def _split(text):
    """Shell-like words of a line; plain whitespace words when the quoting is broken."""
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _unique(values):
    return list(dict.fromkeys(values))


def _octal(mode):
    """`-rw-r-----` as `0640`; None when it is not an `ls` mode."""
    m = MODE.match(mode)
    if not m:
        return None
    value = 0
    for i, triad in enumerate(m.groups()):
        shift = 6 - 3 * i
        value |= (4 if triad[0] == 'r' else 0) << shift
        value |= (2 if triad[1] == 'w' else 0) << shift
        value |= (1 if triad[2] in 'xst' else 0) << shift
        if triad[2] in 'sStT':
            value |= 0o4000 >> i
    return f'{value:04o}'


def _ls(line):
    """`(mode, uid, gid)` of an `ls -ldn` line, or None."""
    words = line.split(None, 8)
    if len(words) < 9 or not words[2].isdigit() or not words[3].isdigit():
        return None
    mode = _octal(words[0])
    return None if mode is None else (mode, int(words[2]), int(words[3]))


def _x509_date(text):
    m = X509_DATE.match(' '.join(text.split()))
    if not m or m[1] not in MONTHS:
        return None
    try:
        when = datetime(int(m[6]), MONTHS.index(m[1]) + 1, int(m[2]), int(m[3]), int(m[4]),
                        int(m[5]))
    except ValueError:
        return None
    return when.strftime('%Y-%m-%dT%H:%M:%SZ')


def _x509(lines):
    """Subject, issuer, dates and optional sha256 of `openssl x509` output lines."""
    out = {'subject': None, 'issuer': None, 'not_before': None, 'not_after': None,
           'names': []}
    for line in lines:
        name, sep, value = line.partition('=')
        if not sep:
            continue
        name, value = name.strip(), value.strip()
        if name in ('subject', 'issuer'):
            out[name] = value
        elif name == 'notBefore':
            out['not_before'] = _x509_date(value)
        elif name == 'notAfter':
            out['not_after'] = _x509_date(value)
        elif name.lower() == 'sha256 fingerprint':
            out['sha256'] = value.replace(':', '').lower()
    return out


# nginx


def _nginx_files(part, texts, owner, index):
    """Groups a level part's `file:text` lines by file into `texts`; a file printed by an
    earlier part is skipped (two include patterns can name one file).
    """
    for number, line in _numbered(part):
        if line.startswith('link ') or line == 'no file':
            continue
        file, sep, text = line.partition(':')
        if not sep or not file.startswith('/'):
            raise ParseError(number, 'nginx: line without a file name')
        if owner.setdefault(file, index) != index:
            continue
        texts.setdefault(file, []).append((text, number))


def _vhost(server):
    """The data of one `server` block."""
    direct = {}
    for child in server.children:
        direct.setdefault(child.name, []).append(child)
    listen = [' '.join(b.args) for b in direct.get('listen', [])]
    first = {name: (blocks[0].args[0] if blocks[0].args else None)
             for name, blocks in direct.items()}
    inner = list(nginxconf.walk(server.children))

    def args0(name):
        return _unique(b.args[0] for b in inner if b.name == name and b.args)
    ssl = any(set(b.args[1:]) & {'ssl', 'quic'} for b in direct.get('listen', []))
    return {
        'file': server.file, 'line': server.line, 'listen': listen,
        'names': _unique(a for b in direct.get('server_name', []) for a in b.args),
        'root': first.get('root'), 'ssl': ssl or first.get('ssl') == 'on',
        'ssl_certificate': first.get('ssl_certificate'),
        'ssl_certificate_key': first.get('ssl_certificate_key'),
        'proxy_pass': args0('proxy_pass'), 'fastcgi_pass': args0('fastcgi_pass'),
        'locations': [' '.join(b.args) for b in inner if b.name == 'location' and b.block],
        'includes': args0('include')}


@parser('svc.nginx')
def nginx(section, ctx):
    """`nginx:S` (version, configure, files) and one `vhost:` per `server` block.

    A file that does not parse is skipped; the first such error is raised at the end, so
    the other files' facts are kept.
    """
    product = version = None
    configure, texts, owner = [], {}, {}
    for index, part in enumerate(parts(section.text)):
        if part.title == 'nginx -V':
            for line in part.lines:
                m = re.search(r'version: ([^/\s]+)/(\S+)', line)
                if m:
                    product, version = m[1], m[2]
                elif line.startswith('configure arguments:'):
                    configure = _split(line[len('configure arguments:'):])
        elif part.title.startswith('level ') and _read(part):
            _nginx_files(part, texts, owner, index)
    failed = None
    for file, rows in texts.items():
        try:
            blocks = nginxconf.parse('\n'.join(text for text, _ in rows), file)
        except ParseError as exc:
            failed = failed or ParseError(rows[exc.line - 1][1], exc.what)
            continue
        for block in nginxconf.walk(blocks):
            if block.name == 'server' and block.block:
                key = hashlib.sha256(f'{file}:{block.line}'.encode()).hexdigest()[:12]
                ctx.add('vhost', (key,), _vhost(block))
    ctx.add('nginx', (), {'product': product, 'version': version, 'configure': configure,
                          'files': list(texts)})
    if failed:
        raise failed


# TLS files


def _nginx_path(path):
    """A path of the nginx config as `svc.tls_files` reads it: relative to /etc/nginx."""
    return path if path is None or path.startswith('/') else f'/etc/nginx/{path}'


def _key(part):
    for line in part.lines:
        if line.strip() == 'excluded':
            return {'key_mode': None, 'key_owner': None, 'key_group': None,
                    'key_state': 'excluded'}
        listed = _ls(line)
        if listed:
            return {'key_mode': listed[0], 'key_owner': listed[1], 'key_group': listed[2],
                    'key_state': 'listed'}
    state = 'absent' if any('No such file' in line for line in part.lines) else 'unreadable'
    return {'key_mode': None, 'key_owner': None, 'key_group': None, 'key_state': state}


def _pairs(ctx):
    """Key path to certificate path, from this target's vhosts (first vhost by id wins)."""
    pairs = {}
    for _, fact in ctx.facts.of_type('vhost'):
        src, data = fact['src'], fact['data']
        if (src.get('host'), src.get('target')) != (ctx.host, ctx.target):
            continue
        cert = _nginx_path(data.get('ssl_certificate'))
        key = _nginx_path(data.get('ssl_certificate_key'))
        if cert and key:
            pairs.setdefault(key, cert)
    return pairs


@parser('svc.tls_files')
def tls_files(section, ctx):
    """`certificate:S//<path>` per certificate; key mode and owner on the certificate a
    vhost pairs the key with, else on a `key_only` fact of the key path. Runs after
    `svc.nginx` (probe order by id).
    """
    certs, keys = {}, {}
    for part in parts(section.text):
        if not _read(part):
            continue
        if part.title.startswith('certificate '):
            data = _x509(part.lines)
            data['sha256'] = data.get('sha256')
            links = [ln.split(' -> ', 1)[1] for ln in part.lines
                     if ln.startswith('link ') and ' -> ' in ln]
            data['link'] = links[0] if links else None
            certs[part.title[len('certificate '):]] = data
        elif part.title.startswith('key '):
            keys[part.title[len('key '):]] = _key(part)
        else:
            raise ParseError(part.line, 'tls_files: unknown part')
    pairs = _pairs(ctx)
    paired = {}
    for key in sorted(keys):
        cert = key if key in certs else pairs.get(key)
        if cert in certs:
            paired.setdefault(cert, key)
    none = {'key_file': None, 'key_mode': None, 'key_owner': None, 'key_group': None,
            'key_state': None}
    for path, data in certs.items():
        key = paired.get(path)
        data.update(none if key is None else {'key_file': key, **keys[key]})
        ctx.merge('certificate', (path,), data)
    for key, data in keys.items():
        if key not in paired.values():
            ctx.merge('certificate', (key,), {'key_only': True, 'key_file': key, **data})


# web logs


def _local_iso(epoch, clock):
    offset = timedelta()
    m = OFFSET.match(clock.utc_offset) if clock else None
    if m:
        offset = (1 if m[1] == '+' else -1) * timedelta(hours=int(m[2]), minutes=int(m[3]))
    when = datetime.fromtimestamp(epoch, timezone.utc) + offset
    return when.strftime('%Y-%m-%dT%H:%M:%S')


def _log_time(stamp):
    """Host-local ISO time of a log stamp; the offset of an access log stamp is dropped."""
    try:
        m = ACCESS_TIME.match(stamp)
        if m:
            if m[2] not in MONTHS:
                return None
            when = datetime(int(m[3]), MONTHS.index(m[2]) + 1, int(m[1]), int(m[4]),
                            int(m[5]), int(m[6]))
            return when.strftime('%Y-%m-%dT%H:%M:%S')
        m = ERROR_TIME.match(stamp)
        if m:
            return datetime(*map(int, m.groups())).strftime('%Y-%m-%dT%H:%M:%S')
        if ISO_TIME.match(stamp):
            return datetime.fromisoformat(stamp).strftime('%Y-%m-%dT%H:%M:%S')
    except ValueError:
        return None
    return None


@parser('svc.weblogs')
def weblogs(section, ctx):
    """`log_summary:S//<path>`, kind `web`, per log the nginx config names."""
    if ctx.clock is None:
        ctx.note('no host clock: file times in UTC')
    seen, skipped = set(), False
    for part in parts(section.text):
        if not part.title.startswith('log ') or not _read(part):
            continue
        path = part.title[len('log '):]
        if path in seen:
            ctx.note('repeated log path')
            continue
        seen.add(path)
        files, times = [], {'first': None, 'last': None}
        for number, line in _numbered(part):
            word, _, rest = line.partition(' ')
            if line == 'no file' or word == 'files':
                continue
            if word in times:
                times[word] = _log_time(rest)
                continue
            m = re.match(r'^(\d+) (\d+) (/.*)$', line)
            if not m and TOOL_MESSAGE.match(line):
                skipped = True
                continue
            if not m:
                raise ParseError(number, 'weblogs: unexpected line')
            files.append({'path': m[3], 'bytes': int(m[2]),
                          'modified': _local_iso(int(m[1]), ctx.clock)})
        ctx.merge('log_summary', (path,), {
            'kind': 'web', 'files': files, 'bytes': sum(f['bytes'] for f in files),
            'lines': None, 'counts': {}, 'traffic': {}, **times})
    if skipped:
        ctx.note('weblogs: tool message skipped')


# PHP


def _ini_value(value):
    value = value.strip()
    if len(value) > 1 and value[0] == value[-1] and value[0] in '"\'':
        return value[1:-1]
    return value


def _pool_ini(file):
    for pattern, ini in FPM_INI:
        m = pattern.match(file)
        if m:
            return m.expand(ini)
    return None


def _pools(part):
    pools, current = [], {}
    for number, line in _numbered(part):
        file, sep, text = line.partition(':')
        if not sep or not file.startswith('/'):
            raise ParseError(number, 'php: line without a file name')
        text = text.strip()
        m = re.match(r'^\[([^\]]+)\]$', text)
        if m:
            current[file] = None
            if m[1] != 'global':
                current[file] = {'name': m[1], 'listen': None, 'user': None,
                                 'ini': _pool_ini(file), 'file': file}
                pools.append(current[file])
            continue
        name, sep, value = text.partition('=')
        pool = current.get(file)
        if sep and pool is not None and name.strip() in ('listen', 'user'):
            pool[name.strip()] = _ini_value(value)
    return pools


@parser('svc.php')
def php(section, ctx):
    """`php:S`: version, modules, settings per source (`cli`, each ini file), pools."""
    data = {'version': None, 'modules': [], 'settings': {}, 'cli_ini': None, 'pools': []}
    for part in parts(section.text):
        if part.title == 'version':
            m = next(filter(None, (re.match(r'^PHP (\d\S*)', ln) for ln in part.lines)), None)
            data['version'] = m[1] if m else None
        elif part.title == 'modules':
            data['modules'] = _unique(ln.strip() for ln in part.lines
                                      if ln.strip() and not ln.startswith('[')
                                      and not PHP_STARTUP.match(ln))
        elif part.title == 'cli settings':
            cli = data['settings'].setdefault('cli', {})
            for line in part.lines:
                fields = [f.strip() for f in line.split(' => ')]
                if fields[0] == 'Loaded Configuration File' and len(fields) > 1:
                    data['cli_ini'] = None if fields[1] == '(none)' else fields[1]
                elif len(fields) > 1:
                    cli[fields[0]] = fields[1]
        elif part.title == 'ini settings':
            for number, line in _numbered(part):
                file, sep, text = line.partition(':')
                name, eq, value = text.partition('=')
                if not sep or not eq:
                    raise ParseError(number, 'php: unexpected ini line')
                data['settings'].setdefault(file, {})[name.strip()] = _ini_value(value)
        elif part.title == 'pool files':
            data['pools'] = _pools(part)
    ctx.add('php', (), data)


# The db.pl sidecar's query output, shared by the MySQL, PostgreSQL, Redis and RabbitMQ
# parsers: discovery parts, then one `## endpoint ENGINE ADDRESS` block per server.

DB_LOCAL = re.compile(r'^(/|127\.[0-9.]+:\d+$|\[::1\]:\d+$)')


def _db_field(text):
    """A field as the sidecar printed it: `-` is none, `\\xNN` an escaped character."""
    if text == '-':
        return None
    return re.sub(r'\\x([0-9a-f]{2})', lambda m: chr(int(m[1], 16)), text)


def _db_output(section, engine):
    """The sidecar output of one engine probe.

    Returns:
        (names, lead, blocks): the host a config wrote for each endpoint address
        {address: name}, the parts before the first server, and the servers in order
        [(address, [Part])].
    """
    names, lead, blocks = {}, [], []
    head = f'endpoint {engine} '
    for part in parts(section.text):
        if part.title.startswith(head):
            blocks.append((part.title[len(head):], []))
        elif blocks:
            blocks[-1][1].append(part)
        else:
            lead.append(part)
            if part.title == 'endpoints':
                for line in part.lines:
                    fields = line.split('\t')
                    if len(fields) == 4 and fields[3] != '-':
                        names.setdefault(fields[1], _db_field(fields[3]))
    return names, lead, blocks


def _db_login(part, engine):
    """The `## login` row (kind, file, failed logins, address) as (credential, failed)."""
    rows = [ln.split('\t') for ln in part.lines if ln.strip()]
    if len(rows) != 1 or len(rows[0]) != 4 or not rows[0][2].isdigit():
        raise ParseError(part.line + 1, f'{engine}: unexpected login row')
    kind, file, failed, _ = rows[0]
    credential = None if kind == '-' else {'kind': kind, 'file': _db_field(file)}
    return credential, int(failed)


def _db_remote_key(address, name):
    """The `db_remote` key of a server: the host a config wrote for it (stable when a
    container restarts on a new address), else the address's host, plus `:<port>`; a
    socket path as it is.
    """
    if address.startswith('/'):
        return address
    host, _, port = address.rpartition(':')
    host = name or host.strip('[]')
    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def _db_add_remote(ctx, engine, seen, address, name, data):
    """Adds `db_remote:S/<engine>/<key>`; a second address under one key is a note only
    (one written name resolved to two addresses: one server).
    """
    key = _db_remote_key(address, name)
    if key in seen:
        ctx.note(f'{engine}: one server name at two addresses')
        return
    seen.add(key)
    ctx.add('db_remote', (engine, key), data)


# MySQL


def _int(text, number, null=None):
    if text == 'NULL':
        return null
    try:
        return int(text)
    except ValueError:
        raise ParseError(number, 'mysql: not a number') from None


def _mysql_rows(part, ctx, columns=None):
    """Tab-separated rows of a part with their line numbers; a failed query is a note.

    `columns` is the exact count (default: MYSQL_COLUMNS of the title), or minus a minimum.
    """
    want = columns or MYSQL_COLUMNS[part.title]
    rows = []
    for number, line in _numbered(part):
        if line.startswith('ERROR '):
            ctx.note(f'mysql: {part.title} query failed')
            return []
        fields = line.split('\t')
        if len(fields) != want and not (want < 0 and len(fields) >= -want):
            raise ParseError(number, 'mysql: unexpected row')
        rows.append((number, fields))
    return rows


def _mysql_part(data, part, ctx):
    rows = _mysql_rows(part, ctx)
    title = part.title
    if title == 'version':
        data['version'] = rows[0][1][1] if rows else None
    elif title == 'size per schema':
        data['schemas'] = {f[0]: _int(f[1], n, 0) for n, f in rows}
    elif title == 'tables by engine':
        for n, (_, engine, count) in rows:
            if engine != 'NULL':
                data['engines'][engine] = data['engines'].get(engine, 0) + _int(count, n, 0)
    elif title == 'largest tables':
        data['largest'] = [{'schema': f[0], 'table': f[1], 'engine': f[2],
                            'rows': _int(f[3], n), 'data_bytes': _int(f[4], n, 0),
                            'index_bytes': _int(f[5], n, 0)} for n, f in rows]
    elif title == 'remote accounts':
        data['remote_accounts'] = [{'user': f[0], 'host': f[1]} for _, f in rows]
    elif title == 'counters':
        data['counters'] = {f[0]: _int(f[1], n) for n, f in rows}
    else:
        data['settings'] = {f[0]: f[1] for _, f in rows}


def _mysql_text(text):
    """A `mysql -B` field: escapes undone, `NULL` as None."""
    if text == 'NULL':
        return None
    return MYSQL_ESCAPE.sub(lambda m: {'t': '\t', 'n': '\n', '0': '\0'}.get(m[1], m[1]), text)


def _mysql_flag(text, yes):
    return None if text == 'NULL' else text == yes


def _mysql_time(text):
    return None if text == 'NULL' else text.replace(' ', 'T', 1)


def _mysql_ms(text, number):
    value = _int(text, number)
    return None if value is None else round(value / 1e9, 3)  # picoseconds


def _mysql_server(address):
    """The data of one sidecar server, every field null until a part fills it."""
    data = dict.fromkeys(('version', 'schemas', 'total_bytes', 'engines', 'largest',
                          'remote_accounts', 'counters', 'settings') + MYSQL_NEW)
    data.update(endpoint=address, credentials_needed=False)
    return data


def _mysql_sidecar_part(data, part, ctx):
    """Fills `data` from one named sidecar part."""
    title = part.title
    if title == 'version':
        lines = [ln for ln in part.lines if ln and not ln.startswith('ERROR ')]
        data['version'] = lines[0] if lines else None
        ident = [ln.split('\t', 1)[1] for ln in lines[1:] if '\t' in ln]
        data['identity'] = ident[0] if ident else None
        return
    if title == 'replica':
        if any(ln.startswith('ERROR ') for ln in part.lines):
            ctx.note('mysql: replica not read')
            return
        data['replica'] = [{'source_host': f[1], 'source_port': _int(f[3], n),
                            'io_running': f[10], 'sql_running': f[11],
                            'last_errno': _int(f[18], n), 'seconds_behind': _int(f[32], n)}
                           for n, f in _mysql_rows(part, ctx, -33)]
        return
    rows = _mysql_rows(part, ctx, MYSQL_SIDECAR[title])
    t = _mysql_text
    if title == 'sizes':
        data['schemas'] = {t(f[0]): _int(f[1], n, 0) for n, f in rows}
        data['total_bytes'] = sum(data['schemas'].values())
    elif title == 'engines':
        data['engines'] = {}
        for n, (_, engine, count) in rows:
            if engine != 'NULL':
                data['engines'][engine] = data['engines'].get(engine, 0) + _int(count, n, 0)
    elif title == 'largest':
        data['largest'] = [
            {'schema': t(f[0]), 'table': t(f[1]), 'engine': t(f[2]), 'rows': _int(f[3], n),
             'data_bytes': _int(f[4], n, 0), 'index_bytes': _int(f[5], n, 0),
             'free_bytes': _int(f[6], n, 0), 'collation': t(f[7]),
             'created': _mysql_time(f[8]), 'updated': _mysql_time(f[9])} for n, f in rows]
    elif title == 'no_pk':
        data['tables_no_pk'] = [{'schema': t(f[0]), 'table': t(f[1]), 'engine': t(f[2])}
                                for _, f in rows]
    elif title == 'myisam':
        data['myisam'] = [{'schema': t(f[0]), 'table': t(f[1])} for _, f in rows]
    elif title == 'status':
        data['counters'] = {f[0]: _int(f[1], n) for n, f in rows}
    elif title == 'variables':
        data['settings'] = {f[0]: t(f[1]) for _, f in rows}
    elif title == 'digests':
        data['digests'] = [{'schema': t(f[0]), 'text': t(f[1]), 'calls': _int(f[2], n),
                            'total_ms': _mysql_ms(f[3], n), 'mean_ms': _mysql_ms(f[4], n)}
                           for n, f in rows]
    else:
        data['accounts'] = [
            {'user': t(f[0]), 'host': t(f[1]), 'plugin': t(f[2]),
             'locked': _mysql_flag(f[3], 'Y'), 'password_expired': _mysql_flag(f[4], 'Y'),
             'empty_password': _mysql_flag(f[5], '1'), 'super': f[6] == 'Y',
             'grant': f[7] == 'Y', 'file': f[8] == 'Y'} for _, f in rows]
        data['remote_accounts'] = [{'user': a['user'], 'host': a['host']}
                                   for a in data['accounts']
                                   if a['host'] not in MYSQL_LOCAL_HOSTS]


def _mysql_servers(section, ctx):
    """The servers of the sidecar's output, in order: [(data, written host or None)]."""
    names, _, blocks = _db_output(section, 'mysql')
    servers = []
    for address, block in blocks:
        server = _mysql_server(address)
        servers.append((server, names.get(address)))
        for part in block:
            title = part.title
            if title == 'login':
                server['credential'], server['failed_logins'] = _db_login(part, 'mysql')
            elif title.startswith('mysql not queried: '):
                reason = title[len('mysql not queried: '):]
                server['not_queried'] = reason
                server['credentials_needed'] = reason in ('login failed', 'no credential')
            elif title == 'rest not read: timeout':
                ctx.note('mysql: rest not read: timeout')
            elif title == 'version' or title in MYSQL_SIDECAR or title == 'replica':
                _mysql_sidecar_part(server, part, ctx)
    return servers


@parser('svc.mysql')
def mysql(section, ctx):
    """`mysql:S` for the server the target hosts, `db_remote:S/mysql/<address>` for others.

    Without perl the probe's passwordless queries fill `mysql:S`; with
    `## mysql credentials needed` every queried field is null.
    """
    data = {'version': None, 'schemas': {}, 'total_bytes': None, 'engines': {},
            'largest': [], 'remote_accounts': [], 'counters': {}, 'settings': {},
            'credentials_needed': False, 'credential_files': {}}
    data.update(dict.fromkeys(MYSQL_NEW))
    found = parts(section.text)
    sidecar = any(p.title.startswith('endpoint mysql ') for p in found)
    for part in found:
        if part.title == 'credential files':
            for line in part.lines:
                path, _, state = line.rpartition(' ')
                data['credential_files'][path] = state
        elif part.title == 'mysql not queried: no perl':
            ctx.note('mysql: no perl, passwordless queries')
        elif sidecar:
            continue
        elif part.title == 'mysql credentials needed':
            data['credentials_needed'] = True
        elif part.title in MYSQL_COLUMNS:
            _mysql_part(data, part, ctx)
    if sidecar:
        local, seen = None, set()
        for server, name in _mysql_servers(section, ctx):
            if local is None and DB_LOCAL.match(server['endpoint']):
                local = server
            else:
                _db_add_remote(ctx, 'mysql', seen, server['endpoint'], name, server)
        data.update(local or _mysql_server(None))
    elif data['credentials_needed']:
        for name in ('schemas', 'engines', 'largest', 'remote_accounts', 'counters',
                     'settings'):
            data[name] = None
    else:
        data['total_bytes'] = sum(data['schemas'].values())
    ctx.add('mysql', (), data)


# RabbitMQ


RABBIT_QUEUE = ('name', 'vhost', 'messages', 'consumers', 'durable', 'state', 'memory')
RABBIT_NODE = ('name', 'running', 'mem_used', 'mem_limit', 'mem_alarm', 'fd_used', 'fd_total',
               'disk_free', 'disk_free_limit', 'disk_free_alarm', 'uptime')
RABBIT_PARTS = ('version', 'vhosts', 'users', 'queues', 'nodes', 'connections')


def _rabbit_server(endpoint):
    """A server's data before its parts are read: every queried field null."""
    return {'queried': False, 'reason': None, 'version': None, 'vhosts': None, 'users': None,
            'user_list': None, 'queues': None, 'queues_total': None, 'nodes': None,
            'connections': None, 'endpoint': endpoint, 'identity': None, 'credential': None,
            'failed_logins': None}


def _rabbit_page(value):
    """`(items, total)` of a paged reply (`items`, `total_count`) or of a plain list."""
    if isinstance(value, list):
        return value, len(value)
    if isinstance(value, dict) and isinstance(value.get('items'), list):
        total = value.get('total_count')
        return value['items'], total if isinstance(total, int) else len(value['items'])
    raise ValueError('not a list')


def _rabbit_rows(items, keys):
    if not all(isinstance(item, dict) for item in items):
        raise ValueError('not a list of objects')
    return [{key: item.get(key) for key in keys} for item in items]


def _rabbit_tags(tags):
    """Tags as a list: the API gives a list (3.9 on) or one comma-separated string."""
    if isinstance(tags, list):
        return [str(t) for t in tags]
    return [t.strip() for t in str(tags or '').split(',') if t.strip()]


def _rabbit_part(data, name, value):
    """Fills the fields of one API reply; ValueError when its shape is not the API's."""
    if name == 'version':
        if not isinstance(value, dict):
            raise ValueError('not an object')
        data['version'] = value.get('rabbitmq_version')
        data['identity'] = {'cluster_name': value.get('cluster_name'),
                            'node': value.get('node')}
    elif name == 'vhosts':
        data['vhosts'] = [row['name'] for row in _rabbit_rows(_rabbit_page(value)[0], ('name',))]
    elif name == 'users':
        rows = _rabbit_rows(_rabbit_page(value)[0], ('name', 'tags'))
        data['user_list'] = [{'name': r['name'], 'tags': _rabbit_tags(r['tags'])} for r in rows]
        data['users'] = len(rows)
    elif name == 'queues':
        items, data['queues_total'] = _rabbit_page(value)
        data['queues'] = _rabbit_rows(items, RABBIT_QUEUE)
    elif name == 'nodes':
        data['nodes'] = _rabbit_rows(_rabbit_page(value)[0], RABBIT_NODE)
    else:
        data['connections'] = _rabbit_page(value)[1]


@parser('svc.rabbitmq')
def rabbitmq(section, ctx):
    """`rabbitmq:S` for the local server and `db_remote:S/rabbitmq/<name>:<port>` for others.

    Reads the db.pl sidecar output. No fact when no endpoint and no `not queried` header.
    """
    names, lead, blocks = _db_output(section, 'rabbitmq')
    head = 'rabbitmq not queried: '
    top = next((p.title[len(head):] for p in reversed(lead) if p.title.startswith(head)), None)
    servers = []
    for address, block in blocks:
        cur = _rabbit_server(address)
        servers.append(cur)
        for part in block:
            title = part.title
            if title.startswith(head):
                cur['reason'] = title[len(head):]
            elif title == 'login':
                cur['credential'], cur['failed_logins'] = _db_login(part, 'rabbitmq')
            elif title in RABBIT_PARTS:
                cur['queried'] = True
                try:
                    _rabbit_part(cur, title, json.loads('\n'.join(part.lines)))
                except ValueError:
                    ctx.note(f'rabbitmq: {title} reply unreadable')
    if not servers and top is not None:
        data = _rabbit_server(None)
        data['reason'] = top
        ctx.add('rabbitmq', (), data)
    local, seen = False, set()
    for data in servers:
        if DB_LOCAL.match(data['endpoint']) and not local:
            local = True
            ctx.add('rabbitmq', (), data)
        elif DB_LOCAL.match(data['endpoint']):
            ctx.note('rabbitmq: a second local server left out')
        else:
            _db_add_remote(ctx, 'rabbitmq', seen, data['endpoint'],
                           names.get(data['endpoint']), data)


# OpenVPN


def _vpn_path(file, path):
    """A path of an OpenVPN config as the probe resolves it."""
    if not path.startswith('/'):
        path = posixpath.join(posixpath.dirname(file), path)
    return '/run/' + path[len('/var/run/'):] if path.startswith('/var/run/') else path


def _vpn(file, lines, statuses, procs):
    data = {'proto': None, 'port': None, 'dev': None, 'server': None, 'options': {},
            'hooks': {}, 'status': None, 'certificates': []}
    for name, args in lines:
        if name in ('proto', 'dev') and args and data[name] is None:
            data[name] = args[0]
        elif name == 'port' and args and args[0].isdigit() and data['port'] is None:
            data['port'] = int(args[0])
        elif name in ('server', 'server-bridge') and data['server'] is None:
            data['server'] = ' '.join(args)
        elif name in VPN_FLAGS:
            data['options'][name] = True
        elif name == 'topology' and args:
            data['options'][name] = args[0]
        elif name in VPN_HOOKS and args:
            data['hooks'][name] = args[0]
        elif name == 'status' and args:
            data['status'] = _vpn_path(file, args[0])
        elif name in ('ca', 'cert', 'extra-certs') and args:
            data['certificates'].append(_vpn_path(file, args[0]))
    totals = statuses.get(data['status'], {})
    for name in ('clients', 'bytes_received', 'bytes_sent'):
        data[name] = totals.get(name)
    base = posixpath.basename(file)
    data['running'] = None if procs is None else any(
        file in words or base in words for words in procs)
    return data


@parser('svc.openvpn')
def openvpn(section, ctx):
    """`vpn:S//<config>` per config file and `certificate:S//<path>` for ca and cert."""
    configs, statuses, procs = {}, {}, None
    for part in parts(section.text):
        if part.title.startswith('processes'):
            procs = None if not _read(part) else [
                ln.split() for ln in part.lines if ln.strip() != 'not running']
        elif part.title == 'configs':
            for number, line in _numbered(part):
                file, sep, text = line.partition(': ')
                if not sep or not file.startswith('/'):
                    raise ParseError(number, 'openvpn: line without a file name')
                words = _split(text)
                if words and not text.endswith(' block left out'):
                    configs.setdefault(file, []).append((words[0], words[1:]))
        elif part.title.startswith('status ') and _read(part):
            for line in part.lines:
                m = re.match(r'^clients (\d+) bytes_received (\d+) bytes_sent (\d+)$', line)
                if m:
                    statuses[part.title[len('status '):]] = {
                        'clients': int(m[1]), 'bytes_received': int(m[2]),
                        'bytes_sent': int(m[3])}
        elif part.title.startswith('certificate ') and _read(part):
            data = {k: v for k, v in _x509(part.lines).items()
                    if v is not None and k != 'sha256'}
            if set(data) - {'names'}:
                ctx.merge('certificate', (part.title[len('certificate '):],), data)
    for file, lines in configs.items():
        ctx.add('vpn', (file,), _vpn(file, lines, statuses, procs))


# rsync daemon


def _rsync_bool(value, default):
    value = value.strip().lower()
    if value in ('yes', 'true', '1'):
        return True
    if value in ('no', 'false', '0'):
        return False
    return default


def _rsync_list(value):
    return [w for w in re.split(r'[\s,]+', value) if w]


@parser('svc.rsyncd')
def rsyncd(section, ctx):
    """`rsyncd:S`: log file, modules (path, read only, auth users, hosts allow), and the
    mode of each secrets file.
    """
    data = {'log_file': None, 'modules': [], 'secrets': []}
    for part in parts(section.text):
        if part.title == 'config':
            current = {}
            for number, line in _numbered(part):
                file, sep, text = line.partition(':')
                if not sep or not file.startswith('/'):
                    raise ParseError(number, 'rsyncd: line without a file name')
                text = text.strip()
                m = re.match(r'^\[([^\]]+)\]$', text)
                if m:
                    current[file] = {'name': m[1].strip(), 'path': None, 'read_only': True,
                                     'auth': [], 'hosts_allow': [], 'secrets_file': None,
                                     'file': file}
                    data['modules'].append(current[file])
                    continue
                name, eq, value = text.partition('=')
                name = re.sub(r'[\s_]', '', name.lower())
                module, value = current.get(file), value.strip()
                if not eq:
                    continue
                if module is None:
                    if name == 'logfile':
                        data['log_file'] = value
                elif name == 'path':
                    module['path'] = value
                elif name == 'readonly':
                    module['read_only'] = _rsync_bool(value, True)
                elif name == 'authusers':
                    module['auth'] = _rsync_list(value)
                elif name == 'hostsallow':
                    module['hosts_allow'] = _rsync_list(value)
                elif name == 'secretsfile':
                    module['secrets_file'] = value
        elif part.title == 'secrets files':
            for line in part.lines:
                listed = _ls(line)
                if listed:
                    data['secrets'].append({'path': line.split(None, 8)[8],
                                            'mode': listed[0], 'state': 'listed'})
                elif line.endswith((' absent', ' excluded')):
                    path, _, state = line.rpartition(' ')
                    data['secrets'].append({'path': path, 'mode': None, 'state': state})
    ctx.add('rsyncd', (), data)


# Redis, through the db.pl sidecar


REDIS_CONFIG = ('bind', 'protected-mode', 'maxmemory', 'maxmemory-policy', 'save',
                'appendonly', 'port', 'tls-port')
REDIS_STATS = ('blocked_clients', 'connected_slaves', 'evicted_keys', 'expired_keys',
               'keyspace_hits', 'keyspace_misses', 'rejected_connections',
               'total_connections_received')
REDIS_DB = re.compile(r'^(db\d+):keys=(\d+),expires=(\d+)(,|$)')
def _redis_int(value):
    return int(value) if value is not None and re.fullmatch(r'-?\d+', value) else None


def _redis_inventory(data, info, read_info, clock):
    """Fills the INFO fields of a logged-in server; those of an unread INFO stay null."""
    config = data['config'] or {}
    epoch = _redis_int(info.get('rdb_last_save_time'))
    aof = _redis_int(info.get('aof_enabled'))
    data.update({
        'version': info.get('redis_version'), 'run_id': info.get('run_id'),
        'identity': info.get('run_id'), 'mode': info.get('redis_mode'),
        'role': info.get('role'), 'uptime_s': _redis_int(info.get('uptime_in_seconds')),
        'config_file': info.get('config_file') or None,
        'connected_clients': _redis_int(info.get('connected_clients')),
        'used_memory': _redis_int(info.get('used_memory')),
        'used_memory_peak': _redis_int(info.get('used_memory_peak')),
        'maxmemory': _redis_int(info.get('maxmemory')),
        'maxmemory_policy': info.get('maxmemory_policy'),
        'persistence': {
            'save': config.get('save'), 'appendonly': config.get('appendonly'),
            'aof_enabled': None if aof is None else aof == 1,
            'rdb_last_save': _local_iso(epoch, clock) if epoch else None,
            'rdb_last_bgsave_status': info.get('rdb_last_bgsave_status'),
            'rdb_changes_since_last_save': _redis_int(info.get('rdb_changes_since_last_save')),
            'aof_last_write_status': info.get('aof_last_write_status')}})
    if read_info:
        data['keyspace'] = {}
        for key, value in info.items():
            m = REDIS_DB.match(f'{key}:{value}')
            if m:
                data['keyspace'][m[1]] = {'keys': int(m[2]), 'expires': int(m[3])}
        data['stats'] = {name: _redis_int(info.get(name)) for name in REDIS_STATS}


def _redis_server(address, name, block, clock):
    """The fact data of one `## endpoint` block of the sidecar."""
    data = dict.fromkeys(('reason', 'identity', 'credential', 'failed_logins', 'version',
                          'run_id', 'mode', 'role', 'uptime_s', 'config_file',
                          'connected_clients', 'used_memory', 'used_memory_peak', 'maxmemory',
                          'maxmemory_policy', 'persistence', 'keyspace', 'stats',
                          'slowlog_len', 'config', 'scrubbed'))
    data.update({'endpoint': address, 'name': name, 'not_tried': []})
    info, read_info = {}, False
    for part in block:
        title, lines = part.title, part.lines
        if title == 'login':
            data['credential'], data['failed_logins'] = _db_login(part, 'redis')
        elif title == 'not tried':
            data['not_tried'] = [dict(zip(('kind', 'file', 'reason'), line.split('\t', 2)))
                                 for line in lines]
        elif title.startswith('redis not queried: '):
            data['reason'] = title[len('redis not queried: '):]
        elif title in ('version', 'info'):
            read_info = read_info or title == 'info'
            for line in lines:
                key, sep, value = line.partition(':')
                if sep and not line.startswith('#'):
                    info[key] = value
        elif title == 'config':
            pairs = lines + [''] * (len(lines) % 2)  # the sidecar drops a final empty value
            got = dict(zip(pairs[::2], pairs[1::2]))
            data['config'] = {key: got.get(key) for key in REDIS_CONFIG}
        elif title in ('slowlog', 'scrubbed'):
            key = 'slowlog_len' if title == 'slowlog' else 'scrubbed'
            data[key] = _redis_int(lines[0]) if lines else None
    data['queried'] = data['reason'] is None
    kind = (data['credential'] or {}).get('kind')
    if data['queried']:
        _redis_inventory(data, info, read_info, clock)
    # AUTH is sent only after -NOAUTH, and `none` is always tried first.
    data['requirepass_set'] = (False if kind == 'none' else True if kind
                               else True if data['reason'] == 'login failed' else None)
    return data


@parser('svc.redis')
def redis(section, ctx):
    """`redis:S` for the first local server (socket or loopback), `db_remote:S/redis/<name>:
    <port>` for each other one (`local` true when it is local too).
    """
    names, _, blocks = _db_output(section, 'redis')
    local_done, seen = False, set()
    for address, block in blocks:
        data = _redis_server(address, names.get(address), block, ctx.clock)
        local = bool(DB_LOCAL.match(address))
        if local and not local_done:
            local_done = True
            ctx.add('redis', (), data)
        else:
            _db_add_remote(ctx, 'redis', seen, address, names.get(address),
                           {**data, 'engine': 'redis', 'local': local})


# PostgreSQL, through the db.pl sidecar

PG_COLUMNS = {'version': 2, 'databases': 4, 'roles': 4, 'role_passwords': 2, 'hba': 8,
              'settings': 3, 'activity': 2, 'replication_slots': 4, 'statements': 4,
              'schemas': 4, 'tables': 10, 'no_pk': 3, 'database not read': 2}
PG_NOTES = ('role passwords not read', 'pg_hba not read', 'statements not read')
PG_ERROR = re.compile(r'^(psql:|ERROR: |FATAL: |WARNING: |NOTICE: |DETAIL: |HINT: )')
PG_TIME = re.compile(r'^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)(?:\.\d+)?([-+]\d\d)(?::?(\d\d))?$')
PG_VERSION = re.compile(r'^PostgreSQL (\d+(?:\.\d+)*)')
PG_LIMIT = 200


def _pg_bool(text):
    return {'t': True, 'f': False}.get(text)


def _pg_int(text):
    return int(text) if re.fullmatch(r'-?\d+', text) else None


def _pg_float(text):
    try:
        return float(text)
    except ValueError:
        return None


def _pg_time(text):
    """psql's `2026-11-20 03:12:45.5+01` as UTC `2026-11-20T02:12:45Z`; None when empty."""
    m = PG_TIME.match(text)
    if not m:
        return None
    sign = -1 if m[3][0] == '-' else 1
    offset = timedelta(hours=int(m[3][1:]), minutes=int(m[4] or 0)) * sign
    local = datetime.fromisoformat(f'{m[1]}T{m[2]}')
    return (local - offset).strftime('%Y-%m-%dT%H:%M:%SZ')


def _pg_rows(part, notes):
    """The tab-separated rows of a part; client errors and odd rows become one note each."""
    rows, odd = [], None
    for line in part.lines:
        line = line[1:] if line.startswith('\\## ') else line
        fields, want = line.split('\t'), PG_COLUMNS[part.title]
        if 1 < len(fields) < want:  # trailing empty fields may have lost their tabs
            fields += [''] * (want - len(fields))
        if PG_ERROR.match(line):
            odd = 'client error'
        elif len(fields) != want:
            odd = odd or 'unexpected row'
        else:
            rows.append(fields)
    if odd:
        notes.append(f'{part.title}: {odd}')
    return rows


def _pg_empty():
    """An engine fact before any part: every queried field null (not read)."""
    data = {'endpoint': None, 'identity': None, 'credential': None, 'failed_logins': 0,
            'queried': False, 'reason': None, 'partial': False, 'not_tried': [],
            'other_endpoints': [], 'notes': [], 'scrubbed': None, 'version': None,
            'total_bytes': None}
    for name in ('databases', 'roles', 'hba', 'settings', 'activity', 'replication_slots',
                 'statements', 'schemas', 'largest', 'tables_no_pk', 'databases_not_read'):
        data[name] = None
    return data


def _pg_part(data, part, roles):
    """Fills `data` from one queried part; `roles` maps names to their role dicts."""
    if part.lines in ([n] for n in PG_NOTES):
        data['notes'].append(part.lines[0])
        return
    rows = _pg_rows(part, data['notes'])
    title = part.title
    if title == 'version':
        data['queried'] = True
        if rows:
            m = PG_VERSION.match(rows[0][0])
            data['version'], data['identity'] = (m[1] if m else None), rows[0][1]
    elif title == 'databases':
        data['databases'] = [{'name': f[0], 'bytes': _pg_int(f[1]),
                              'allow_connections': _pg_bool(f[2]),
                              'template': _pg_bool(f[3])} for f in rows]
        sizes = [d['bytes'] for d in data['databases'] if d['bytes'] is not None]
        data['total_bytes'] = sum(sizes) if sizes else None
    elif title == 'roles':
        data['roles'] = [{'name': f[0], 'superuser': _pg_bool(f[1]), 'login': _pg_bool(f[2]),
                          'replication': _pg_bool(f[3]), 'password_set': None} for f in rows]
        roles.update((r['name'], r) for r in data['roles'])
    elif title == 'role_passwords':
        for name, set_ in rows:
            if name in roles:
                roles[name]['password_set'] = _pg_bool(set_)
    elif title == 'hba':
        data['hba'] = [{'line': _pg_int(f[0]), 'type': f[1],
                        'databases': f[2].split(',') if f[2] else [],
                        'users': f[3].split(',') if f[3] else [], 'address': f[4] or None,
                        'netmask': f[5] or None, 'method': f[6] or None,
                        'error': f[7] or None} for f in rows]
    elif title == 'settings':
        data['settings'] = {f[0]: {'setting': f[1], 'unit': f[2] or None} for f in rows}
    elif title == 'activity':
        data['activity'] = {f[0] or 'none': _pg_int(f[1]) for f in rows}
    elif title == 'replication_slots':
        data['replication_slots'] = [{'name': f[0], 'type': f[1], 'active': _pg_bool(f[2]),
                                      'database': f[3] or None} for f in rows]
    elif title == 'statements':
        data['statements'] = [{'calls': _pg_int(f[0]), 'total_ms': _pg_float(f[1]),
                               'mean_ms': _pg_float(f[2]), 'query': f[3]} for f in rows]
    elif title == 'schemas':
        data['schemas'] = [{'database': f[0], 'schema': f[1], 'tables': _pg_int(f[2]),
                            'bytes': _pg_int(f[3])} for f in rows]
    elif title == 'tables':
        tables = [{'database': f[0], 'schema': f[1], 'table': f[2], 'bytes': _pg_int(f[3]),
                   'live_rows': _pg_int(f[4]), 'dead_rows': _pg_int(f[5]),
                   'seq_scan': _pg_int(f[6]), 'idx_scan': _pg_int(f[7]),
                   'last_autovacuum': _pg_time(f[8]), 'last_analyze': _pg_time(f[9])}
                  for f in rows]
        tables.sort(key=lambda t: -(t['bytes'] or 0))
        data['largest'] = tables[:PG_LIMIT]
    elif title == 'no_pk':
        data['tables_no_pk'] = [{'database': f[0], 'schema': f[1], 'table': f[2]}
                                for f in rows][:PG_LIMIT]
    elif title == 'database not read':
        data['databases_not_read'] = [{'name': f[0], 'reason': f[1]} for f in rows]


def _pg_block(address, block):
    data = _pg_empty()
    data['endpoint'] = address
    roles = {}
    for part in block:
        title = part.title
        if title == 'login':
            data['credential'], data['failed_logins'] = _db_login(part, 'postgres')
        elif title == 'not tried':
            data['not_tried'] = [{'kind': f[0], 'file': _db_field(f[1]), 'reason': f[2]}
                                 for f in (ln.split('\t') for ln in part.lines) if len(f) == 3]
        elif title.startswith('postgres not queried: '):
            data['reason'] = title.split(': ', 1)[1]
        elif title == 'rest not read: timeout':
            data['partial'] = True
        elif title == 'scrubbed':
            data['scrubbed'] = _pg_int(part.lines[0]) if part.lines else None
        elif title in PG_COLUMNS:
            _pg_part(data, part, roles)
    return data


@parser('svc.postgres')
def postgres(section, ctx):
    """`postgres:S` for the socket or loopback server, `db_remote:S/postgres/<name>:<port>`
    for each other one; fields not read stay null."""
    names, lead, blocks = _db_output(section, 'postgres')
    local, remote = [], []
    for address, block in blocks:
        data = _pg_block(address, block)
        (local if DB_LOCAL.match(address) else remote).append(data)
    for part in lead:
        if part.title.startswith('postgres not queried: '):
            data = _pg_empty()
            data['reason'] = part.title.split(': ', 1)[1]
            local.insert(0, data)
    if local:
        main = next((d for d in local if d['queried']), local[0])
        main['other_endpoints'] = [
            {k: d[k] for k in ('endpoint', 'queried', 'reason', 'failed_logins')}
            for d in local if d is not main]
        ctx.add('postgres', (), main)
    seen = set()
    for data in remote:
        address = data['endpoint']
        name = names.get(address)
        host = name or address.rpartition(':')[0].strip('[]')
        _db_add_remote(ctx, 'postgres', seen, address, name,
                       {'engine': 'postgres', 'name': host, **data})
