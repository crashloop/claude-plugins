"""Access parsers: accounts, sudo, SSH keys and daemon, logins, sessions, shell histories."""
import re
from urllib.parse import unquote

from facts import ParseError, parts
from parsers import parser

NO_LOGIN = ('nologin', 'false')
# `stat -c '%y ...'`: local date and time, fraction and offset dropped.
STAT_TIME = re.compile(r'^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)\S* [+-]\d{4} (.*)$')
OWNER_MODE = re.compile(r'^(\d+):(\d+) ([0-7]+) (/.*)$')
KEY = re.compile(r'^key (/.*?#\d+) (\S+) (.*)$')  # lazy: options may hold `#<n>`
MASKED = re.compile(r'^SECRET:[0-9a-f]{12}$')  # the secret mask's token for a value
NIS_COMPAT = ('+', '-')  # `+::::` and `-name` lines of a compat passwd or group file
UNKNOWN_KEY = re.compile(r'^unknown (/.*#\d+)$')
FINGERPRINT = re.compile(r'^(\d+) (\S+) (/.*#\d+) \([^()]*\)$')
# `sshd -T` prints lowercase keys; its error lines (2>&1) start otherwise.
SSHD_SETTING = re.compile(r'^([a-z0-9]+)(?: (.*))?$')
WEEKDAY = r'(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)'
MONTHS = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')
LAST_TIME = re.compile(WEEKDAY + r' ([A-Z][a-z]{2}) +(\d{1,2}) (\d\d:\d\d:\d\d) (\d{4})')
LAST_BEGINS = re.compile(r'^\S+ begins ')
WHO = re.compile(r'^(\S+)\s+(\S+)\s+(\d{4}-\d\d-\d\d) (\d\d:\d\d)\s+(\S+)\s+(\d+)'
                 r'(?:\s+\((.*)\))?\s*$')
AUTH_LOG = '/var/log/auth.log'
FILE = 'file '


def _rows(part):
    """(line number, text) of each non-blank line of a part."""
    return [(part.line + 1 + i, text) for i, text in enumerate(part.lines) if text.strip()]


def _int(text, line):
    try:
        return int(text)
    except ValueError:
        raise ParseError(line, 'not a number') from None


def _stat(text, line):
    """`(iso local time, rest)` of a line starting with a `stat %y` stamp."""
    m = STAT_TIME.match(text)
    if m is None:
        raise ParseError(line, 'stat line without a time')
    return f'{m[1]}T{m[2]}', m[3]


def _can_login(shell):
    return shell.rsplit('/', 1)[-1] not in NO_LOGIN and shell != '/bin/sync'


@parser('base.accounts')
def accounts(section, ctx):
    """`user:S/<name>` {uid, gid, home, shell, can_login, groups}.

    `groups` lists the printed groups (sudo, admin, docker, wheel) holding the user as a
    member or as its primary group. `empty_password` is left to `base.empty_pw`.
    """
    by_title = {p.title: p for p in parts(section.text)}
    groups = []
    if 'groups' in by_title:
        for number, line in _rows(by_title['groups']):
            if line.startswith(NIS_COMPAT):
                continue
            fields = line.split(':')
            if len(fields) != 4:
                raise ParseError(number, 'group line without four fields')
            members = [m for m in fields[3].split(',') if m]
            groups.append((fields[0], _int(fields[2], number), members))
    if 'passwd' not in by_title:
        return
    masked = 0
    for number, line in _rows(by_title['passwd']):
        if line.startswith(NIS_COMPAT):
            continue
        fields = line.split(':')
        if len(fields) == 6 and MASKED.match(':'.join(fields[4:])):
            fields[4:] = [None]  # the mask hid the shell: shell and can_login unknown
            masked += 1
        if len(fields) != 5 or not fields[0]:
            raise ParseError(number, 'passwd line without five fields')
        name, uid, gid, home, shell = fields
        gid = _int(gid, number)
        ctx.merge('user', (name,), {
            'uid': _int(uid, number), 'gid': gid, 'home': home, 'shell': shell,
            'can_login': None if shell is None else _can_login(shell),
            'groups': [g for g, g_id, members in groups if name in members or g_id == gid]})
    if masked:
        ctx.note(f'passwd: masked shells: {masked}')


@parser('base.sudoers')
def sudoers(section, ctx):
    """`sudoers:S` {rules [{file, line}], changed {file: time}, modes {file: {...}}}.

    `line` is the rule text; an `@include` line, printed by both greps, is kept once.
    `modes` holds the uid, gid and octal mode of each file `changed` lists.
    """
    rules, seen, changed, modes = [], set(), {}, {}
    for part in parts(section.text):
        for number, line in _rows(part):
            if part.title == 'sudoers':
                file, sep, text = line.partition(':')
                if not sep or not file.startswith('/'):
                    raise ParseError(number, 'sudoers line without file')
                if (file, text) in seen and text.lstrip().startswith('@include'):
                    continue
                seen.add((file, text))
                rules.append({'file': file, 'line': text})
            elif part.title == 'changed':
                time, rest = _stat(line, number)
                m = OWNER_MODE.match(rest)
                if m is None:
                    raise ParseError(number, 'changed line without owner and mode')
                changed[m[4]] = time
                modes[m[4]] = {'uid': int(m[1]), 'gid': int(m[2]), 'mode': m[3]}
    ctx.add('sudoers', (), {'rules': rules, 'changed': changed, 'modes': modes})


def _uid_names(ctx):
    """uid to the first account name of this scope's `user:` facts."""
    prefix = f'user:{ctx.scope}/'
    names = {}
    for fid, fact in ctx.facts.of_type('user'):
        uid = fact['data'].get('uid')
        if fid.startswith(prefix) and '/' not in fid[len(prefix):] and uid is not None:
            names.setdefault(uid, unquote(fid[len(prefix):]))
    return names


@parser('base.ssh_keys')
def ssh_keys(section, ctx):
    """`key:S/<fingerprint or ->/<file>#<line>`, one fact per authorised key line.

    Data: file, line, owner_uid, user (the file owner's name from the scope's accounts),
    type, bits, fingerprint, options. An `unknown` key line has type None and a note.
    """
    owners, keys, prints = {}, [], {}
    for part in parts(section.text):
        for number, line in _rows(part):
            if part.title == 'files':
                _, rest = _stat(line.split(' ', 3)[-1], number)
                owners[rest] = _int(line.split(' ', 1)[0], number)
            elif part.title == 'keys':
                if m := KEY.match(line):
                    keys.append((m[1], m[2], None if m[3] == '-' else m[3]))
                elif m := UNKNOWN_KEY.match(line):
                    keys.append((m[1], None, None))
                    if 'unknown key line' not in ctx.notes:
                        ctx.note('unknown key line')
                else:
                    raise ParseError(number, 'key line not understood')
            elif part.title == 'fingerprints' and (m := FINGERPRINT.match(line)):
                prints[m[3]] = (int(m[1]), m[2])
    names = _uid_names(ctx)
    for name, ktype, options in keys:
        file, _, line = name.rpartition('#')
        bits, fingerprint = prints.get(name, (None, None))
        uid = owners.get(file)
        ctx.add('key', (fingerprint or '-', name), {
            'file': file, 'line': int(line), 'owner_uid': uid, 'user': names.get(uid),
            'type': ktype, 'bits': bits, 'fingerprint': fingerprint, 'options': options})


@parser('base.sshd')
def sshd(section, ctx):
    """`sshd:S` {installed, running, settings}; keys lowercased, repeated keys as lists."""
    installed, running, settings = True, None, {}
    for part in parts(section.text):
        if part.title == 'sshd -T':
            for _, line in _rows(part):
                if line.strip() == 'not installed':
                    installed = False
                    continue
                m = SSHD_SETTING.match(line.strip())
                if m is None:
                    if 'unread sshd -T line' not in ctx.notes:
                        ctx.note('unread sshd -T line')
                    continue
                key, value = m[1].lower(), m[2] or ''
                old = settings.get(key)
                if old is None:
                    settings[key] = value
                else:
                    settings[key] = (old if isinstance(old, list) else [old]) + [value]
        elif part.title == 'running':
            rows = [text.strip() for _, text in _rows(part)]
            running = bool(rows) and rows != ['not running']
    ctx.add('sshd', (), {'installed': installed, 'running': running, 'settings': settings})


def _log_time(ctx, stamp):
    """(time, format): a syslog stamp read with the host clock, else kept raw."""
    if not stamp:
        return None, None
    if ctx.clock is not None:
        try:
            return ctx.clock.syslog_time(stamp), 'syslog'
        except ParseError:
            pass
    return stamp, 'raw'


@parser('base.auth_log')
def auth_log(section, ctx):
    """`login:S/<user>/<method>/<source>` {count} and `log_summary:S//var/log/auth.log`.

    The summary's `counts` hold failed {"<result> <method>": n}, sources, top_sources and
    top_users; a stamp the host clock cannot read is kept with format `raw`.
    """
    by_title = {p.title: p for p in parts(section.text)}
    if 'range' not in by_title:
        return
    span = {}
    for number, line in _rows(by_title['range']):
        key, _, value = line.partition(' ')
        if key not in ('first', 'last', 'lines'):
            raise ParseError(number, 'range line not understood')
        span[key] = _int(value, number) if key == 'lines' else value.strip()
    if 'accepted' in by_title:
        for number, line in _rows(by_title['accepted']):
            fields = line.split(' ')
            if len(fields) != 5 or fields[0] != 'accepted':
                raise ParseError(number, 'accepted line not understood')
            _, count, method, user, source = fields
            ctx.add('login', (user, method, source), {
                'user': user, 'method': method, 'source': source,
                'count': _int(count, number)})
    counts = {'failed': {}, 'sources': None, 'top_sources': [], 'top_users': []}
    if 'failed' in by_title:
        for number, line in _rows(by_title['failed']):
            fields = line.split(' ', 2)
            if fields[0] == 'sources' and len(fields) == 2:
                counts['sources'] = _int(fields[1], number)
            elif len(fields) != 3 or fields[0] not in ('failed', 'source', 'user'):
                raise ParseError(number, 'failed line not understood')
            elif fields[0] == 'failed':
                counts['failed'][fields[2]] = _int(fields[1], number)
            else:
                counts[f'top_{fields[0]}s'].append(
                    {fields[0]: fields[2], 'count': _int(fields[1], number)})
    first, first_format = _log_time(ctx, span.get('first'))
    last, last_format = _log_time(ctx, span.get('last'))
    ctx.add('log_summary', (AUTH_LOG,), {
        'kind': 'auth', 'files': None, 'bytes': None, 'first': first, 'last': last,
        'first_format': first_format, 'last_format': last_format,
        'lines': span.get('lines'), 'counts': counts, 'traffic': {}})


def _last_time(m):
    month = MONTHS.index(m[1]) + 1
    return f'{m[4]}-{month:02d}-{int(m[2]):02d}T{m[3]}'


def _last_login(line):
    """A `last -F -w -i` row as a login dict, or None when the row is not one."""
    start = LAST_TIME.search(line)
    if start is None:
        return None
    who = line[:start.start()].split()
    if len(who) < 3:
        return None
    end, state = None, None
    rest = line[start.end():].strip()
    if rest.startswith('- '):
        rest = rest[2:].strip()
        if m := LAST_TIME.match(rest):
            end = _last_time(m)
        else:
            state = rest.split()[0] if rest else None
    else:
        state = re.sub(r'\s*\([^()]*\)$', '', rest) or None
    return {'user': who[0], 'tty': ' '.join(who[1:-1]), 'source': who[-1],
            'start': _last_time(start), 'end': end, 'end_state': state}


@parser('base.sessions')
def sessions(section, ctx):
    """`sessions:S` {files, logins, current}; times host-local as printed.

    files [{path, bytes, modified}], logins [{user, tty, source, start, end, end_state}]
    (`end_state` like `still logged in` or `crash` when no end time), current [{user, tty,
    start, idle, pid, source}]. Unread `last` or `who` lines become a note.
    """
    files, logins, current = [], [], []
    for part in parts(section.text):
        for number, line in _rows(part):
            if part.title == 'files':
                size, _, rest = line.partition(' ')
                modified, path = _stat(rest, number)
                files.append({'path': path, 'bytes': _int(size, number), 'modified': modified})
            elif part.title == 'last':
                login = _last_login(line)
                if login is not None:
                    logins.append(login)
                elif line.strip() == 'no last':
                    ctx.note('no last')
                elif not LAST_BEGINS.match(line) and 'unread last line' not in ctx.notes:
                    ctx.note('unread last line')
            elif part.title == 'who':
                m = WHO.match(line)
                if m is None:
                    if 'unread who line' not in ctx.notes:
                        ctx.note('unread who line')
                    continue
                current.append({'user': m[1], 'tty': m[2], 'start': f'{m[3]}T{m[4]}',
                                'idle': m[5], 'pid': int(m[6]), 'source': m[7]})
    ctx.add('sessions', (), {'files': files, 'logins': logins, 'current': current})


@parser('base.histories')
def histories(section, ctx):
    """`history:S//<path>` {owner_uid, bytes, modified, lines}; lines kept as written.

    The top-commands part is ignored; a `## file` header without a path is skipped.
    """
    files, lines = {}, {}
    for part in parts(section.text):
        if part.title == 'files':
            for number, line in _rows(part):
                uid, size, rest = (line.split(' ', 2) + ['', ''])[:3]
                modified, path = _stat(rest, number)
                files[path] = (_int(uid, number), _int(size, number), modified)
        elif part.title.startswith(FILE) and part.title[len(FILE):].strip():
            lines.setdefault(part.title[len(FILE):], []).extend(part.lines)
    for path in list(files) + [p for p in lines if p not in files]:
        uid, size, modified = files.get(path, (None, None, None))
        ctx.add('history', (path,), {'owner_uid': uid, 'bytes': size, 'modified': modified,
                                     'lines': lines.get(path, [])})
