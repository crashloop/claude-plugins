"""Job parsers: cron tables, timers, the at queue, anacron, systemd, sysv and supervisor."""
import hashlib
import re

from facts import ParseError, fact_id, parts
from parsers import parser

VARIABLE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=')
# Five schedule fields or an @word, kept with their own spacing, then the rest.
SCHEDULE = re.compile(r'^\s*(@[a-z]+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(\S.*)$')
USER_COMMAND = re.compile(r'^(\S+)\s+(\S.*)$')
SYSTEM_TABLES = ('/etc/crontab', '/etc/cron.d/')
STAMP = re.compile(r'(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)')
LISTING = re.compile(r'^(\S+) (\d+) (\d+) (\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)\S* \S+ (/.*)$')
ACCESS = re.compile(r'^(\d+) ([0-7]+) (\d+) (/.*)$')
ANACRON = re.compile(r'^\s*(\S+)\s+(\d+)\s+(\S+)\s+(\S.*)$')
UNIT_ROW = re.compile(r'^[\s●*]*(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$')
UNIT_DIRS = ('/etc/systemd/system', '/lib/systemd/system', '/usr/lib/systemd/system')
SUPERVISOR_STATES = ('RUNNING', 'STOPPED', 'STARTING', 'BACKOFF', 'STOPPING', 'EXITED',
                     'FATAL', 'UNKNOWN')
STATUS_ROW = re.compile(r'^(\S+)\s+(' + '|'.join(SUPERVISOR_STATES) + r')\b')
NO_JOB = {'schedule': None, 'user': None, 'command': None, 'file': None}


def _hex(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()[:12]


def _rows(part):
    """(line number, text) of each line of a part."""
    return [(part.line + 1 + i, text) for i, text in enumerate(part.lines)]


def _add_check(ctx, items):
    ctx.add('check', (ctx.probe,), {'items': items, 'count': len(items)})


def _add_counted(ctx, kind, jobs):
    """Adds jobs keyed by hash text, `copies` counting equal lines."""
    for key, (data, copies) in jobs.items():
        ctx.add('job', (kind, _hex(key)), dict(data, copies=copies))


def _count(jobs, key, data):
    old = jobs.get(key)
    jobs[key] = (data, 1 if old is None else old[1] + 1)


def _cron_table(ctx, part, jobs, items):
    for number, line in _rows(part):
        file, sep, text = line.partition(':')
        if not sep or not file.startswith('/'):
            raise ParseError(number, 'cron table line without file')
        var = VARIABLE.match(text)
        if var:
            items.append({'part': part.title, 'text': text, 'file': file, 'name': var[1]})
            continue
        m = SCHEDULE.match(text)
        system = file == SYSTEM_TABLES[0] or file.startswith(SYSTEM_TABLES[1])
        user = command = None
        if m and system and (um := USER_COMMAND.match(m[2])):
            user, command = um[1], um[2]
        elif m and not system:
            user, command = file.rsplit('/', 1)[1], m[2]
        if command is None:
            items.append({'part': part.title, 'text': text, 'file': file})
            if 'unreadable cron line' not in ctx.notes:
                ctx.note('unreadable cron line')
            continue
        _count(jobs, f'{file}\n{text}', {'kind': 'cron', 'schedule': m[1], 'user': user,
                                          'command': command, 'file': file})


def _stat_item(part, line):
    item = {'part': part.title, 'text': line}
    if part.title == 'listings' and (m := LISTING.match(line)):
        item.update(mode=m[1], uid=int(m[2]), bytes=int(m[3]), modified=f'{m[4]}T{m[5]}',
                    path=m[6])
    elif part.title == 'access' and (m := ACCESS.match(line)):
        item.update(uid=int(m[1]), mode=m[2], bytes=int(m[3]), path=m[4])
    return item


@parser('base.cron')
def cron(section, ctx):
    """Cron jobs of system and user tables; variables, listings and access as check items."""
    jobs, items = {}, []
    for part in parts(section.text):
        if part.title == 'tables':
            _cron_table(ctx, part, jobs, items)
        elif part.title in ('listings', 'access'):
            items.extend(_stat_item(part, line) for line in part.lines if line.strip())
    _add_counted(ctx, 'cron', jobs)
    _add_check(ctx, items)


def _timers(ctx, part):
    lines = part.lines
    head = next((i for i, line in enumerate(lines) if line.startswith('NEXT ')), None)
    if head is None:
        if any(line.strip() for line in lines):
            ctx.note('timers table missing')
        return
    last_col = lines[head].find('LAST')
    for line in lines[head + 1:]:
        if not line.strip():
            break
        tokens = line.split()
        if len(tokens) < 2:
            continue
        times = {'next': None, 'last': None}
        for m in STAMP.finditer(line):
            times['next' if m.start() < last_col else 'last'] = f'{m[1]}T{m[2]}'
        unit, activates = tokens[-2], tokens[-1]
        ctx.add('job', ('timer', _hex(unit)), dict(
            NO_JOB, kind='timer', unit=unit, activates=activates, **times))


def _anacron(ctx, part, items):
    jobs = {}
    for number, line in _rows(part):
        if not line.strip():
            continue
        if var := VARIABLE.match(line):
            items.append({'part': part.title, 'text': line, 'name': var[1]})
            continue
        m = ANACRON.match(line)
        if not m:
            raise ParseError(number, 'bad anacrontab line')
        _count(jobs, line, {'kind': 'anacron', 'schedule': m[1], 'delay': int(m[2]),
                            'name': m[3], 'user': 'root', 'command': m[4],
                            'file': '/etc/anacrontab'})
    _add_counted(ctx, 'anacron', jobs)


@parser('base.timers')
def timers(section, ctx):
    """systemd timers, the at queue count and anacrontab jobs; anacron variables as items."""
    items = []
    for part in parts(section.text):
        if part.title == 'timers':
            _timers(ctx, part)
        elif part.title == 'at queue':
            text = ' '.join(part.lines).strip()
            if text == 'no atq':
                ctx.note('no atq')
            elif text.isdigit():
                ctx.add('job', ('at', '-'), dict(NO_JOB, kind='at', count=int(text)))
            else:
                raise ParseError(part.line, 'bad at queue count')
        elif part.title == 'anacrontab':
            _anacron(ctx, part, items)
    _add_check(ctx, items)


def _table_rows(part):
    """Rows of a systemctl table: after the header line, up to the first blank line."""
    lines = part.lines
    head = next((i for i, line in enumerate(lines) if line.lstrip().startswith('UNIT ')), None)
    if head is None:
        return None
    out = []
    for line in lines[head + 1:]:
        if not line.strip():
            break
        out.append(line)
    return out


@parser('base.units')
def units(section, ctx):
    """systemd units: running and failed services with their state, enabled unit files."""
    units, enabled = {}, None
    for part in parts(section.text):
        rows = _table_rows(part)
        if rows is None:
            continue
        if part.title == 'enabled':
            enabled = {line.split()[0] for line in rows}
            continue
        for line in rows:
            m = UNIT_ROW.match(line)
            if m and part.title in ('running', 'failed'):
                units[m[1]] = {'state': m[4], 'active': m[3], 'load': m[2],
                               'description': m[5].strip()}
    for name in enabled or ():
        units.setdefault(name, {'state': None})
    for name, data in sorted(units.items()):
        if enabled is not None:
            data['enabled'] = name in enabled
        ctx.merge('unit', ('systemd', name), dict(data, manager='systemd'))


def _unowned(ctx, part, items):
    for number, line in _rows(part):
        date, _, path = line.partition(' ')
        if not path.startswith('/'):
            raise ParseError(number, 'bad unowned line')
        folder, name = path.rsplit('/', 1)
        manager = 'sysv' if folder == '/etc/init.d' else (
            'systemd' if folder in UNIT_DIRS else None)
        fact = manager and ctx.facts.get(fact_id('unit', ctx.scope, manager, name))
        if manager is None or (fact and 'file' in fact['data']):
            items.append({'part': part.title, 'text': line, 'path': path, 'modified': date})
            continue
        ctx.merge('unit', (manager, name), {'manager': manager, 'packaged': False,
                                            'file': path, 'modified': date})


@parser('base.unowned_units')
def unowned_units(section, ctx):
    """Unit files and init scripts no package owns; other files and rc.local as items."""
    sections = parts(section.text)
    if not any(part.title == 'unowned' for part in sections):
        if any('no dpkg database' in line for part in sections for line in part.lines):
            ctx.note('no dpkg database')
        return
    items = []
    for part in sections:
        if part.title == 'unowned':
            _unowned(ctx, part, items)
        elif part.title == 'rc.local':
            items.extend({'part': part.title, 'text': line} for line in part.lines
                         if line.strip())
    _add_check(ctx, items)


def _programs(part, items):
    """Program sections by name; lines of other kept sections become items."""
    programs, current, header = {}, None, None
    for number, line in _rows(part):
        file, sep, text = line.partition(': ')
        if not sep:
            raise ParseError(number, 'supervisor line without file')
        text = text.strip()
        if text.startswith('['):
            header = text.strip('[]').strip()
            kind, _, name = header.partition(':')
            current = None
            if kind == 'program' and name:
                current = programs.setdefault(name, {
                    'manager': 'supervisor', 'command': None, 'user': None,
                    'autostart': None, 'file': file})
                continue
        if current is not None:
            key, _, value = text.partition('=')
            key, value = key.strip(), value.strip()
            if key in ('command', 'user'):
                current[key] = value
            elif key == 'autostart':
                current[key] = {'true': True, 'false': False}.get(value.lower(), value)
        elif header is not None:
            items.append({'part': part.title, 'text': text, 'file': file, 'section': header})
    return programs


def _status(ctx, part, programs):
    states, unread = {}, False
    for line in part.lines:
        m = STATUS_ROW.match(line)
        if not m:
            unread = unread or bool(line.strip())
            continue
        group, _, proc = m[1].partition(':')
        name = proc if proc in programs else group
        states.setdefault(name, []).append(m[2])
    if unread and not states:
        ctx.note('status not read')
    for name, seen in states.items():
        data = programs.setdefault(name, {'manager': 'supervisor'})
        data.update(state=seen[0] if len(set(seen)) == 1 else 'MIXED', processes=len(seen))


@parser('svc.supervisor')
def supervisor(section, ctx):
    """supervisord programs with their status; group, include and other sections as items."""
    programs, items = {}, []
    for part in parts(section.text):
        if part.title == 'programs':
            programs = _programs(part, items)
        elif part.title == 'status':
            _status(ctx, part, programs)
    for name, data in sorted(programs.items()):
        ctx.merge('unit', ('supervisor', name), data)
    _add_check(ctx, items)
