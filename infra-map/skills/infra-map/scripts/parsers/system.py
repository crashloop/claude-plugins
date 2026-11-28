"""System parsers: identity, tools, load, processes, counters, logs and integrity checks.

Host-scope probes fill `host:H`; the same probes in a container fill `container:H/C`. The
integrity probes become `check:S/<probe id>` facts. Errors carry fixed text only.
"""
import json
import re
from datetime import datetime, timezone

from facts import HostClock, ParseError, parts
from parsers import parser

UNIT = {'kB': 1024, 'B': 1}
FREQUENCIES = ('hourly', 'daily', 'weekly', 'monthly', 'yearly')
CHECKS = ('base.modules', 'base.pam', 'base.preload', 'base.startup', 'base.local_bin',
          'base.tmp', 'base.deleted_exe', 'base.hidden_pids', 'base.empty_pw')
# Fixed lines a probe prints when it cannot look; they become notes, not items.
FALLBACKS = ('no dpkg database', 'no /etc/shadow')
NUMBER_PARTS = ('count', 'tainted', 'total')
OS_RELEASE = re.compile(r'^([A-Z_]+)=(.*)$')
# mawk before d7d3e11 printed large sums as `9.9e+9`; six digits kept, precision loss accepted.
EXPONENT = re.compile(r'^\d+(\.\d+)?e\+\d+$')


def _int(text, line):
    try:
        return int(text)
    except ValueError:
        raise ParseError(line, 'expected an integer') from None


def _float(text, line):
    try:
        return float(text)
    except ValueError:
        raise ParseError(line, 'expected a number') from None


def _rows(part):
    """Yields `(line number, text)` of a part's non-blank lines."""
    for i, text in enumerate(part.lines):
        if text.strip():
            yield part.line + 1 + i, text


def _iso_utc(epoch, line):
    return datetime.fromtimestamp(_int(epoch, line), timezone.utc).strftime(
        '%Y-%m-%dT%H:%M:%SZ')


def _own(ctx, data):
    """Merges `data` into `host:H` on the host target, else into `container:H/C`."""
    if ctx.target == 'host':
        return ctx.facts.merge('host', ctx.host, (), data, ctx.src)
    name = ctx.target[len('container:'):]
    return ctx.facts.merge('container', ctx.host, (name,), data, ctx.src)


def _os_release(lines):
    values = {}
    for text in lines:
        match = OS_RELEASE.match(text.strip())
        if match:
            values[match[1]] = match[2].strip().strip('"\'')
    return {'id': values.get('ID'), 'version_id': values.get('VERSION_ID'),
            'pretty': values.get('PRETTY_NAME')}


@parser('base.identity')
def identity(section, ctx):
    """`base.identity`: host name, OS, kernel, boot, cores and the clock."""
    data = {}
    for part in parts(section.text):
        rows = list(_rows(part))
        first = rows[0][1].strip() if rows else None
        if part.title == 'hostname kernel':
            data['hostname'] = first
        elif part.title == 'hostname file':
            data['hostname_file'] = None if first == 'no /etc/hostname' else first
        elif part.title == 'os-release':
            data['os'] = _os_release(part.lines)
        elif part.title == 'kernel' and first:
            fields = first.split()
            if len(fields) < 4:
                raise ParseError(rows[0][0], 'bad uname line')
            data['kernel'] = {'release': fields[1], 'machine': fields[-1],
                              'version': ' '.join(fields[2:-1])}
        elif part.title == 'boot':
            for number, text in rows:
                fields = text.split()
                if fields[0] == 'btime' and len(fields) == 2:
                    data['boot'] = _iso_utc(fields[1], number)
                else:
                    data['uptime_s'] = int(_float(fields[0], number))
        elif part.title == 'cores' and first:
            data['cores'] = _int(first, rows[0][0])
    clock = HostClock.from_identity(section.text)
    if clock is not None:
        data.update(zone=clock.zone, utc_offset=clock.utc_offset,
                    clock=clock.local.isoformat())
    if ctx.target != 'host':
        data = {k: v for k, v in data.items()
                if k in ('hostname', 'os', 'zone', 'utc_offset', 'clock')}
    _own(ctx, data)


@parser('base.tools')
def tools(section, ctx):
    """`base.tools`: `name path` or `name -` per line."""
    found = {}
    for part in parts(section.text):
        for number, text in _rows(part):
            fields = text.split(None, 1)
            if len(fields) != 2:
                raise ParseError(number, 'bad tool line')
            found[fields[0]] = None if fields[1].strip() == '-' else fields[1].strip()
    _own(ctx, {'tools': found})


@parser('base.sysctl')
def sysctl(section, ctx):
    """`base.sysctl`: `/proc/sys/<path>:<value>` switches and the TCP socket count."""
    values = {}
    for part in parts(section.text):
        for number, text in _rows(part):
            if part.title == 'switches':
                path, _, value = text.partition(':')
                if not path.startswith('/proc/sys/'):
                    raise ParseError(number, 'bad sysctl line')
                value = value.strip()
                key = path[len('/proc/sys/'):].replace('/', '.')
                values[key] = int(value) if value.lstrip('-').isdigit() else value
            elif part.title == 'tcp sockets':
                # grep -c counts the header line of /proc/net/tcp too.
                values['tcp_sockets'] = max(_int(text.strip(), number) - 1, 0)
    _own(ctx, {'sysctl': values})


def _memory(part):
    for number, text in _rows(part):
        fields = text.split()
        if fields[0] == 'Mem:' and len(fields) > 1:
            return _int(fields[1], number)
        if fields[0] == 'MemTotal:' and len(fields) > 1:
            unit = UNIT.get(fields[2] if len(fields) > 2 else 'B')
            if unit is None:
                raise ParseError(number, 'bad memory unit')
            return _int(fields[1], number) * unit
    return None


def _ps_procps(part):
    """Rows of `ps -o pid,uid,pcpu,pmem,rss,etime,comm` after its header."""
    out = []
    for number, text in list(_rows(part))[1:]:
        fields = text.split(None, 6)
        if len(fields) != 7:
            raise ParseError(number, 'bad ps line')
        out.append({'pid': _int(fields[0], number), 'user': fields[1],
                    'cpu': _float(fields[2], number), 'mem': _float(fields[3], number),
                    'rss_bytes': _int(fields[4], number) * 1024, 'command': fields[6]})
    return out


def _ps_busybox(part):
    """Rows of busybox `ps -o pid,user,vsz,rss,comm` after its header."""
    out = []
    for number, text in list(_rows(part))[1:]:
        fields = text.split(None, 4)
        if len(fields) != 5:
            raise ParseError(number, 'bad ps line')
        out.append({'pid': _int(fields[0], number), 'user': fields[1], 'cpu': None,
                    'mem': None, 'command': fields[4]})
    return out


@parser('base.cpu_mem')
def cpu_mem(section, ctx):
    """`base.cpu_mem`: load average, memory total and the heaviest processes."""
    data, top = {}, {}
    for part in parts(section.text):
        if part.title == 'loadavg':
            for number, text in _rows(part):
                fields = text.split()
                if len(fields) < 3:
                    raise ParseError(number, 'bad loadavg line')
                data['load'] = [_float(f, number) for f in fields[:3]]
                break
        elif part.title == 'memory':
            total = _memory(part)
            if total is not None:
                # In a container, `mem_bytes` is docker's usage figure: keep the total apart.
                data['mem_bytes' if ctx.target == 'host' else 'mem_total_bytes'] = total
        elif part.title == 'by cpu':
            top['by_cpu'] = _ps_procps(part)
        elif part.title == 'by memory':
            top['by_mem'] = _ps_procps(part)
        elif part.title == 'processes':
            top = {'by_cpu': _ps_busybox(part), 'by_mem': []}
    _own(ctx, data)
    if top:
        top.setdefault('by_cpu', [])
        top.setdefault('by_mem', [])
        ctx.add('metric', ('top',), {'name': 'top', 'values': top})


@parser('base.proc_census')
def proc_census(section, ctx):
    """`base.proc_census`: the process total and `count user command` rows."""
    counts = {}
    for part in parts(section.text):
        for number, text in _rows(part):
            if part.title == 'total':
                ctx.add('metric', ('processes',), {
                    'name': 'processes', 'values': {'total': _int(text.strip(), number)}})
                break
            if part.title == 'per user and command':
                fields = text.split(None, 2)
                if len(fields) != 3:
                    raise ParseError(number, 'bad census line')
                key = (fields[1], fields[2])
                counts[key] = counts.get(key, 0) + _int(fields[0], number)
    for (user, command), count in counts.items():
        ctx.add('process', (user, command), {
            'user': user, 'user_kind': 'uid' if user.isdigit() else 'name',
            'command': command, 'count': count})


@parser('base.net_counters')
def net_counters(section, ctx):
    """`base.net_counters`: `/proc/net/dev` byte and packet counters per interface."""
    for part in parts(section.text):
        for number, text in _rows(part):
            name, colon, rest = text.partition(':')
            if not colon or '|' in name:
                continue  # the two header lines
            fields = rest.split()
            if len(fields) < 10:
                raise ParseError(number, 'bad counter line')
            ctx.merge('interface', (name.strip(),), {
                'rx_bytes': _int(fields[0], number), 'rx_packets': _int(fields[1], number),
                'tx_bytes': _int(fields[8], number), 'tx_packets': _int(fields[9], number)})


def _time_sync(part):
    services, sources, synced, unit = {}, [], None, None
    for _, text in _rows(part):
        text = text.strip()
        if text.startswith('Id='):
            unit = text[3:]
        elif text.startswith('ActiveState=') and unit is not None:
            services[unit] = text[len('ActiveState='):]
        elif text.startswith('timesyncd synchronized:'):
            synced = text.split(':', 1)[1].strip() == 'yes'
        elif text.startswith('/') and ':' in text:
            path, _, rest = text.partition(':')
            sources.append({'file': path, 'text': rest.strip()})
    return {'services': services, 'synchronized': synced, 'sources': sources}


def _agent_item(part, text):
    item = {'part': part.title, 'text': text}
    fields = text.split()
    if part.title == 'agents running' and len(fields) == 2 and fields[0].isdigit():
        item.update(name=fields[1], running=int(fields[0]))
    elif part.title == 'agents installed' and len(fields) == 2:
        item.update(name=fields[0], path=None if fields[1] == '-' else fields[1])
    elif part.title == 'history folders' and ' /' in text:
        item['path'] = text[text.index(' /') + 1:]
    return item


@parser('base.monitoring')
def monitoring(section, ctx):
    """`base.monitoring`: time sync, monitoring agents and vnstat JSON."""
    items = []
    for part in parts(section.text):
        if part.title == 'time sync':
            ctx.add('metric', ('time_sync',), {'name': 'time_sync', 'values': _time_sync(part)})
        elif part.title in ('agents running', 'agents installed', 'history folders'):
            items.extend(_agent_item(part, text) for _, text in _rows(part))
        elif part.title == 'vnstat':
            try:
                doc = json.loads('\n'.join(part.lines))
            except ValueError:
                doc = None
            if isinstance(doc, dict):
                ctx.add('metric', ('vnstat',), {'name': 'vnstat', 'values': doc})
            else:
                ctx.note('vnstat output is not JSON')
    ctx.add('check', ('base.monitoring',), {'items': items, 'count': len(items)})


def _logrotate(part):
    """Global logrotate settings (outside any block) and the number of files read."""
    files, depth, values = set(), 0, {'rotate': None, 'frequency': None, 'compress': None}
    for number, text in _rows(part):
        path, _, rest = text.partition(':')
        files.add(path)
        rest = rest.strip()
        if rest.endswith('{'):
            depth += 1
        elif rest == '}':
            depth = max(depth - 1, 0)
        elif depth == 0 and path == '/etc/logrotate.conf' and rest:
            word = rest.split()
            if word[0] == 'rotate' and len(word) == 2:
                values['rotate'] = _int(word[1], number)
            elif word[0] in FREQUENCIES:
                values['frequency'] = word[0]
            elif word[0] in ('compress', 'nocompress'):
                values['compress'] = word[0] == 'compress'
    values['files'] = len(files)
    return values


def _journald(part):
    """Active journald settings; a later drop-in line overrides an earlier one."""
    values = {}
    for _, text in _rows(part):
        _, _, rest = text.partition(':')
        key, eq, value = rest.strip().partition('=')
        if eq and not key.startswith('['):
            values[key.strip()] = value.strip()
    return values


@parser('base.logs')
def logs(section, ctx):
    """`base.logs`: logrotate and journald settings, and one summary per log folder."""
    for part in parts(section.text):
        if part.title == 'logrotate':
            ctx.add('metric', ('logrotate',), {'name': 'logrotate', 'values': _logrotate(part)})
        elif part.title == 'journald':
            ctx.add('metric', ('journald',), {'name': 'journald', 'values': _journald(part)})
        elif part.title == 'folders':
            exponent = False
            for number, text in _rows(part):
                fields = text.split('\t')
                if len(fields) != 5 or not fields[0].startswith('/'):
                    raise ParseError(number, 'bad folder line')
                counts = []
                for field in fields[1:3]:
                    if EXPONENT.match(field) and float(field) < float('inf'):
                        exponent = True
                        counts.append(int(float(field)))
                    else:
                        counts.append(_int(field, number))
                ctx.add('log_summary', (fields[0],), {
                    'kind': 'folder', 'files': counts[0], 'bytes': counts[1],
                    'first': _iso_utc(fields[3], number), 'last': _iso_utc(fields[4], number)})
            if exponent:
                ctx.note('folders: exponent byte counts')


def _path_after_space(text):
    """The path of a row whose last field is an absolute path (it may hold spaces)."""
    return text[text.index(' /') + 1:] if ' /' in text else None


def _named(probe, part, text, number):
    """The named fields of one check row (see the item's decisions), or {}."""
    fields = text.split()
    if probe == 'base.deleted_exe':
        rest = text.split(None, 1)[1] if len(fields) > 1 else ''
        exe, mark, args = rest.partition(' (deleted) ')
        if mark:
            exe += ' (deleted)'
        else:
            exe, _, args = rest.partition(' ')
        return {'pid': _int(fields[0], number), 'exe': exe, 'args': args}
    if probe == 'base.tmp' and part in ('executables', 'newest'):
        return {'path': _path_after_space(text)}
    if probe == 'base.local_bin':
        cols = text.split('\t')
        if len(cols) >= 5:
            return {'path': cols[4]}
        path = _path_after_space(text)
        if path is not None and text.startswith('l'):
            path = path.split(' -> ', 1)[0]
        return {'path': path}
    if probe == 'base.hidden_pids' and fields[0] == 'hidden' and len(fields) == 2:
        return {'pid': _int(fields[1], number)}
    if probe == 'base.empty_pw' and fields[0] == 'empty' and len(fields) == 2:
        return {'user': fields[1]}
    return {}


def _count_row(text, number):
    """`count <name> <n>` rows of hidden_pids and empty_pw: (name, n), or None."""
    fields = text.split()
    if len(fields) == 3 and fields[0] == 'count':
        return fields[1], _int(fields[2], number)
    return None


@parser(*CHECKS)
def check(section, ctx):
    """An integrity probe: one item per printed row, single numbers to `values`."""
    items, values = [], {}
    busybox_tmp = False
    for part in parts(section.text):
        for number, text in _rows(part):
            if text.strip() in FALLBACKS:
                ctx.note(text.strip())
                continue
            if section.probe == 'base.preload' and text.strip() == 'none':
                continue
            if part.title in NUMBER_PARTS:
                values[part.title] = _int(text.strip(), number)
                continue
            counted = _count_row(text, number)
            if counted is not None:
                values[counted[0]] = counted[1]
                continue
            if section.probe == 'base.tmp' and part.title == 'counts':
                busybox_tmp = busybox_tmp or text.split()[-1] == 'all'
            item = {'part': part.title, 'text': text}
            item.update(_named(section.probe, part.title, text, number))
            items.append(item)
    if busybox_tmp:
        ctx.note('busybox form: counts without entry types, /dev/shm not listed')
    data = {'items': items, 'count': len(items)}
    if values:
        data['values'] = values
    ctx.add('check', (section.probe,), data)
    if section.probe == 'base.empty_pw':
        for item in items:
            if 'user' in item:
                ctx.merge('user', (item['user'],), {'empty_password': True})
