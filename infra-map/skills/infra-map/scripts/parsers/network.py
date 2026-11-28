"""Parsers of the network probes: addresses, listeners, connections and firewall chains.

`listener_ports` gives the binds of a scope's listeners, for testing them from outside.
"""
import ipaddress
import json
import re

from facts import ParseError, fact_id, parts
from parsers import parser

SYSTEMD_RESOLV = '/run/systemd/resolve/resolv.conf'
IP_LINK = re.compile(r'^\d+: ([^:@\s]+)(?:@\S+)?: <')
IP_STATE = re.compile(r'\bstate (\S+)')
USERS = re.compile(r'users:\((.*)\)')
USER_NAME = re.compile(r'\("([^"]*)"')
# iptables -S -v prints ` -c <packets> <bytes>`; a rerun must not show the rules as changed.
IPT_COUNTERS = re.compile(r'^\[\d+:\d+\] | -c \d+ \d+(?= |$)')
NFT_COUNTERS = re.compile(r'\bcounter packets \d+ bytes \d+')
NFT_TABLE = re.compile(r'table (\S+) (\S+) \{$')
NFT_CHAIN = re.compile(r'chain (\S+) \{$')
NFT_POLICY = re.compile(r'\bpolicy (\w+);')
# Rows the connections probe keeps (`head -n`), per part.
CONN_CAP = {'count process peer port': 100, 'proc established': 500}
LISTEN_STATE = {'tcp': '0A', 'udp': '07'}
# Some ss builds print Netid and State with no space between them: `tcpLISTEN`.
SS_GLUED = re.compile(r'^(tcp|udp)([A-Z][A-Z-]*)$')


def _numbered(part):
    """(line number, line) of a part's non-blank lines."""
    return [(part.line + i, line) for i, line in enumerate(part.lines, 1) if line.strip()]


def _address(text):
    """An address as printed by ss or ip, without brackets, zone or IPv4-mapped prefix."""
    if text.startswith('[') and ']' in text:
        text = text[1:text.index(']')]
    text = text.split('%', 1)[0]
    if text.lower().startswith('::ffff:') and '.' in text:
        text = text[len('::ffff:'):]
    return text


def _hex_address(text, line):
    """An address of /proc/net/tcp*, udp*: 32-bit words in host (little-endian) order."""
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raise ParseError(line, 'bad hex address') from None
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    if len(raw) == 16:
        ip = ipaddress.IPv6Address(b''.join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
        return str(ip.ipv4_mapped or ip)
    raise ParseError(line, 'bad hex address')


def _proc_socket(line, number):
    """(file name, local address, local port, remote address, remote port, state)."""
    path, _, rest = line.partition(':')
    fields = rest.split()
    if len(fields) < 4 or ':' not in fields[1] or ':' not in fields[2]:
        raise ParseError(number, 'bad /proc/net line')
    (laddr, lport), (raddr, rport) = (f.split(':', 1) for f in fields[1:3])
    try:
        lport, rport = int(lport, 16), int(rport, 16)
    except ValueError:
        raise ParseError(number, 'bad /proc/net port') from None
    return (path.rsplit('/', 1)[-1], _hex_address(laddr, number), lport,
            _hex_address(raddr, number), rport, fields[3])


def _json(part):
    """The part's JSON list, or None when the part is the plain-text fallback."""
    body = '\n'.join(part.lines).strip()
    if not body.startswith('['):
        return None
    try:
        value = json.loads(body)
    except ValueError:
        raise ParseError(part.line + 1, f'{part.title}: bad JSON') from None
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise ParseError(part.line + 1, f'{part.title}: not a list of objects')
    return value


def _new_iface(ifaces, name):
    return ifaces.setdefault(name, {'addresses': [], 'state': None})


def _ip_addr(part, ifaces):
    items = _json(part)
    if items is not None:
        for item in items:
            name = item.get('ifname')
            if not name:
                raise ParseError(part.line + 1, 'addr: interface without a name')
            iface = _new_iface(ifaces, name)
            iface['state'] = item.get('operstate')
            iface['addresses'] += [f'{a["local"]}/{a["prefixlen"]}'
                                   for a in item.get('addr_info', [])
                                   if 'local' in a and 'prefixlen' in a]
        return
    iface = None
    for number, line in _numbered(part):
        link = IP_LINK.match(line)
        if link:
            iface = _new_iface(ifaces, link.group(1))
            state = IP_STATE.search(line)
            iface['state'] = state.group(1) if state else None
            continue
        words = line.split()
        if words[0] in ('inet', 'inet6') and len(words) > 1:
            if iface is None:
                raise ParseError(number, 'addr: address before any interface')
            iface['addresses'].append(words[1])


def _ip_route(part):
    """The first default route of `ip route` (JSON or plain) as {gateway, dev}, or None."""
    items = _json(part)
    if items is not None:
        for item in items:
            if item.get('dst') == 'default':
                return {'gateway': item.get('gateway'), 'dev': item.get('dev')}
        return None
    for _, line in _numbered(part):
        words = line.split()
        if words[0] == 'default':
            opts = dict(zip(words[1::2], words[2::2]))
            return {'gateway': opts.get('via'), 'dev': opts.get('dev')}
    return None


def _proc_route(part, ifaces):
    """Interfaces and the default route (lowest metric) of /proc/net/route."""
    best = None
    for number, line in _numbered(part):
        fields = line.split()
        if fields[0] == 'Iface':
            continue
        if len(fields) < 8:
            raise ParseError(number, 'proc route: short line')
        _new_iface(ifaces, fields[0])
        if fields[1] == '00000000' and fields[7] == '00000000':
            try:
                metric = int(fields[6])
            except ValueError:
                raise ParseError(number, 'proc route: bad metric') from None
            if best is None or metric < best[0]:
                gateway = _hex_address(fields[2], number)
                best = (metric, {'gateway': None if gateway == '0.0.0.0' else gateway,
                                 'dev': fields[0]})
    return best[1] if best else None


def _if_inet6(part, ifaces):
    """IPv6 addresses of /proc/net/if_inet6 (plain network-order hex)."""
    for number, line in _numbered(part):
        fields = line.split()
        try:
            address = ipaddress.IPv6Address(bytes.fromhex(fields[0]))
            prefix = int(fields[2], 16)
        except (ValueError, IndexError):
            raise ParseError(number, 'proc if_inet6: bad line') from None
        if len(fields) < 6:
            raise ParseError(number, 'proc if_inet6: short line')
        _new_iface(ifaces, fields[5])['addresses'].append(f'{address}/{prefix}')


def _nameservers(part):
    """Name servers of the systemd-resolved upstream file when it lists any, else resolv.conf.

    The systemd file holds the real upstreams behind the 127.0.0.53 stub.
    """
    by_file = {}
    for number, line in _numbered(part) if part else ():
        path, sep, rest = line.partition(':')
        if not sep:
            raise ParseError(number, 'resolv: line without a file name')
        words = rest.split()
        if len(words) > 1 and words[0] == 'nameserver':
            by_file.setdefault(path, []).append(words[1])
    return by_file.get(SYSTEMD_RESOLV) or by_file.get('/etc/resolv.conf') or []


def _merge_on_scope(ctx, data):
    """Merges data on `host:H` for the host target, on `container:H/C` for a container."""
    if ctx.target == 'host':
        ctx.merge('host', (), data)
    else:
        name = ctx.target[len('container:'):]
        ctx.facts.merge('container', ctx.host, (name,), data, ctx.src)


@parser('base.addresses')
def addresses(section, ctx):
    """Interfaces (addresses, state), the default route and the name servers."""
    ifaces, route, resolv = {}, None, None
    for part in parts(section.text):
        if part.title == 'addr':
            _ip_addr(part, ifaces)
        elif part.title == 'route':
            route = _ip_route(part)
        elif part.title == 'proc route':
            route = _proc_route(part, ifaces)
        elif part.title == 'proc if_inet6':
            _if_inet6(part, ifaces)
        elif part.title == 'resolv':
            resolv = part
    for name, data in ifaces.items():
        ctx.merge('interface', (name,), data)
    _merge_on_scope(ctx, {'nameservers': _nameservers(resolv), 'default_route': route})


def _ss_listener(line, number):
    fields = line.split()
    if fields[0] == 'Netid':
        return None
    glued = SS_GLUED.match(fields[0])
    if glued:
        fields[0:1] = glued.groups()
    if len(fields) < 6 or fields[0] not in LISTEN_STATE or ':' not in fields[4]:
        raise ParseError(number, 'ss: bad line')
    address, _, port = fields[4].rpartition(':')
    if not port.isdigit():
        raise ParseError(number, 'ss: bad port')
    users = USERS.search(line)
    names = USER_NAME.findall(users.group(1)) if users else []
    return fields[0], _address(address), int(port), names


def _proc_listener(line, number):
    name, address, port, _, _, state = _proc_socket(line, number)
    proto = name.rstrip('6')
    if proto not in LISTEN_STATE:
        raise ParseError(number, 'proc: unknown file')
    if state != LISTEN_STATE[proto]:
        return None
    return proto, address, port, []


@parser('base.listeners')
def listeners(section, ctx):
    """One `listener:S/<proto>/<port>` per protocol and port, over all its binds."""
    binds = {}
    for part in parts(section.text):
        read = {'ss': _ss_listener, 'proc': _proc_listener}.get(part.title)
        if read is None:
            continue
        for number, line in _numbered(part):
            got = read(line, number)
            if got is None:
                continue
            proto, address, port, names = got
            addrs, procs = binds.setdefault((proto, port), (set(), set()))
            addrs.add(address)
            procs.update(names)
    for (proto, port), (addrs, procs) in sorted(binds.items()):
        ctx.add('listener', (proto, port), {
            'proto': proto, 'port': port, 'addresses': sorted(addrs),
            'process': sorted(procs), 'user': None})


def listener_ports(facts, scope):
    """Every bind of every listener of one scope.

    Args:
        facts: The `facts.FactSet`.
        scope: `<host>` or `<host>/<container>`.

    Returns:
        Sorted `(address, proto, port)` tuples.
    """
    out = []
    for fid, fact in facts.of_type('listener'):
        data = fact['data']
        if fid == fact_id('listener', scope, data['proto'], data['port']):
            out.extend((address, data['proto'], data['port']) for address in data['addresses'])
    return sorted(out)


def _ss_connection(line, number, _ports):
    words = line.split()
    if len(words) < 4 or not words[0].isdigit():
        raise ParseError(number, 'connections: bad line')
    side, _, port = words[-1].partition(':')
    if side not in ('local', 'remote') or not port.isdigit():
        raise ParseError(number, 'connections: bad port')
    # The process name (ss users:) may hold spaces: it is every word between count and peer.
    name = ' '.join(words[1:-2])
    process = None if name == '-' else name
    return process, _address(words[-2]), side, int(port), int(words[0])


def _proc_connection(line, number, ports):
    _, _, lport, raddr, rport, state = _proc_socket(line, number)
    if state != '01':
        return None
    if lport in ports:
        return None, raddr, 'local', lport, 1
    return None, raddr, 'remote', rport, 1


@parser('base.connections')
def connections(section, ctx):
    """Established TCP connections counted by process, peer, side and service port."""
    ports = {port for _, proto, port in listener_ports(ctx.facts, ctx.scope) if proto == 'tcp'}
    counts = {}
    for part in parts(section.text):
        read = {'count process peer port': _ss_connection,
                'proc established': _proc_connection}.get(part.title)
        if read is None:
            continue
        rows = _numbered(part)
        if len(rows) >= CONN_CAP[part.title]:
            ctx.note('connections: list capped')
        for number, line in rows:
            got = read(line, number, ports)
            if got is not None:
                key = got[:4]
                counts[key] = counts.get(key, 0) + got[4]
    for (process, peer, side, port), count in counts.items():
        ctx.add('connection', (process or '-', peer, side, port), {
            'process': process, 'peer': peer, 'side': side, 'port': port, 'count': count})


def _iptables(ctx, part, tool, table):
    chains, other = {}, False
    for _, line in _numbered(part):
        line = IPT_COUNTERS.sub('', line.strip())
        words = line.split()
        if line.startswith('#'):
            continue
        if words[0] in ('-P', '-N', '-A') and len(words) > 1:
            chain = chains.setdefault(words[1], {'policy': None, 'rules': []})
            if words[0] == '-P' and len(words) > 2:
                chain['policy'] = words[2]
            elif words[0] == '-A':
                chain['rules'].append(line)
        else:
            other = True
    if other:
        ctx.note(f'{tool} {table}: ' + ('unread lines' if chains else 'not listed'))
    for name, chain in chains.items():
        ctx.add('firewall', (tool, table, name), {
            'tool': tool, 'table': table, 'chain': name, **chain})


def _ufw(ctx, part):
    rows = _numbered(part)
    if not rows or not rows[0][1].startswith('Status:'):
        ctx.note('ufw: not listed')
        return
    data = {'tool': 'ufw', 'table': 'status', 'chain': None,
            'active': rows[0][1].split(':', 1)[1].strip() == 'active',
            'policy': None, 'rules': []}
    in_rules = False
    for _, line in rows[1:]:
        if in_rules:
            data['rules'].append(line.rstrip())
        elif line.startswith('Default:'):
            data['policy'] = line.split(':', 1)[1].strip()
        elif line.startswith('--'):
            in_rules = True
    ctx.add('firewall', ('ufw', 'status', '-'), data)


def _nft(ctx, part):
    """Chains of `nft list ruleset`; sets, maps and other table blocks are skipped."""
    chains, table, chain, depth, skip, pending, last = {}, None, None, 0, 0, None, part.line
    for number, raw in _numbered(part):
        last = number
        line = NFT_COUNTERS.sub('counter', raw.strip())
        balance = line.count('{') - line.count('}')
        if pending is not None:
            pending[1].append(line)
            pending[0] += balance
            if pending[0] <= 0:
                chain['rules'].append(' '.join(pending[1]))
                pending = None
        elif skip:
            skip += balance
        elif line.startswith('#'):
            continue
        elif depth == 0:
            found = NFT_TABLE.match(line)
            if not found:
                if not chains and table is None:
                    ctx.note('nft: not listed')
                    return
                raise ParseError(number, 'nft: bad table line')
            table, depth = f'{found.group(1)}.{found.group(2)}', 1
        elif depth == 1:
            found = NFT_CHAIN.match(line)
            if line == '}':
                depth = 0
            elif found:
                chain = chains.setdefault((table, found.group(1)),
                                          {'policy': None, 'rules': []})
                depth = 2
            elif balance > 0:
                skip = balance
        elif line == '}':
            depth = 1
        elif line.startswith('type ') and ' hook ' in line:
            policy = NFT_POLICY.search(line)
            chain['policy'] = policy.group(1) if policy else None
        elif balance > 0:
            pending = [balance, [line]]
        else:
            chain['rules'].append(line)
    for (tname, name), data in chains.items():
        ctx.add('firewall', ('nft', tname, name), {
            'tool': 'nft', 'table': tname, 'chain': name, **data})
    if depth or skip or pending is not None:
        raise ParseError(last, 'nft: ruleset cut')


@parser('base.firewall')
def firewall(section, ctx):
    """Chains of iptables and ip6tables (filter, nat), ufw status and the nft ruleset."""
    for part in parts(section.text):
        tool, _, table = part.title.partition(' ')
        if tool in ('iptables', 'ip6tables') and table in ('filter', 'nat'):
            _iptables(ctx, part, tool, table)
        elif part.title == 'ufw':
            _ufw(ctx, part)
        elif part.title == 'nft':
            _nft(ctx, part)
