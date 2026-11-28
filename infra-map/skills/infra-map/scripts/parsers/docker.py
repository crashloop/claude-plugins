"""Docker parsers: containers, images, volumes, networks and the docker version.

Each container key has one owning probe, so probes read seconds apart never set one key
to two values: containers (name, image, state, streamed), inspect (image_id, created,
started, restart, networks, ports, mounts), layers (size_rw), stats (cpu_pct, mem_bytes),
env (env_names, never values).
"""
import json
import re
from datetime import datetime, timezone

from facts import ParseError, parts
from parsers import parser

DECIMAL = {'B': 1, 'kB': 1000, 'MB': 1000 ** 2, 'GB': 1000 ** 3, 'TB': 1000 ** 4,
           'PB': 1000 ** 5}
BINARY = {'B': 1, 'KiB': 1024, 'MiB': 1024 ** 2, 'GiB': 1024 ** 3, 'TiB': 1024 ** 4,
          'PiB': 1024 ** 5}
SIZE = re.compile(r'^(\d+(?:\.\d+)?(?:e[+-]?\d+)?)\s*([A-Za-z]+)\Z')
TIME = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:\d\d)\Z')
IMAGE_ID = re.compile(r'^[0-9a-f]{12}')
COLUMN = re.compile(r'\S+(?: \S+)*')
ENV = re.compile(r'^IMENV (\S+) ([^=]+)')
TABLES = ('Images space usage:', 'Local Volumes space usage:')


def _lines(section):
    """(line number, text) of each non-blank line of a section without `## ` parts."""
    text = section.text.decode('utf-8', errors='replace').split('\n')
    return [(n, line) for n, line in enumerate(text, 1) if line.strip()]


def _object(number, line):
    try:
        obj = json.loads(line)
    except ValueError:
        obj = None
    if not isinstance(obj, dict):
        raise ParseError(number, 'not a JSON object')
    return obj


def _size(text, units, number):
    """Bytes of a docker size (`1.09kB`, `10.5MiB`); None for `N/A` or `--`."""
    text = text.strip()
    if text in ('N/A', '--', ''):
        return None
    m = SIZE.match(text)
    if not m or m[2] not in units:
        raise ParseError(number, 'bad size')
    return int(round(float(m[1]) * units[m[2]]))


def _time(text, number):
    """A docker time as `YYYY-MM-DDTHH:MM:SSZ`; None for docker's zero time."""
    if not text or text.startswith('0001-01-01'):
        return None
    m = TIME.match(text)
    if not m:
        raise ParseError(number, 'bad time')
    if m[2] == 'Z':
        return m[1] + 'Z'
    when = datetime.strptime(m[1] + m[2].replace(':', ''), '%Y-%m-%dT%H:%M:%S%z')
    return when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _merge(ctx, name, data):
    ctx.merge('container', (name,), {'name': name, **data})


def _name(obj, key, number):
    name = obj.get(key)
    if not isinstance(name, str) or not name.strip('/'):
        raise ParseError(number, 'no container name')
    # `docker ps` Names may list legacy link aliases (`app/db,db`); inspect uses `db`.
    names = [n.lstrip('/') for n in name.split(',')]
    return next((n for n in names if n and '/' not in n), names[0])


@parser('docker.containers')
def containers(section, ctx):
    """`docker ps -a` JSON lines: name, image, state, streamed."""
    for number, line in _lines(section):
        obj = _object(number, line)
        name = _name(obj, 'Names', number)
        _merge(ctx, name, {'image': obj.get('Image'), 'state': obj.get('State'),
                           'streamed': f'container:{name}' in ctx.targets})
    for target in sorted(ctx.targets):
        if target.startswith('container:'):
            _merge(ctx, target[len('container:'):], {'streamed': True})


def _ports(mapping, number):
    out = []
    for key, binds in (mapping or {}).items():
        port, _, proto = key.partition('/')
        if not port.isdigit():
            raise ParseError(number, 'bad port')
        for bind in binds or ():
            host_port = bind.get('HostPort') or ''
            if host_port and not host_port.isdigit():
                raise ParseError(number, 'bad port')
            out.append({'host_ip': bind.get('HostIp', ''),
                        'host_port': int(host_port) if host_port else None,
                        'port': int(port), 'proto': proto or 'tcp'})
    return sorted(out, key=lambda p: (p['port'], p['proto'], p['host_ip'],
                                      -1 if p['host_port'] is None else p['host_port']))


@parser('docker.inspect')
def inspect(section, ctx):
    """`docker inspect` JSON lines: image_id, times, restart, networks, ports, mounts."""
    dropped = False
    for number, line in _lines(section):
        if line.startswith('line dropped:'):
            dropped = True
            continue
        obj = _object(number, line)
        name = _name(obj, 'Name', number)
        state = obj.get('State') or {}
        host = obj.get('HostConfig') or {}
        net = obj.get('NetworkSettings') or {}
        live = net.get('Ports') if state.get('Running') else host.get('PortBindings')
        mounts = [{'type': m.get('Type'), 'source': m.get('Source'),
                   'destination': m.get('Destination'), 'rw': bool(m.get('RW'))}
                  for m in obj.get('Mounts') or ()]
        _merge(ctx, name, {
            'image_id': obj.get('Image'),
            'created': _time(obj.get('Created'), number),
            'started': _time(state.get('StartedAt'), number),
            'restart': (host.get('RestartPolicy') or {}).get('Name') or None,
            'networks': {k: (v or {}).get('IPAddress') or None
                         for k, v in (net.get('Networks') or {}).items()},
            'ports': _ports(live, number),
            'mounts': sorted(mounts, key=lambda m: str(m['destination']))})
    if dropped:
        ctx.note('inspect line dropped')


@parser('docker.layers')
def layers(section, ctx):
    """`docker ps -a -s` JSON lines: size_rw (decimal units, the part before `(virtual`)."""
    for number, line in _lines(section):
        obj = _object(number, line)
        size = str(obj.get('Size', '')).split(' (')[0]
        _merge(ctx, _name(obj, 'Names', number), {'size_rw': _size(size, DECIMAL, number)})


@parser('docker.stats')
def stats(section, ctx):
    """`docker stats` JSON lines: cpu_pct, mem_bytes (binary units)."""
    for number, line in _lines(section):
        obj = _object(number, line)
        cpu = str(obj.get('CPUPerc', '')).rstrip('%')
        try:
            cpu_pct = float(cpu)
        except ValueError:
            cpu_pct = None
        mem = str(obj.get('MemUsage', '')).split(' / ')[0]
        _merge(ctx, _name(obj, 'Name', number),
               {'cpu_pct': cpu_pct, 'mem_bytes': _size(mem, BINARY, number)})


@parser('docker.env')
def env(section, ctx):
    """`IMENV <container> <NAME>=<value>` lines: env_names only, values dropped."""
    names = {}
    for number, line in _lines(section):
        m = ENV.match(line)
        if not m:
            raise ParseError(number, 'not an IMENV line')
        names.setdefault(m[1], set()).add(m[2])
    for container, found in sorted(names.items()):
        _merge(ctx, container, {'env_names': sorted(found)})


def _table(lines, title):
    """Rows of one `docker system df -v` table, as (line number, {column: value})."""
    try:
        start = next(i for i, (_, text) in enumerate(lines) if text == title)
    except StopIteration:
        return None
    rows, header = [], None
    for number, text in lines[start + 1:]:
        if not text.strip():
            if header is not None:
                break
            continue
        if header is None:
            header = [(m.start(), m[0]) for m in COLUMN.finditer(text)]
            continue
        ends = [s for s, _ in header[1:]] + [None]
        rows.append((number, {col: text[s:e].strip() for (s, col), e in zip(header, ends)}))
    return rows


@parser('docker.df')
def df(section, ctx):
    """`docker system df -v` text: images and volumes (decimal units)."""
    text = section.text.decode('utf-8', errors='replace').split('\n')
    lines = list(enumerate(text, 1))
    images = _table(lines, TABLES[0])
    if images is None:
        if section.text.strip():
            raise ParseError(None, 'no images table')
        return
    found = {}
    for number, row in images:
        image_id = row.get('IMAGE ID', '').removeprefix('sha256:')
        if not IMAGE_ID.match(image_id):
            raise ParseError(number, 'bad image id')
        image = found.setdefault(image_id[:12], {'tags': set(), 'number': number})
        repo, tag = row.get('REPOSITORY', ''), row.get('TAG', '')
        if repo != '<none>' and tag != '<none>':
            image['tags'].add(f'{repo}:{tag}')
        image['size'] = _size(row.get('SIZE', ''), DECIMAL, number)
        count = row.get('CONTAINERS', '')
        image['containers'] = int(count) if count.isdigit() else None
    for image_id, image in sorted(found.items()):
        ctx.add('image', (image_id,), {'tags': sorted(image['tags']), 'size': image['size'],
                                       'created': None, 'containers': image['containers']})
    for number, row in _table(lines, TABLES[1]) or ():
        links, name = row.get('LINKS', ''), row.get('VOLUME NAME', '')
        if not name:
            raise ParseError(number, 'no volume name')
        ctx.add('volume', (name,), {
            'size': _size(row.get('SIZE', ''), DECIMAL, number),
            'links': int(links) if links.isdigit() else None})


@parser('docker.networks')
def networks(section, ctx):
    """`## networks` and `## inspect` JSON lines: driver, subnet, gateway, containers."""
    found = {}
    for part in parts(section.text):
        for k, line in enumerate(part.lines):
            if not line.strip():
                continue
            number = part.line + 1 + k
            obj = _object(number, line)
            name = obj.get('Name')
            if not isinstance(name, str) or not name:
                raise ParseError(number, 'no network name')
            net = found.setdefault(name, {'driver': None, 'subnet': None, 'gateway': None,
                                          'containers': []})
            net['driver'] = obj.get('Driver', net['driver'])
            if part.title == 'inspect':
                config = ((obj.get('IPAM') or {}).get('Config') or [{}])[0] or {}
                net['subnet'] = config.get('Subnet') or None
                net['gateway'] = config.get('Gateway') or None
                members = (obj.get('Containers') or {}).values()
                net['containers'] = sorted(c['Name'] for c in members
                                           if isinstance(c, dict) and c.get('Name'))
    for name, data in sorted(found.items()):
        ctx.add('network', (name,), data)


def _version_text(lines):
    client = server = None
    components, block, comp = {}, None, None
    for line in lines:
        indent = len(line) - len(line.lstrip(' '))
        key, _, value = line.strip().partition(':')
        value = value.strip()
        if indent == 0:
            block = {'Client': 'client', 'Server': 'server'}.get(key)
            comp = None
        elif block == 'client' and indent == 1 and key == 'Version':
            client = value
        elif block == 'server' and indent == 1 and not value:
            comp = key
        elif block == 'server' and indent == 2 and key == 'Version' and comp:
            if comp == 'Engine':
                server = value
            else:
                components[comp] = value
    return client, server, components


@parser('docker.version')
def version(section, ctx):
    """`## version` (docker version text) and `## daemon.json`: the docker fact."""
    client, server, components, daemon = None, None, {}, {}
    for part in parts(section.text):
        if part.title == 'version':
            client, server, components = _version_text(part.lines)
        elif part.title == 'daemon.json':
            body = '\n'.join(part.lines).strip()
            if body == 'absent':
                daemon = {}
            elif body.startswith('ignored'):
                daemon = None
                ctx.note('daemon.json not read')
            else:
                try:
                    daemon = json.loads(body)
                except ValueError:
                    daemon = None
                if not isinstance(daemon, dict):
                    daemon = None
                    ctx.note('daemon.json not JSON')
    ctx.add('docker', (), {'client': client, 'server': server, 'components': components,
                           'daemon': daemon})


def published_ports(facts, host):
    """Ports docker publishes on a host, for testing them from outside.

    Args:
        facts: The run's `facts.FactSet`.
        host: The host id.

    Returns:
        Sorted unique `(host_ip, proto, host_port)` of every published port of a running
        container of that host (`state` `running`); `host_ip` as docker gives it.
    """
    out = set()
    for _, fact in facts.of_type('container'):
        data = fact['data']
        if fact['src'].get('host') != host or data.get('state') != 'running':
            continue
        for port in data.get('ports') or ():
            if port['host_port'] is not None:
                out.add((port['host_ip'], port['proto'], port['host_port']))
    return sorted(out)
