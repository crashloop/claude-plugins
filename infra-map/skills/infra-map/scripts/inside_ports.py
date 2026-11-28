"""Inside-found ports tested from outside, on the host's own listed addresses only.

Ports a host listens on (`base.listeners` of the host target) or publishes through docker
are connected to from the workstation. A port is tested only on addresses listed under that
host in `target.json`; loopback and unlisted binds are skipped, and ports the outside probes
already tested are dropped. Only TCP is connected; other protocols read `not tested`.
"""
import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor

import facts
import outside
from parsers.docker import published_ports
from parsers.network import listener_ports

DEADLINE_S = 30
MAX_CONNECTS = 8
NOT_TESTED = 'not tested'
PROBES = ('base.listeners', 'docker.containers', 'docker.inspect')
# Binds meaning every listed address; `0.0.0.0` means every listed IPv4 address.
ANY = {'*', '::', ''}


def _ip(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def tested(result):
    """`(address, "tcp/<port>")` pairs the outside probes already tried, from their result."""
    out = set()
    for entry in (result.get('names') or {}).values():
        for address, ports in (entry.get('ports') or {}).items():
            ip = _ip(address)
            if ip is not None:
                out.update((str(ip), f'tcp/{port}') for port in ports)
    return out


def _on(bind, listed):
    """The listed addresses a bind reaches."""
    if bind in ANY:
        return listed
    if bind == '0.0.0.0':
        return [ip for ip in listed if ip.version == 4]
    ip = _ip(bind)
    return [ip] if ip in listed else []


def candidates(doc, results, done=frozenset()):
    """The ports to test, per listed address.

    Args:
        doc: The parsed target file; gives each host's listed `addresses`.
        results: The collector's host results (`id`, `reachable`, `sections`).
        done: `(address, "<proto>/<port>")` pairs to drop (see `tested`).

    Returns:
        `{address: ["<proto>/<port>"]}`, addresses in compressed form, ports sorted.
    """
    hosts = {h['id']: h for h in doc.get('hosts', [])}
    out = {}
    for res in results:
        host = hosts.get(res['id'])
        if host is None or not res.get('reachable'):
            continue
        listed = [ip for ip in map(_ip, host.get('addresses', []))
                  if ip is not None and not ip.is_loopback]
        sections = [s for s in res['sections'] if s.target == 'host' and s.probe in PROBES]
        fs = facts.parse_host(res['id'], sections)
        binds = set(listener_ports(fs, res['id'])) | set(published_ports(fs, res['id']))
        for bind, proto, port in binds:
            for ip in _on(bind, listed):
                key = (str(ip), f'{proto}/{port}')
                if key not in done:
                    out.setdefault(key[0], set()).add(key[1])
    return {a: sorted(ports, key=lambda k: (k.split('/')[0], int(k.split('/')[1])))
            for a, ports in sorted(out.items())}


def probe(doc, results, result, *, state=None, deadline=DEADLINE_S, workers=MAX_CONNECTS):
    """Tests the candidate ports, at most `workers` connects at once, within `deadline`.

    Args:
        doc: The parsed target file (the hosts collected).
        results: The collector's host results.
        result: The outside probes' result; the ports it tested are dropped.
        state: `state(address, port, timeout) -> str`; None uses `outside.port_state`.
        deadline: Seconds for the whole pass; a connect not begun by then is `not tested`.
        workers: Connects at once.

    Returns:
        `{address: {"<proto>/<port>": "open" | "closed" | "filtered" | "not tested" |
        {error: class}}}`.
    """
    state = state or outside.port_state
    end = time.monotonic() + deadline
    todo = candidates(doc, results, tested(result))

    def one(address, key):
        proto, _, port = key.partition('/')
        left = min(outside.CONNECT_TIMEOUT, end - time.monotonic())
        if proto != 'tcp' or left <= 0:
            return NOT_TESTED
        try:
            return state(address, int(port), left)
        except Exception as exc:  # noqa: BLE001 (one port's failure is recorded, not raised)
            return {'error': type(exc).__name__}

    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = {(a, k): pool.submit(one, a, k) for a, keys in todo.items() for k in keys}
    out = {}
    for (address, key), job in jobs.items():
        out.setdefault(address, {})[key] = job.result()
    return out
