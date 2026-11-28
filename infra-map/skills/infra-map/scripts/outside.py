"""Outside probes: DNS, TLS, HTTP and TCP ports of a target's own public names.

They run on the workstation. Only names that pass `allowed` are contacted. DNS goes only to
the configured public resolver and the zone's authoritative server (`dig @SERVER`), never to
the system resolver or `/etc/hosts`; TLS, HTTP and ports use the addresses those answers give.
A redirect is recorded, never followed. Cookie values and response bodies are not kept.
"""
import functools
import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import queue
import subprocess
import threading
import time
from urllib.parse import urlsplit  # parsing a Location only; no request goes through urllib

RECORD_TYPES = ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA')
DEFAULT_RESOLVER = '1.1.1.1'
DEFAULT_PORTS = (22, 80, 443)
HTTP_PORTS = {'http': 80, 'https': 443}
USER_AGENT = 'infra-map-outside-probe/1'
# Cloudflare answers 522 when the origin sends no SYN+ACK within 19 s (page error-522 under
# developers.cloudflare.com/support/troubleshooting/http-status-codes/cloudflare-5xx-errors/).
CDN_ORIGIN_TIMEOUT_S = 19
HTTP_TIMEOUT = 35  # above CDN_ORIGIN_TIMEOUT_S, so a CDN's 522 is read, not cut
CONNECT_TIMEOUT = 5
DIG_TIMEOUT = 5  # dig itself waits 3 s for one try: a dead name costs seconds
OPENSSL_TIMEOUT = 20
TOOL_TIMEOUT = 10
DEADLINE_S = 90  # the whole run; parts still open then read `Timeout`
MAX_WORKERS = 8  # names probed at once
GRACE_S = 1.0  # after the deadline, for calls cut there to report
HTTP_WALL_S = 60  # one GET, start to end, however the peer trickles
PARTS = ('dns', 'tls', 'http', 'ports')
# Error classes that mean a call ran out of time; dig exits 9 when no server answered.
TIMEOUTS = {'Timeout', 'TimeoutExpired', 'DigExit9'}
MAX_BODY = 10 * 1024 * 1024
TITLE_MAX = 200
_TITLE = re.compile(rb'<title[^>]*>(.*?)</title', re.I | re.S)
_PEM = re.compile(rb'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----')
_X509_ARGS = ('-noout', '-subject', '-issuer', '-startdate', '-enddate', '-fingerprint',
              '-sha256', '-ext', 'subjectAltName')


_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
SHOWN_MAX = 100  # an invalid name is kept in not_probed cut to this length


def valid_name(name):
    """A host name lower-cased, its trailing dot dropped, or None when it is not one.

    Valid: ASCII letter-digit-hyphen labels of 1 to 63 characters, no label starting or
    ending with `-`, at most 253 characters (punycode `xn--` labels pass). Anything else,
    such as `@x`, `-f/x`, `+tcp`, `*.x`, spaces or control characters, is refused.
    """
    if not isinstance(name, str) or not name.isascii():
        return None
    name = name.lower()
    name = name[:-1] if name.endswith('.') else name
    if not name or len(name) > 253:
        return None
    return name if all(_LABEL.match(label) for label in name.split('.')) else None


def _norm(name):
    return name.strip().lower().rstrip('.')


def _ip(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _listed_addresses(target):
    return {_ip(a) for h in target.get('hosts', []) for a in h.get('addresses', [])} - {None}


def _rule(name, target, resolve):
    """Why a valid name is the target's own: `listed`, `domain`, `address`; else None."""
    if name in {valid_name(n) for h in target.get('hosts', []) for n in h.get('names', [])}:
        return 'listed'
    domains = {valid_name(d) for d in target.get('domains', [])} - {None}
    if any(name == d or name.endswith('.' + d) for d in domains):
        return 'domain'
    listed = _listed_addresses(target)
    if listed and any(_ip(a) in listed for a in resolve(name)):
        return 'address'
    return None


def allowed(name, target, resolve):
    """Whether a name is the target's own, and so may be probed.

    Args:
        name: A host name.
        target: The parsed target file.
        resolve: `resolve(name) -> [address]`, through the public resolver only.

    Returns:
        True when the name is a valid host name (see `valid_name`) and is listed under a
        host, is one of `domains` or under one, or resolves to an address listed under a host.
    """
    name = valid_name(name)
    return name is not None and _rule(name, target, resolve) is not None


def _guard(part, *args, **kwargs):
    """Runs one probe part; any error becomes `{error: class}` so the run goes on."""
    try:
        return part(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 (one part's failure must not end the run)
        return {'error': type(exc).__name__}


def _answers(stdout):
    """`owner TYPE data` per answer line of `dig +noall +answer`, sorted, TTL dropped."""
    out = set()
    for line in stdout.decode('utf-8', 'replace').splitlines():
        parts = line.split(None, 4)
        if len(parts) == 5 and not line.startswith(';'):
            out.add(f'{_norm(parts[0])} {parts[3].upper()} {parts[4].strip()}')
    return sorted(out)


def _split(record):
    owner, rtype, data = record.split(' ', 2)
    return owner, rtype, data


def _agree(name, mine, theirs):
    """Both servers answered and gave the same records for the name itself."""
    if not (isinstance(mine, list) and isinstance(theirs, list)):
        return False
    return ({r for r in mine if _split(r)[0] == name}
            == {r for r in theirs if _split(r)[0] == name})


class Timeout(Exception):
    """The run's deadline passed before a part could start."""


class _Prober:
    """The state of one run of the outside probes: tools, caches and names seen.

    Names are probed from several threads: each dig query and each address's ports run
    once (`_once`), and every call's timeout ends at the run's deadline at the latest.
    """

    def __init__(self, doc, run, deadline=None):
        out = doc.get('outside', {})
        self.run = run
        self.deadline = time.monotonic() + DEADLINE_S if deadline is None else deadline
        self.resolver = out.get('resolver', DEFAULT_RESOLVER)
        self.ports = list(out.get('ports', DEFAULT_PORTS))
        self.listed = _listed_addresses(doc)
        self.domains = {valid_name(d) for d in doc.get('domains', [])} - {None}
        self.lock = threading.Lock()
        self.tools = {'dig': self._has(['dig', '-v']),
                      'openssl': self._has(['openssl', 'version'])}
        self.cache, self.zones, self.port_states, self.seen = {}, {}, {}, {}
        self.partial = {}  # name: the parts finished so far

    def left(self, cap):
        """Seconds a call may take: `cap`, cut to the time left; raises Timeout when none."""
        rest = self.deadline - time.monotonic()
        if rest <= 0:
            raise Timeout()
        return min(cap, rest)

    def _once(self, store, key, make):
        """`make()` run once per key across threads; the others wait for its value."""
        with self.lock:
            slot = store.get(key)
            mine = slot is None
            if mine:
                slot = store[key] = [threading.Event(), {'error': 'Timeout'}]
        if mine:
            try:
                slot[1] = make()
            except Exception as exc:  # noqa: BLE001 (stored like any other answer)
                slot[1] = {'error': type(exc).__name__}
            finally:
                slot[0].set()
        else:
            slot[0].wait(max(0.0, self.deadline - time.monotonic()) + 1)
        return slot[1]

    def see(self, name, reason='not a probe target'):
        """Notes a name that is not probed; an invalid one is kept cut, with reason `invalid`."""
        good = valid_name(name)
        if good is None:
            self.seen.setdefault(str(name)[:SHOWN_MAX], 'invalid')
        else:
            self.seen.setdefault(good, reason)

    def _has(self, argv):
        try:
            self.run(argv, capture_output=True, timeout=TOOL_TIMEOUT, check=False,
                     stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return False
        return True

    def dig(self, server, name, rtype):
        """The answers of one server, or `{'error': class}`; each query is asked once."""
        return self._once(self.cache, (server, name, rtype),
                          lambda: self._dig(server, name, rtype))

    def _dig(self, server, name, rtype):
        if not self.tools['dig']:
            return {'error': 'FileNotFoundError'}
        if _ip(server) is None or valid_name(name) != name or rtype not in RECORD_TYPES:
            return {'error': 'InvalidQuery'}
        # `-q` and `-t` keep the name from ever parsing as an option or a server.
        argv = ['dig', '+noall', '+answer', '+time=3', '+tries=1', f'@{server}', '-q', name,
                '-t', rtype]
        try:
            proc = self.run(argv, capture_output=True, timeout=self.left(DIG_TIMEOUT),
                            check=False, stdin=subprocess.DEVNULL)
        except FileNotFoundError:
            self.tools['dig'] = False
            return {'error': 'FileNotFoundError'}
        except (OSError, subprocess.SubprocessError) as exc:
            return {'error': type(exc).__name__}
        if proc.returncode != 0:
            return {'error': f'DigExit{proc.returncode}'}
        return _answers(proc.stdout)

    def resolve(self, name, errors=None):
        """The A then AAAA addresses of a name, from the public resolver.

        `errors`, when given, receives the error class of each query that failed.
        """
        out, name = [], valid_name(name)
        if name is None:
            return out
        for rtype in ('A', 'AAAA'):
            got = self.dig(self.resolver, name, rtype)
            if isinstance(got, list):
                out += [d for _, t, d in map(_split, got) if t == rtype and _ip(d)]
            elif errors is not None:
                errors.append(got.get('error'))
        return out

    def zone(self, name):
        """`{name, server, address}` of the closest enclosing zone, or None.

        The walk stops at the longest `domains` entry holding the name, so no parent registry
        zone is asked; a name under no entry walks up to its last two labels.
        """
        labels = name.split('.')
        floor = max((d for d in self.domains if name == d or name.endswith('.' + d)),
                    key=len, default=None)
        for i in range(len(labels) - 1):
            zone = '.'.join(labels[i:])
            if zone not in self.zones:
                self.zones[zone] = self._zone(zone)
            if self.zones[zone] is not None or zone == floor:
                return self.zones[zone]
        return None

    def _zone(self, zone):
        got = self.dig(self.resolver, zone, 'NS')
        if not isinstance(got, list):
            return None
        found = [d for o, t, d in map(_split, got) if o == zone and t == 'NS']
        for data in found:
            self.see(data)
        servers = sorted({valid_name(d) for d in found} - {None})
        for server in servers:
            addresses = self.resolve(server)
            if addresses:
                return {'name': zone, 'server': server, 'address': addresses[0]}
        return {'name': zone, 'server': servers[0], 'address': None} if servers else None

    def dns(self, name):
        """Every record type from the resolver and the zone's nameserver, with `agree`.

        Keys avoid credential words such as `auth`, which the second check's mask reads as
        a secret label. Empty without dig.
        """
        if not self.tools['dig']:
            return {}
        zone = self.zone(name)
        records = {}
        for rtype in RECORD_TYPES:
            mine = self.dig(self.resolver, name, rtype)
            theirs = (self.dig(zone['address'], name, rtype)
                      if zone and zone['address'] else None)
            records[rtype] = {'resolver': mine, 'nameserver': theirs,
                              'agree': _agree(name, mine, theirs)}
            for answers in (mine, theirs):
                self._see(answers)
        # dig went missing mid-name: its partial answers are dropped, as for a missing dig.
        return {'zone': zone, 'records': records} if self.tools['dig'] else {}

    def _see(self, answers):
        for _, rtype, data in map(_split, answers if isinstance(answers, list) else []):
            if rtype in ('CNAME', 'NS'):
                self.see(data)
            elif rtype == 'MX' and len(data.split()) == 2:
                self.see(data.split()[1])

    def probe_name(self, name, rule):
        """`{dns, tls, http, ports, skipped}` of one allowed name; each part fails alone.

        Ports are probed only at addresses listed under a host. TLS and HTTP go to every
        resolved address of a `listed` or `domain` name, and only to the listed addresses
        of an `address` name. Each address left out is in `skipped`, reason `not listed`.
        Every contact of the name runs at once, so the name costs its slowest call.
        """
        done = self.partial.setdefault(name, {'complete': set()})
        dns = done['dns'] = _guard(self.dns, name)
        done['complete'] = {'dns'}
        calls, skipped = self._contacts(name, rule, dns)
        done['skipped'] = skipped
        got = {}

        def call(key):
            result = _guard(calls[key])
            if key[0] == 'http':
                self._see_location(result)
            with self.lock:  # a name cut at the deadline keeps every call that finished
                got[key] = result
                done.update(_gather(calls, got))
        threads = [threading.Thread(target=call, args=(k,), daemon=True) for k in calls]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(0.0, self.deadline + GRACE_S - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            return self.unfinished(name)
        entry = {'dns': dns, **_gather(calls, got), 'skipped': skipped}
        done.update(entry, complete=set(PARTS))
        return entry

    def _contacts(self, name, rule, dns):
        """`({(part, address, scheme): call}, skipped)` of a name, in address order."""
        calls, skipped = {}, []
        for address in _addresses(dns):
            mine = _ip(address) in self.listed
            parts = [] if mine or rule != 'address' else ['tls', 'http']
            if not parts:
                if self.tools['openssl']:
                    calls['tls', address, None] = functools.partial(
                        self._timed, tls_info, OPENSSL_TIMEOUT, address, name, run=self.run)
                for scheme in HTTP_PORTS:
                    calls['http', address, scheme] = functools.partial(
                        self._timed, http_info, HTTP_TIMEOUT, address, name, scheme,
                        until=self.deadline)
            if mine:  # an address shared by names: once, its ports one after another
                calls['ports', address, None] = functools.partial(
                    self._once, self.port_states, address, lambda a=address: {
                        str(p): _guard(self._timed, port_state, CONNECT_TIMEOUT, a, p)
                        for p in self.ports})
            else:
                parts.append('ports')
            if parts:
                skipped.append({'address': address, 'parts': parts, 'reason': 'not listed'})
        return calls, skipped

    def _timed(self, part, cap, *args, **kwargs):
        """Runs one contact with a timeout that ends at the deadline at the latest."""
        return part(*args, timeout=self.left(cap), **kwargs)

    def unfinished(self, name):
        """A name the deadline cut: its finished parts, and the others under `timeout`."""
        with self.lock:
            done = dict(self.partial.get(name, {}))
        complete = done.pop('complete', set())
        entry = {'dns': {}, 'tls': {}, 'http': {}, 'ports': {}, 'skipped': [], **done}
        entry['timeout'] = [p for p in PARTS if p not in complete]
        return entry

    def _see_location(self, result):
        try:
            host = urlsplit(result.get('location') or '').hostname
        except ValueError:
            return
        if host:
            self.see(host)


def _gather(calls, got):
    """`{tls, http, ports}` of the finished calls, in the order the calls were made."""
    out = {'tls': {}, 'http': {}, 'ports': {}}
    for key in (k for k in calls if k in got):
        part, address, scheme = key
        if scheme is None:
            out[part][address] = got[key]
        else:
            out[part].setdefault(address, {})[scheme] = got[key]
    return out


def _addresses(dns):
    """The A and AAAA addresses of both servers' answers, in order, each once."""
    out = []
    for value in dns.get('records', {}).values():
        for answers in (value['resolver'], value['nameserver']):
            for _, rtype, data in map(_split, answers if isinstance(answers, list) else []):
                if rtype in ('A', 'AAAA') and _ip(data) and data not in out:
                    out.append(data)
    return out


def probe_target(target, *, run=subprocess.run, now=None, deadline=DEADLINE_S):
    """Probes every name of the target from outside, at most `MAX_WORKERS` names at once.

    Names probed: every `hosts[].names` entry, then certificate names that pass `allowed`.
    Every other name seen goes to `not_probed` and is never contacted, with a reason:
    `invalid` (not a host name, see `valid_name`), `not allowed` (a foreign certificate
    name) or `not a probe target` (CNAME, MX and NS targets, redirect hosts). One name's
    failure is recorded as `{error: class}` and the others are still probed. At the
    deadline a name still open keeps its finished parts and lists the rest under `timeout`.

    Args:
        target: The parsed target file.
        run: `subprocess.run` or a stand-in for tests; runs `dig` and `openssl`.
        now: A clock in seconds for `elapsed_s`; None uses `time.monotonic`.
        deadline: Seconds the whole run may take; every call's timeout ends there.

    Returns:
        `{tools: {dig, openssl}, names: {name: {dns, tls, http, ports, skipped[,
        timeout]}}, not_probed: [{name, reason}], elapsed_s}`.
    """
    clock = now or time.monotonic
    start = clock()
    prober = _Prober(target, run, deadline=time.monotonic() + deadline)
    order, names, tasks, results = [], {}, queue.Queue(), queue.Queue()

    def work():
        while (item := tasks.get()) is not None:
            if time.monotonic() < prober.deadline:  # a name queued past it is never begun
                results.put((item[0], _guard(prober.probe_name, *item)))

    # Daemon workers: a call still open after the deadline cannot hold the process at exit.
    for _ in range(MAX_WORKERS):
        threading.Thread(target=work, daemon=True).start()

    def submit(name, rule):
        order.append(name)
        tasks.put((name, rule))

    for name in (n for h in target.get('hosts', []) for n in h.get('names', [])):
        if valid_name(name) is None:
            prober.see(name)
        elif valid_name(name) not in order:
            submit(valid_name(name), 'listed')
    try:
        while len(names) < len(order):
            try:  # calls cut at the deadline get GRACE_S to report
                name, result = results.get(
                    timeout=max(0.0, prober.deadline + GRACE_S - time.monotonic()))
            except queue.Empty:
                break
            names[name] = result
            _queue_cert_names(result, target, prober, order, submit)
        for name in order:
            if name not in names:
                names[name] = prober.unfinished(name)
    finally:
        for _ in range(MAX_WORKERS):
            tasks.put(None)
    not_probed = [{'name': n, 'reason': r} for n, r in sorted(prober.seen.items())
                  if n not in names]
    return {'tools': prober.tools, 'names': {n: names[n] for n in order},
            'not_probed': not_probed, 'elapsed_s': round(clock() - start, 1)}


def _queue_cert_names(result, target, prober, order, submit):
    """Submits the allowed certificate names of a finished name not seen before.

    A name whose lookup timed out is noted as `timeout`, not as `not allowed`.
    """
    for tls in result.get('tls', {}).values():
        for cert in tls.get('names', []) if isinstance(tls, dict) else []:
            good = valid_name(cert)
            if good is None:
                prober.see(cert)
            elif good not in order:
                errors = []
                got = _guard(_rule, good, target, lambda n: prober.resolve(n, errors))
                if isinstance(got, str):
                    submit(good, got)
                elif any(e in TIMEOUTS for e in errors):
                    prober.see(good, 'timeout')
                else:
                    prober.see(good, 'not allowed')


def _cert_fields(text):
    """Subject, issuer, dates, names and fingerprint from `openssl x509` text."""
    out = {'subject': None, 'issuer': None, 'not_before': None, 'not_after': None,
           'names': [], 'sha256': None}
    keys = {'subject': 'subject', 'issuer': 'issuer', 'notbefore': 'not_before',
            'notafter': 'not_after', 'sha256 fingerprint': 'sha256'}
    names, lines = set(), text.splitlines()
    for i, line in enumerate(lines):
        key, sep, value = line.partition('=')
        if sep and key.strip().lower() in keys:
            out[keys[key.strip().lower()]] = value.strip()
        if 'Subject Alternative Name' in line and i + 1 < len(lines):
            names.update(_norm(p.strip()[4:]) for p in lines[i + 1].split(',')
                         if p.strip().startswith('DNS:'))
    common = re.search(r'CN\s*=\s*([^,/]+)', out['subject'] or '')
    if common:
        names.add(_norm(common[1]))
    out['names'] = sorted(names)
    return out


def tls_info(address, name, *, port=443, run=subprocess.run, timeout=OPENSSL_TIMEOUT):
    """The certificate a server presents for a name.

    Args:
        address: The peer address, from the DNS answers.
        name: The name sent as SNI.
        port: The TLS port.
        run: `subprocess.run` or a stand-in; runs `openssl s_client` then `openssl x509`.
        timeout: Seconds for each of the two openssl calls.

    Returns:
        `{subject, issuer, not_before, not_after, names, sha256}`, or `{error}` naming the
        error class.
    """
    if _ip(address) is None or valid_name(name) != name:
        return {'error': 'InvalidName'}
    peer = f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
    try:
        hello = run(['openssl', 's_client', '-connect', peer, '-servername', name],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                    check=False)
        pem = _PEM.search(hello.stdout)
        if pem is None:
            return {'error': 'NoCertificate'}
        cert = run(['openssl', 'x509', *_X509_ARGS], input=pem[0], capture_output=True,
                   timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {'error': type(exc).__name__}
    if cert.returncode != 0:
        return {'error': 'BadCertificate'}
    return _cert_fields(cert.stdout.decode('utf-8', 'replace'))


class _SNIConnection(http.client.HTTPConnection):
    """HTTPS to a fixed peer address with the name as SNI; the certificate is not checked."""

    def __init__(self, address, port, name, timeout):
        super().__init__(address, port, timeout=timeout)
        self.sni = name

    def connect(self):
        super().connect()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        self.sock = ctx.wrap_socket(self.sock, server_hostname=self.sni)


def _location(value):
    """A Location without its query, fragment or user part, which may hold a token."""
    if value is None:
        return None
    parts = urlsplit(value)
    if not parts.hostname:
        return parts.path
    port = f':{parts.port}' if parts.port else ''
    return f'{parts.scheme}://{parts.hostname}{port}{parts.path}'


def _cookie(header):
    parts = [p.strip() for p in header.split(';')]
    attrs = {p.split('=', 1)[0].strip().lower(): p.split('=', 1)[1].strip() if '=' in p
             else True for p in parts[1:]}
    return {'name': parts[0].split('=', 1)[0].strip(), 'secure': 'secure' in attrs,
            'httponly': 'httponly' in attrs, 'samesite': attrs.get('samesite')}


def http_info(address, name, scheme, *, port=None, timeout=HTTP_TIMEOUT, until=None):
    """One GET of `/` for a name at an address.

    Args:
        address: The peer address, from the DNS answers.
        name: Sent as Host, and as SNI for `https`.
        scheme: `http` or `https`.
        port: The port; None takes the scheme's.
        timeout: Seconds for the connect and for each read.
        until: A `time.monotonic()` value the whole call must end by; the call also ends
            `HTTP_WALL_S` after it starts. At either, the socket is shut and the result is
            `{error: Timeout}`.

    Returns:
        `{status, location, location_error, server, title, body_bytes, body_sha256,
        body_capped, hsts, cookies: [{name, secure, httponly, samesite}]}`, or `{error}`
        naming the error class. No cookie value and no body is kept.
    """
    if _ip(address) is None or valid_name(name) != name:
        return {'error': 'InvalidName'}
    port = port or HTTP_PORTS[scheme]
    conn = (_SNIConnection(address, port, name, timeout) if scheme == 'https'
            else http.client.HTTPConnection(address, port, timeout=timeout))
    # The timeout is per socket operation, so a peer that trickles bytes would outlast it:
    # a timer shuts the socket at the wall end, and the blocked read fails at once.
    end = time.monotonic() + HTTP_WALL_S
    end = end if until is None else min(end, until)
    cut = threading.Event()
    timer = threading.Timer(max(0.0, end - time.monotonic()), _shut, (conn, cut))
    timer.daemon = True
    timer.start()
    try:
        conn.request('GET', '/', headers={'Host': name, 'User-Agent': USER_AGENT,
                                          'Accept': '*/*', 'Connection': 'close'})
        resp = conn.getresponse()
        body = resp.read(MAX_BODY)
        capped = len(body) == MAX_BODY and bool(resp.read(1))
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return {'error': 'Timeout' if cut.is_set() else type(exc).__name__}
    finally:
        timer.cancel()
        conn.close()
    if cut.is_set():  # the read ended at the shut socket, so the body is incomplete
        return {'error': 'Timeout'}
    title = _TITLE.search(body)
    try:
        location, location_error = _location(resp.getheader('Location')), None
    except ValueError as exc:  # a bad port or bracket: the rest of the answer is kept
        location, location_error = None, type(exc).__name__
    return {'status': resp.status, 'location': location, 'location_error': location_error,
            'server': resp.getheader('Server'),
            'title': ' '.join(title[1].decode('utf-8', 'replace').split())[:TITLE_MAX]
            if title else None,
            'body_bytes': len(body), 'body_sha256': hashlib.sha256(body).hexdigest(),
            'body_capped': capped, 'hsts': resp.getheader('Strict-Transport-Security'),
            'cookies': [_cookie(c) for c in resp.headers.get_all('Set-Cookie') or []]}


def _shut(conn, cut):
    """Ends an HTTP call at its wall end: marks it cut and shuts its socket both ways."""
    cut.set()
    sock = conn.sock
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def port_state(address, port, timeout=CONNECT_TIMEOUT):
    """`open`, `closed` (refused) or `filtered` (no answer, or unreachable) for one TCP port."""
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return 'open'
    except ConnectionRefusedError:
        return 'closed'
    except OSError:
        return 'filtered'
