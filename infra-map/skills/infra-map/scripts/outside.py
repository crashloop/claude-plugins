"""Outside probes: DNS, TLS, HTTP and TCP ports of a target's own public names.

They run on the workstation. Only names that pass `allowed` are contacted. DNS goes only to
the configured public resolver and the zone's authoritative server (`dig @SERVER`), never to
the system resolver or `/etc/hosts`; TLS, HTTP and ports use the addresses those answers give.
A redirect is recorded, never followed. Cookie values and response bodies are not kept.
"""
import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import subprocess
import time
from urllib.parse import urlsplit  # parsing a Location only; no request goes through urllib

RECORD_TYPES = ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA')
DEFAULT_RESOLVER = '1.1.1.1'
DEFAULT_PORTS = (22, 80, 443)
HTTP_PORTS = {'http': 80, 'https': 443}
USER_AGENT = 'infra-map-outside-probe/1'
HTTP_TIMEOUT = 35
CONNECT_TIMEOUT = 5
DIG_TIMEOUT = 20  # dig itself waits 5 s for one try
OPENSSL_TIMEOUT = 20
TOOL_TIMEOUT = 10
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


class _Prober:
    """The state of one run of the outside probes: tools, caches and names seen."""

    def __init__(self, doc, run):
        out = doc.get('outside', {})
        self.run = run
        self.resolver = out.get('resolver', DEFAULT_RESOLVER)
        self.ports = list(out.get('ports', DEFAULT_PORTS))
        self.listed = _listed_addresses(doc)
        self.domains = {valid_name(d) for d in doc.get('domains', [])} - {None}
        self.tools = {'dig': self._has(['dig', '-v']),
                      'openssl': self._has(['openssl', 'version'])}
        self.cache, self.zones, self.port_states, self.seen = {}, {}, {}, {}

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
        key = (server, name, rtype)
        if key not in self.cache:
            self.cache[key] = self._dig(server, name, rtype)
        return self.cache[key]

    def _dig(self, server, name, rtype):
        if not self.tools['dig']:
            return {'error': 'FileNotFoundError'}
        if _ip(server) is None or valid_name(name) != name or rtype not in RECORD_TYPES:
            return {'error': 'InvalidQuery'}
        # `-q` and `-t` keep the name from ever parsing as an option or a server.
        argv = ['dig', '+noall', '+answer', '+time=5', '+tries=1', f'@{server}', '-q', name,
                '-t', rtype]
        try:
            proc = self.run(argv, capture_output=True, timeout=DIG_TIMEOUT, check=False,
                            stdin=subprocess.DEVNULL)
        except FileNotFoundError:
            self.tools['dig'] = False
            return {'error': 'FileNotFoundError'}
        except (OSError, subprocess.SubprocessError) as exc:
            return {'error': type(exc).__name__}
        if proc.returncode != 0:
            return {'error': f'DigExit{proc.returncode}'}
        return _answers(proc.stdout)

    def resolve(self, name):
        """The A then AAAA addresses of a name, from the public resolver."""
        out, name = [], valid_name(name)
        if name is None:
            return out
        for rtype in ('A', 'AAAA'):
            got = self.dig(self.resolver, name, rtype)
            if isinstance(got, list):
                out += [d for _, t, d in map(_split, got) if t == rtype and _ip(d)]
        return out

    def zone(self, name):
        """`{name, server, address}` of the closest enclosing zone, or None.

        The walk stops at the `domains` entry holding the name, so no parent registry zone
        is asked; a name under no entry walks up to its last two labels.
        """
        labels = name.split('.')
        floor = next((d for d in self.domains if name == d or name.endswith('.' + d)), None)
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
        """
        dns = _guard(self.dns, name)
        tls, web, ports, skipped = {}, {}, {}, []
        for address in _addresses(dns):
            mine = _ip(address) in self.listed
            parts = [] if mine or rule != 'address' else ['tls', 'http']
            if not parts:
                if self.tools['openssl']:
                    tls[address] = _guard(tls_info, address, name, run=self.run)
                web[address] = {scheme: _guard(http_info, address, name, scheme)
                                for scheme in HTTP_PORTS}
                for result in web[address].values():
                    self._see_location(result)
            if mine:
                if address not in self.port_states:  # an address shared by names: once
                    self.port_states[address] = {str(p): _guard(port_state, address, p)
                                                 for p in self.ports}
                ports[address] = self.port_states[address]
            else:
                parts.append('ports')
            if parts:
                skipped.append({'address': address, 'parts': parts, 'reason': 'not listed'})
        return {'dns': dns, 'tls': tls, 'http': web, 'ports': ports, 'skipped': skipped}

    def _see_location(self, result):
        try:
            host = urlsplit(result.get('location') or '').hostname
        except ValueError:
            return
        if host:
            self.see(host)


def _addresses(dns):
    """The A and AAAA addresses of both servers' answers, in order, each once."""
    out = []
    for value in dns.get('records', {}).values():
        for answers in (value['resolver'], value['nameserver']):
            for _, rtype, data in map(_split, answers if isinstance(answers, list) else []):
                if rtype in ('A', 'AAAA') and _ip(data) and data not in out:
                    out.append(data)
    return out


def probe_target(target, *, run=subprocess.run, now=None):
    """Probes every name of the target from outside.

    Names probed: every `hosts[].names` entry, then certificate names that pass `allowed`.
    Every other name seen goes to `not_probed` and is never contacted, with a reason:
    `invalid` (not a host name, see `valid_name`), `not allowed` (a foreign certificate
    name) or `not a probe target` (CNAME, MX and NS targets, redirect hosts). One name's
    failure is recorded as `{error: class}` and the others are still probed.

    Args:
        target: The parsed target file.
        run: `subprocess.run` or a stand-in for tests; runs `dig` and `openssl`.
        now: A clock in seconds for `elapsed_s`; None uses `time.monotonic`.

    Returns:
        `{tools: {dig, openssl}, names: {name: {dns, tls, http, ports, skipped}},
        not_probed: [{name, reason}], elapsed_s}`.
    """
    clock = now or time.monotonic
    start = clock()
    prober = _Prober(target, run)
    queue = []
    for name in (n for h in target.get('hosts', []) for n in h.get('names', [])):
        if valid_name(name) is None:
            prober.see(name)
        elif (valid_name(name), 'listed') not in queue:
            queue.append((valid_name(name), 'listed'))
    names = {}
    while queue:
        name, rule = queue.pop(0)
        names[name] = _guard(prober.probe_name, name, rule)
        for tls in names[name].get('tls', {}).values():
            for cert in tls.get('names', []) if isinstance(tls, dict) else []:
                good = valid_name(cert)
                if good is None:
                    prober.see(cert)
                elif good not in names and all(good != n for n, _ in queue):
                    got = _guard(_rule, good, target, prober.resolve)
                    if isinstance(got, str):
                        queue.append((good, got))
                    else:
                        prober.see(good, 'not allowed')
    not_probed = [{'name': n, 'reason': r} for n, r in sorted(prober.seen.items())
                  if n not in names]
    return {'tools': prober.tools, 'names': names, 'not_probed': not_probed,
            'elapsed_s': round(clock() - start, 1)}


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


def tls_info(address, name, *, port=443, run=subprocess.run):
    """The certificate a server presents for a name.

    Args:
        address: The peer address, from the DNS answers.
        name: The name sent as SNI.
        port: The TLS port.
        run: `subprocess.run` or a stand-in; runs `openssl s_client` then `openssl x509`.

    Returns:
        `{subject, issuer, not_before, not_after, names, sha256}`, or `{error}` naming the
        error class.
    """
    if _ip(address) is None or valid_name(name) != name:
        return {'error': 'InvalidName'}
    peer = f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
    try:
        hello = run(['openssl', 's_client', '-connect', peer, '-servername', name],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=OPENSSL_TIMEOUT,
                    check=False)
        pem = _PEM.search(hello.stdout)
        if pem is None:
            return {'error': 'NoCertificate'}
        cert = run(['openssl', 'x509', *_X509_ARGS], input=pem[0], capture_output=True,
                   timeout=OPENSSL_TIMEOUT, check=False)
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


def http_info(address, name, scheme, *, port=None, timeout=HTTP_TIMEOUT):
    """One GET of `/` for a name at an address.

    Args:
        address: The peer address, from the DNS answers.
        name: Sent as Host, and as SNI for `https`.
        scheme: `http` or `https`.
        port: The port; None takes the scheme's.
        timeout: Seconds for the connect and for each read.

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
    try:
        conn.request('GET', '/', headers={'Host': name, 'User-Agent': USER_AGENT,
                                          'Accept': '*/*', 'Connection': 'close'})
        resp = conn.getresponse()
        body = resp.read(MAX_BODY)
        capped = len(body) == MAX_BODY and bool(resp.read(1))
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return {'error': type(exc).__name__}
    finally:
        conn.close()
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


def port_state(address, port, timeout=CONNECT_TIMEOUT):
    """`open`, `closed` (refused) or `filtered` (no answer, or unreachable) for one TCP port."""
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return 'open'
    except ConnectionRefusedError:
        return 'closed'
    except OSError:
        return 'filtered'
