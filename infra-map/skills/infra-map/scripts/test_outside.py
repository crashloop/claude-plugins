"""Tests for the outside probes. No network: a fake `run` answers dig; servers on 127.0.0.1."""
import contextlib
import hashlib
import http.server
import json
import random
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path

import pytest

import bundle
import outside
import scan

RESOLVER = '1.1.1.1'
AUTH = '192.0.2.53'
WWW = 'www.mine.test'


def make_target(**extra):
    return {'schema': 1, 'id': 'demo',
            'hosts': [{'id': 'web', 'names': [WWW], 'addresses': ['192.0.2.10']}],
            'domains': ['mine.test'], **extra}


def unprobed(got):
    return {item['name']: item['reason'] for item in got['not_probed']}


def rec(owner, rtype, data, ttl=300):
    return f'{owner}. {ttl} IN {rtype} {data}'


def zone(auth_a='192.0.2.10'):
    """Answers keyed by (server, name, type) for one zone with an authoritative server."""
    return {
        (RESOLVER, 'mine.test', 'NS'): [rec('mine.test', 'NS', 'ns1.mine.test.')],
        (RESOLVER, 'ns1.mine.test', 'A'): [rec('ns1.mine.test', 'A', AUTH)],
        (RESOLVER, WWW, 'A'): [rec(WWW, 'A', '192.0.2.10', 120)],
        (AUTH, WWW, 'A'): [rec(WWW, 'A', auth_a, 3600)],
        (RESOLVER, WWW, 'MX'): [rec(WWW, 'MX', '10 mail.supplier.test.')],
        (AUTH, WWW, 'MX'): [rec(WWW, 'MX', '10 mail.supplier.test.')],
        (RESOLVER, WWW, 'TXT'): [rec(WWW, 'TXT', '"v=spf1 -all"')],
        (AUTH, WWW, 'TXT'): [rec(WWW, 'TXT', '"v=spf1 -all"')],
    }


class FakeRun:
    """Stands in for subprocess.run: answers dig from a table and records every call."""

    def __init__(self, answers, *, missing=()):
        self.answers, self.missing, self.calls = answers, set(missing), []

    def __call__(self, argv, **kwargs):
        assert isinstance(argv, list) and not kwargs.get('shell')
        assert kwargs.get('timeout'), 'every call needs a timeout'
        self.calls.append(list(argv))
        if argv[0] in self.missing:
            raise FileNotFoundError(argv[0])
        if argv[0] != 'dig' or argv[1:] == ['-v']:
            return subprocess.CompletedProcess(argv, 0, b'', b'version')
        server = next(a[1:] for a in argv if a.startswith('@'))
        name, rtype = argv[-3 if '-q' in argv else -2], argv[-1]  # -q form checked below
        lines = self.answers.get((server, name, rtype), [])
        return subprocess.CompletedProcess(argv, 0, ''.join(f'{x}\n' for x in lines).encode(),
                                           b'')

    def digs(self):
        return [c for c in self.calls if c[0] == 'dig' and c[1:] != ['-v']]


@pytest.fixture
def stubs(monkeypatch):
    """Replaces the TLS, HTTP and port probes; records (address, name) of each call."""
    seen = {'tls': [], 'http': [], 'ports': [], 'cert_names': [WWW], 'location': None,
            'raise': {}, 'slow': set()}

    def tls(address, name, *, run, timeout=None):
        seen['tls'].append((address, name))
        return {'subject': f'CN={name}', 'names': list(seen['cert_names'])}

    def web(address, name, scheme, timeout=None, until=None):
        seen['http'].append((address, name, scheme))
        if address in seen['slow']:
            time.sleep(3)
        if name in seen['raise']:
            raise seen['raise'][name]
        return {'status': 301 if seen['location'] else 200, 'location': seen['location']}

    def port(address, number, timeout=None):
        seen['ports'].append((address, number))
        return 'open'
    monkeypatch.setattr(outside, 'tls_info', tls)
    monkeypatch.setattr(outside, 'http_info', web)
    monkeypatch.setattr(outside, 'port_state', port)
    return seen


def test_allowed_rules():
    doc = {'hosts': [{'id': 'a', 'names': ['app.listed.test'], 'addresses': ['192.0.2.10']}],
           'domains': ['mine.test']}
    table = {'other.test': ['192.0.2.10'], 'cdn.supplier.test': ['198.51.100.1']}

    def resolve(name):
        return table.get(name, [])
    for name in ('app.listed.test', 'APP.listed.test.', 'mine.test', 'deep.sub.mine.test',
                 'other.test'):
        assert outside.allowed(name, doc, resolve), name
    for name in ('cdn.supplier.test', 'notmine.test', 'listed.test', '*.mine.test'):
        assert not outside.allowed(name, doc, resolve), name


def test_dns_uses_only_the_given_resolvers(stubs):
    run = FakeRun(zone())
    got = outside.probe_target(make_target(), run=run)
    digs = run.digs()
    assert digs and all(sum(a.startswith('@') for a in c) == 1 for c in digs)
    assert {a for c in digs for a in c if a.startswith('@')} == {f'@{RESOLVER}', f'@{AUTH}'}
    dns = got['names'][WWW]['dns']
    assert dns['zone'] == {'name': 'mine.test', 'server': 'ns1.mine.test', 'address': AUTH}
    assert set(dns['records']) == set(outside.RECORD_TYPES)
    assert dns['records']['A'] == {'resolver': [f'{WWW} A 192.0.2.10'],
                                   'nameserver': [f'{WWW} A 192.0.2.10'], 'agree': True}
    assert dns['records']['CAA'] == {'resolver': [], 'nameserver': [], 'agree': True}
    assert got['tools'] == {'dig': True, 'openssl': True}
    assert got['names'][WWW]['ports'] == {'192.0.2.10': {'22': 'open', '80': 'open',
                                                         '443': 'open'}}
    custom = FakeRun({(k[0].replace(RESOLVER, '9.9.9.9'), *k[1:]): v
                      for k, v in zone().items()})
    outside.probe_target(make_target(outside={'resolver': '9.9.9.9', 'ports': [8443]}),
                         run=custom)
    assert {a for c in custom.digs() for a in c if a.startswith('@')} == {'@9.9.9.9',
                                                                          f'@{AUTH}'}
    assert stubs['ports'][-1] == ('192.0.2.10', 8443)


def test_dns_disagreement_is_reported(stubs):
    got = outside.probe_target(make_target(), run=FakeRun(zone(auth_a='192.0.2.11')))
    a = got['names'][WWW]['dns']['records']['A']
    assert a['agree'] is False and a['nameserver'] == [f'{WWW} A 192.0.2.11']
    assert {addr for addr, _ in stubs['tls']} == {'192.0.2.10', '192.0.2.11'}
    assert set(got['names'][WWW]['http']) == {'192.0.2.10', '192.0.2.11'}
    assert {addr for addr, _ in stubs['ports']} == {'192.0.2.10'}
    assert got['names'][WWW]['skipped'] == [{'address': '192.0.2.11', 'parts': ['ports'],
                                             'reason': 'not listed'}]


def test_foreign_certificate_names_are_not_probed(stubs):
    answers = zone()
    answers[(RESOLVER, 'api.mine.test', 'A')] = [rec('api.mine.test', 'A', '192.0.2.20')]
    answers[(RESOLVER, 'cdn.supplier.test', 'A')] = [rec('cdn.supplier.test', 'A',
                                                         '198.51.100.1')]
    stubs['cert_names'] = [WWW, 'api.mine.test', 'cdn.supplier.test', '*.mine.test']
    stubs['location'] = 'https://login.supplier.test/start'
    run = FakeRun(answers)
    doc = make_target(hosts=[{'id': 'web', 'names': [WWW], 'addresses': ['192.0.2.10']}])
    got = outside.probe_target(doc, run=run)
    assert sorted(got['names']) == ['api.mine.test', WWW]
    assert {'cdn.supplier.test': 'not allowed', '*.mine.test': 'invalid',
            'login.supplier.test': 'not a probe target',
            'mail.supplier.test': 'not a probe target',
            'ns1.mine.test': 'not a probe target'}.items() <= unprobed(got).items()
    assert not set(unprobed(got)) & set(got['names'])
    probed = {name for _, name in stubs['tls']} | {name for _, name, _ in stubs['http']}
    assert probed == {WWW, 'api.mine.test'}
    assert '198.51.100.1' not in {addr for addr, _ in stubs['ports']}
    foreign = [c for c in run.digs() if any('supplier' in a for a in c)]
    assert foreign and all(f'@{RESOLVER}' in c and c[-1] in ('A', 'AAAA') for c in foreign)
    assert got['names'][WWW]['http']['192.0.2.10']['https']['location'].endswith('/start')


def test_missing_tools_degrade(stubs):
    run = FakeRun(zone(), missing=('dig', 'openssl'))
    got = outside.probe_target(make_target(), run=run)
    assert got['tools'] == {'dig': False, 'openssl': False}
    assert got['names'][WWW] == {'dns': {}, 'tls': {}, 'http': {}, 'ports': {}, 'skipped': []}
    assert isinstance(got['elapsed_s'], float)
    run = FakeRun(zone(), missing=('openssl',))
    got = outside.probe_target(make_target(), run=run)
    assert got['tools'] == {'dig': True, 'openssl': False}
    assert got['names'][WWW]['tls'] == {} and stubs['tls'] == []
    assert got['names'][WWW]['http']['192.0.2.10']['http']['status'] == 200
    assert all(c[0] != 'openssl' or c[1:] == ['version'] for c in run.calls)


def test_valid_names():
    assert outside.valid_name('WWW.Mine.Test.') == 'www.mine.test'
    assert outside.valid_name('xn--bcher-kva.mine.test') == 'xn--bcher-kva.mine.test'
    assert outside.valid_name('a' * 63 + '.test') == 'a' * 63 + '.test'
    for bad in ('@evil.test', '-f/etc/passwd', '+tcp', '-x.mine.test', 'x-.mine.test',
                'a b.mine.test', 'bad\x00.mine.test', 'a\n.mine.test', '*.mine.test',
                'a..mine.test', '', '.', 'a' * 64 + '.test', ('a' * 60 + '.') * 5 + 'test',
                'bücher.test', 'K.test', ' www.mine.test', 'a_b.mine.test', None):
        assert outside.valid_name(bad) is None, repr(bad)


HOSTILE = ['@evil.test', '-f/etc/passwd', '+tcp', '-b192.0.2.99', 'bad\x00.mine.test',
           'a b.mine.test', '-x.mine.test', 'x' * 64 + '.mine.test']


def test_hostile_certificate_names_never_reach_a_command(stubs):
    stubs['cert_names'] = [WWW, *HOSTILE]
    run = FakeRun(zone())
    got = outside.probe_target(make_target(), run=run)
    assert list(got['names']) == [WWW]
    for bad in HOSTILE:
        assert unprobed(got)[bad[:outside.SHOWN_MAX]] == 'invalid'
    words = [a for c in run.calls for a in c] + [n for _, n in stubs['tls']]
    words += [n for _, n, _ in stubs['http']]
    assert not {a for a in words if any(bad in a for bad in HOSTILE)}
    for call in run.digs():
        assert call[-4] == '-q' and call[-2] == '-t'
        assert [a for a in call if a.startswith('@')] == [call[5]]


def test_hostile_host_name_in_the_target_is_not_probed(stubs):
    doc = make_target(hosts=[{'id': 'web', 'names': [WWW, '@evil.test'],
                              'addresses': ['192.0.2.10']}])
    got = outside.probe_target(doc, run=FakeRun(zone()))
    assert list(got['names']) == [WWW] and unprobed(got)['@evil.test'] == 'invalid'


def test_address_rule_name_is_contacted_only_at_listed_addresses(stubs):
    answers = zone()
    answers[(RESOLVER, 'other.test', 'A')] = [rec('other.test', 'A', '192.0.2.10'),
                                              rec('other.test', 'A', '198.51.100.7')]
    stubs['cert_names'] = [WWW, 'other.test']
    got = outside.probe_target(make_target(), run=FakeRun(answers))
    assert 'other.test' in got['names']
    other = got['names']['other.test']
    contacted = {a for a, n in stubs['tls'] if n == 'other.test'}
    contacted |= {a for a, n, _ in stubs['http'] if n == 'other.test'}
    assert contacted == {'192.0.2.10'}
    assert set(other['http']) == {'192.0.2.10'} and set(other['ports']) == {'192.0.2.10'}
    assert other['skipped'] == [{'address': '198.51.100.7', 'parts': ['tls', 'http', 'ports'],
                                 'reason': 'not listed'}]
    assert '198.51.100.7' not in {a for a, _ in stubs['ports']}


def test_cname_chain_address_gets_no_port_connect(stubs):
    answers = zone()
    answers[(RESOLVER, WWW, 'A')] = [rec(WWW, 'CNAME', 'cdn.supplier.test.'),
                                     rec('cdn.supplier.test', 'A', '198.51.100.9')]
    answers[(AUTH, WWW, 'A')] = [rec(WWW, 'CNAME', 'cdn.supplier.test.')]
    doc = make_target(hosts=[{'id': 'web', 'names': [WWW], 'addresses': ['192.0.2.99']}])
    got = outside.probe_target(doc, run=FakeRun(answers))
    entry = got['names'][WWW]
    assert '198.51.100.9' in entry['http'] and entry['ports'] == {}
    assert entry['skipped'] == [{'address': '198.51.100.9', 'parts': ['ports'],
                                 'reason': 'not listed'}]
    assert unprobed(got)['cdn.supplier.test'] == 'not a probe target'
    assert not stubs['ports']


def test_one_failing_name_leaves_the_others_probed(stubs, monkeypatch):
    answers = zone()
    answers[(RESOLVER, 'api.mine.test', 'A')] = [rec('api.mine.test', 'A', '192.0.2.10')]
    stubs['cert_names'] = [WWW, 'api.mine.test']
    stubs['raise'] = {'api.mine.test': ValueError('bad header')}
    got = outside.probe_target(make_target(), run=FakeRun(answers))
    assert got['names'][WWW]['http']['192.0.2.10']['http']['status'] == 200
    assert got['names']['api.mine.test']['http']['192.0.2.10']['http'] == {
        'error': 'ValueError'}
    real = outside._Prober.dns

    def broken(self, name):
        if name == WWW:
            raise RuntimeError('parse')
        return real(self, name)
    monkeypatch.setattr(outside._Prober, 'dns', broken)
    doc = make_target(hosts=[{'id': 'web', 'names': [WWW, 'api.mine.test'],
                              'addresses': ['192.0.2.10']}])
    got = outside.probe_target(doc, run=FakeRun(answers))
    assert got['names'][WWW]['dns'] == {'error': 'RuntimeError'}
    assert got['names']['api.mine.test']['dns']['records']['A']['resolver']


def test_zone_walk_stops_at_the_domain(stubs):
    doc = make_target(hosts=[{'id': 'web', 'names': ['www.shop.co.test']}],
                      domains=['shop.co.test'])
    run = FakeRun({})
    outside.probe_target(doc, run=run)
    asked = [c[-3] for c in run.digs() if c[-1] == 'NS']
    assert 'shop.co.test' in asked and 'co.test' not in asked


def test_a_clean_result_passes_the_second_check(stubs, monkeypatch):
    # The keys of outside.json must not read as credential labels to the mask (e.g. "auth").
    monkeypatch.setattr(scan, 'external_scanner', lambda: None)
    doc = make_target(hosts=[{'id': 'web', 'names': [WWW, 'lone.other.test']}])
    got = outside.probe_target(doc, run=FakeRun(zone()))
    assert got['names']['lone.other.test']['dns']['zone'] is None
    text = (json.dumps(got, indent=2) + '\n').encode()
    section = bundle.Section('outside', 'net', 'named', 'ok', '-', None, None, text)
    assert scan.scan_sections([section]) == []


SLOW = 'slow.mine.test'


class HangingRun(FakeRun):
    """A FakeRun whose dig hangs for the whole timeout on the names in `hang`."""

    def __init__(self, answers, hang=(), delay=0.0, hang_s=4):
        super().__init__(answers)
        self.hang, self.delay, self.lock = set(hang), delay, threading.Lock()
        self.hang_s = hang_s
        self.active = self.most = 0

    def __call__(self, argv, **kwargs):
        with self.lock:
            self.active += 1
            self.most = max(self.most, self.active)
        try:
            if argv[0] == 'dig' and '-q' in argv and argv[argv.index('-q') + 1] in self.hang:
                time.sleep(self.hang_s)  # by default, past any timeout it was given
                raise subprocess.TimeoutExpired(argv, kwargs['timeout'])
            time.sleep(self.delay)
            return super().__call__(argv, **kwargs)
        finally:
            with self.lock:
                self.active -= 1


def test_the_deadline_holds_and_finished_names_keep_their_results(stubs):
    target = make_target()
    target['hosts'][0]['names'].append(SLOW)
    start = time.monotonic()
    got = outside.probe_target(target, run=HangingRun(zone(), hang={SLOW}), deadline=1.5)
    assert time.monotonic() - start < 1.5 + outside.GRACE_S + 0.5
    assert 'timeout' not in got['names'][WWW]
    assert got['names'][WWW]['dns']['records']['A']['resolver']
    assert got['names'][WWW]['http']
    assert 'dns' in got['names'][SLOW]['timeout']
    json.dumps(got)  # outside.json is always written


def test_a_cut_name_keeps_the_parts_of_its_finished_addresses(stubs):
    answers = zone()
    answers[(RESOLVER, WWW, 'A')] = [rec(WWW, 'A', '192.0.2.10'), rec(WWW, 'A', '192.0.2.11')]
    stubs['slow'] = {'192.0.2.11'}
    got = outside.probe_target(make_target(), run=FakeRun(answers), deadline=1.0)
    entry = got['names'][WWW]
    assert entry['timeout'] == ['tls', 'http', 'ports']
    assert set(entry['http']['192.0.2.10']) == {'http', 'https'}
    assert entry['tls']['192.0.2.10'] and entry['ports']['192.0.2.10']
    assert '192.0.2.11' not in entry['http']


def test_a_name_costs_its_slowest_call_not_the_sum(stubs, monkeypatch):
    # A CDN answers 522 only after its origin timeout: one at a time, 4 x 2 calls miss it.
    cdn = ['198.51.100.1', '198.51.100.2', '2001:db8::1', '2001:db8::2']
    answers = zone()
    for server in (RESOLVER, AUTH):
        answers[(server, WWW, 'A')] = [rec(WWW, 'A', a) for a in cdn[:2]]
        answers[(server, WWW, 'AAAA')] = [rec(WWW, 'AAAA', a) for a in cdn[2:]]

    def origin_timeout(address, name, scheme, timeout=None, until=None):
        time.sleep(0.4)
        return {'status': 522, 'location': None}
    monkeypatch.setattr(outside, 'http_info', origin_timeout)
    got = outside.probe_target(make_target(), run=FakeRun(answers), deadline=2.0)
    entry = got['names'][WWW]
    assert 'timeout' not in entry
    assert list(entry['http']) == cdn
    assert {s: r['status'] for a in cdn for s, r in entry['http'][a].items()} == {
        'http': 522, 'https': 522}
    assert all(set(entry['http'][a]) == {'http', 'https'} for a in cdn)


def test_http_timeout_outlasts_the_cdn_origin_timeout():
    assert outside.CDN_ORIGIN_TIMEOUT_S == 19
    assert outside.CDN_ORIGIN_TIMEOUT_S < outside.HTTP_TIMEOUT < outside.DEADLINE_S


def test_a_certificate_name_lookup_cut_short_reads_timeout(stubs):
    stubs['cert_names'] = [WWW, 'cdn.other.test']
    run = HangingRun(zone(), hang={'cdn.other.test'}, hang_s=0.05)
    got = outside.probe_target(make_target(), run=run)
    assert unprobed(got)['cdn.other.test'] == 'timeout'


class SilentRun(FakeRun):
    """A FakeRun whose dig gets no reply for the names in `silent`: dig exits 9."""

    def __init__(self, answers, silent):
        super().__init__(answers)
        self.silent = set(silent)

    def __call__(self, argv, **kwargs):
        if argv[0] == 'dig' and '-q' in argv and argv[argv.index('-q') + 1] in self.silent:
            self.calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 9, b'', b'')
        return super().__call__(argv, **kwargs)


def test_cert_name_whose_lookup_times_out_reads_timeout(stubs):
    stubs['cert_names'] = [WWW, 'cdn.other.test']
    got = outside.probe_target(make_target(), run=SilentRun(zone(), {'cdn.other.test'}))
    assert unprobed(got)['cdn.other.test'] == 'timeout'


def test_overlapping_domains_pick_the_longest_zone():
    # Only example.org has a zone: a walk past the a.example.org entry would find it.
    answers = {(RESOLVER, 'example.org', 'NS'): [rec('example.org', 'NS', 'ns1.example.org.')],
               (RESOLVER, 'ns1.example.org', 'A'): [rec('ns1.example.org', 'A', AUTH)]}
    rng = random.Random(22)
    for _ in range(20):
        domains = ['example.org', 'a.example.org', 'other.test']
        rng.shuffle(domains)
        run = FakeRun(answers)
        prober = outside._Prober(make_target(domains=domains), run)
        # A set's order follows the hash seed; a list makes each order occur on every run.
        prober.domains = domains
        assert prober.zone('x.a.example.org') is None, domains
        asked = [c[-3] for c in run.digs() if c[-1] == 'NS']
        assert asked == ['x.a.example.org', 'a.example.org'], domains


TRICKLE = r'''
import json, socket, subprocess, sys, threading, time
sys.path.insert(0, sys.argv[1])
import outside
srv = socket.create_server(('127.0.0.1', 0))
def drip(conn):
    conn.recv(4096)
    try:
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n')
        while True:  # one byte at a time, well inside any per-read timeout
            conn.sendall(b'x')
            time.sleep(0.2)
    except OSError:
        pass
def serve():
    while True:
        threading.Thread(target=drip, args=(srv.accept()[0],), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
outside.HTTP_PORTS = {'http': srv.getsockname()[1]}
def run(argv, **kwargs):
    out = b''
    if argv[0] == 'dig' and argv[-1] == 'A' and 'www.mine.test' in argv:
        out = b'www.mine.test. 60 IN A 127.0.0.1\n'
    return subprocess.CompletedProcess(argv, 0, out, b'')
target = {'schema': 1, 'id': 'demo', 'outside': {'ports': []},
          'hosts': [{'id': 'web', 'names': ['www.mine.test'], 'addresses': ['192.0.2.10']}]}
start = time.monotonic()
got = outside.probe_target(target, run=run, deadline=2.0)
print(json.dumps([time.monotonic() - start, got['names']['www.mine.test']]))
'''


def test_a_trickling_server_cannot_hold_the_run_or_the_process():
    here = str(Path(outside.__file__).parent)
    proc = subprocess.run(['python3', '-I', '-c', TRICKLE, here],
                          capture_output=True, timeout=20, check=False)
    assert proc.returncode == 0, proc.stderr.decode(errors='replace')[-500:]
    took, entry = json.loads(proc.stdout)
    assert took < 3.0
    assert entry['http']['127.0.0.1']['http'] == {'error': 'Timeout'}


def test_names_are_probed_in_parallel_with_a_small_pool(stubs):
    names = [f'n{k}.mine.test' for k in range(20)]
    target = make_target()
    target['hosts'][0]['names'] = names
    fake = HangingRun(zone(), delay=0.02)
    got = outside.probe_target(target, run=fake)
    assert sorted(got['names']) == sorted(names)
    assert 1 < fake.most <= outside.MAX_WORKERS == 8


def test_a_dead_name_costs_seconds():
    assert outside.DEADLINE_S == 90 and outside.DIG_TIMEOUT <= 5
    fake = FakeRun({})
    prober = outside._Prober(make_target(), fake)
    prober.dig(RESOLVER, WWW, 'A')
    (call,) = fake.digs()
    assert '+time=3' in call and '+tries=1' in call


def test_elapsed_uses_the_given_clock(stubs):
    ticks = iter([10.0, 12.5])
    got = outside.probe_target(make_target(), run=FakeRun(zone()), now=lambda: next(ticks))
    assert got['elapsed_s'] == 2.5


# Local servers: a self-signed certificate made in tmp_path, never committed.

def make_cert(tmp_path):
    key, cert = tmp_path / 'key.pem', tmp_path / 'cert.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout',
                    str(key), '-out', str(cert), '-days', '2', '-subj', '/CN=local.test',
                    '-addext', 'subjectAltName=DNS:local.test,DNS:foreign.example'],
                   check=True, capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
    return key, cert


def server_context(tmp_path, sni):
    key, cert = make_cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.sni_callback = lambda sock, name, _: sni.append(name)
    return ctx, cert


@contextlib.contextmanager
def tls_listener(ctx):
    """A TLS server on 127.0.0.1 for one client: a handshake, then wait for the client to go."""
    srv = socket.create_server(('127.0.0.1', 0))
    srv.settimeout(10)

    def serve():
        with contextlib.suppress(OSError):
            conn, _ = srv.accept()
            with ctx.wrap_socket(conn, server_side=True) as s:
                s.settimeout(10)
                while s.recv(1024):
                    pass
    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        yield srv.getsockname()[1]
    finally:
        srv.close()
        worker.join(5)


def test_tls_fields_from_a_local_server(tmp_path):
    sni, kwargs = [], []
    ctx, cert = server_context(tmp_path, sni)

    def spy(argv, **kw):
        kwargs.append((argv[:2], kw))
        return subprocess.run(argv, **kw)
    with tls_listener(ctx) as port:
        got = outside.tls_info('127.0.0.1', 'local.test', port=port, run=spy)
    der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding='ascii'))
    digest = hashlib.sha256(der).hexdigest().upper()
    assert got['sha256'] == ':'.join(digest[i:i + 2] for i in range(0, 64, 2))
    assert 'local.test' in got['subject'] and 'local.test' in got['issuer']
    assert got['not_before'].endswith('GMT') and got['not_after'].endswith('GMT')
    assert got['names'] == ['foreign.example', 'local.test']
    assert sni == ['local.test']
    s_client = next(kw for head, kw in kwargs if head == ['openssl', 's_client'])
    assert s_client['stdin'] == subprocess.DEVNULL and s_client['timeout']


def test_tls_unreachable_records_the_error(tmp_path):
    with socket.create_server(('127.0.0.1', 0)) as probe:
        port = probe.getsockname()[1]
    got = outside.tls_info('127.0.0.1', 'local.test', port=port)
    assert set(got) == {'error'} and got['error']


class Handler(http.server.BaseHTTPRequestHandler):
    """Serves `/` from the server's `reply` (status, headers, body, delay); logs requests."""

    def do_GET(self):  # noqa: N802 (http.server API)
        self.server.seen.append((self.command, self.path, self.headers.get('Host'),
                                 self.headers.get('User-Agent'), self.headers.get('Cookie')))
        status, headers, body, delay = self.server.reply
        time.sleep(delay)
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def web_server(reply, ctx=None):
    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    srv.reply, srv.seen = reply, []
    if ctx is not None:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    worker = threading.Thread(target=srv.serve_forever, daemon=True)
    worker.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()
        worker.join(5)


PAGE = b'<html><head><title>\n  Hello   local\n</title></head><body>hi</body></html>'
COOKIES = [('Set-Cookie', 'sid=COOKIE_VALUE_42; Path=/; Secure; HttpOnly; SameSite=Lax'),
           ('Set-Cookie', 'pref=dark')]


def test_http_fields_from_a_local_server(tmp_path):
    with web_server((200, COOKIES, PAGE, 0)) as srv:
        got = outside.http_info('127.0.0.1', 'local.test', 'http',
                                port=srv.server_address[1])
        assert srv.seen == [('GET', '/', 'local.test', outside.USER_AGENT, None)]
    assert got['status'] == 200 and got['title'] == 'Hello local'
    assert got['body_bytes'] == len(PAGE)
    assert got['body_sha256'] == hashlib.sha256(PAGE).hexdigest()
    assert got['server'].startswith('BaseHTTP') and got['location'] is None
    assert got['cookies'] == [
        {'name': 'sid', 'secure': True, 'httponly': True, 'samesite': 'Lax'},
        {'name': 'pref', 'secure': False, 'httponly': False, 'samesite': None}]
    assert 'COOKIE_VALUE_42' not in json.dumps(got) and 'hi</body>' not in json.dumps(got)
    long_title = b'<title>' + b'x' * 500 + b'</title>'
    redirect = [('Location', 'https://login.supplier.test/start')]
    with web_server((301, redirect, long_title, 0)) as srv:
        got = outside.http_info('127.0.0.1', 'local.test', 'http',
                                port=srv.server_address[1])
        assert len(srv.seen) == 1, 'a redirect is recorded, never followed'
    assert got['status'] == 301 and got['location'] == 'https://login.supplier.test/start'
    assert len(got['title']) == 200
    sni = []
    ctx, _ = server_context(tmp_path, sni)
    hsts = [('Strict-Transport-Security', 'max-age=63072000')]
    with web_server((200, hsts, PAGE, 0), ctx) as srv:
        got = outside.http_info('127.0.0.1', 'local.test', 'https',
                                port=srv.server_address[1])
        assert srv.seen[0][2] == 'local.test'
    assert got['status'] == 200 and got['hsts'] == 'max-age=63072000'
    assert sni == ['local.test']


def test_slow_server_is_not_called_dead_early():
    with web_server((200, [], PAGE, 3)) as srv:
        start = time.monotonic()
        got = outside.http_info('127.0.0.1', 'local.test', 'http',
                                port=srv.server_address[1])
    assert time.monotonic() - start >= 3
    assert got['status'] == 200 and 'error' not in got
    assert outside.HTTP_TIMEOUT == 35


def test_http_refused_records_the_error():
    with socket.create_server(('127.0.0.1', 0)) as probe:
        port = probe.getsockname()[1]
    assert outside.http_info('127.0.0.1', 'local.test', 'http', port=port) == {
        'error': 'ConnectionRefusedError'}


@pytest.mark.parametrize('location', ['http://h:abc/', 'http://[bad/'])
def test_bad_location_is_recorded_not_raised(location):
    with web_server((301, [('Location', location)], b'', 0)) as srv:
        got = outside.http_info('127.0.0.1', 'local.test', 'http',
                                port=srv.server_address[1])
    assert got['status'] == 301 and got['location'] is None
    assert got['location_error'] == 'ValueError'


def test_bad_name_is_refused_before_any_contact():
    assert outside.http_info('127.0.0.1', 'a\r\nb.test', 'http', port=9) == {
        'error': 'InvalidName'}
    assert outside.tls_info('127.0.0.1', '-servername', run=None) == {'error': 'InvalidName'}


def test_ports_states(monkeypatch):
    with socket.create_server(('127.0.0.1', 0)) as srv:
        assert outside.port_state('127.0.0.1', srv.getsockname()[1]) == 'open'
    with socket.create_server(('127.0.0.1', 0)) as probe:
        closed = probe.getsockname()[1]
    assert outside.port_state('127.0.0.1', closed) == 'closed'
    timeouts = []

    def silent(address, timeout):
        timeouts.append(timeout)
        raise TimeoutError('timed out')
    monkeypatch.setattr(outside.socket, 'create_connection', silent)
    assert outside.port_state('192.0.2.1', 22) == 'filtered'
    assert timeouts == [5]
