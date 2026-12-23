"""Tests for the outside parser: `net/outside.json` to hostname, dns, certificate, http,
port and coverage facts. All names and addresses are made up."""
import copy

import facts
import parsers
from conftest import make_run

TARGET = {
    'schema': 1, 'id': 'demo', 'domains': ['example.org'],
    'hosts': [{'id': 'web', 'ssh': 'web', 'names': ['www.example.org'],
               'addresses': ['192.0.2.10']}],
}
ZONE = {'name': 'example.org', 'server': 'ns1.example.org', 'address': '198.51.100.53'}
CERT = {'subject': 'CN = www.example.org', 'issuer': 'CN = Example CA',
        'not_before': 'Nov  1 00:00:00 2026 GMT', 'not_after': 'Jan 30 00:00:00 2027 GMT',
        'names': ['api.example.org', 'www.example.org'], 'sha256': 'AB:CD:EF'}
REDIRECT = {'status': 301, 'location': 'https://www.example.org/', 'location_error': None,
            'server': 'nginx', 'title': None, 'body_bytes': 162, 'body_sha256': 'aa11',
            'body_capped': False, 'hsts': None, 'cookies': []}
PAGE = {'status': 200, 'location': None, 'location_error': None, 'server': 'nginx',
        'title': 'Welcome', 'body_bytes': 5120, 'body_sha256': 'bb22', 'body_capped': False,
        'hsts': 'max-age=31536000',
        'cookies': [{'name': 'sid', 'secure': True, 'httponly': True, 'samesite': 'Lax'}]}
PORTS = {'22': 'open', '80': 'open', '443': 'closed'}


def _rec(resolver, nameserver, agree):
    return {'resolver': resolver, 'nameserver': nameserver, 'agree': agree}


OUTSIDE = {
    'tools': {'dig': True, 'openssl': True},
    'names': {
        'www.example.org': {
            'dns': {'zone': ZONE, 'records': {
                'A': _rec(['www.example.org A 192.0.2.10'],
                          ['www.example.org A 192.0.2.10'], True),
                'AAAA': _rec(['www.example.org AAAA 2001:db8::10'], {'error': 'Timeout'},
                             False),
                'MX': _rec([], None, False),
                'TXT': _rec(['www.example.org TXT "v=spf1 -all"'],
                            ['www.example.org TXT "v=spf1 -all"'], True)}},
            'tls': {'192.0.2.10': CERT, '2001:db8::10': {'error': 'NoCertificate'}},
            'http': {'192.0.2.10': {'http': REDIRECT, 'https': PAGE},
                     '2001:db8::10': {'http': {'error': 'ConnectionRefusedError'},
                                      'https': PAGE}},
            'ports': {'192.0.2.10': PORTS},
            'skipped': [{'address': '2001:db8::10', 'parts': ['ports'],
                         'reason': 'not listed'}]},
        'api.example.org': {
            'dns': {'zone': ZONE, 'records': {
                'A': _rec(['api.example.org CNAME www.example.org',
                           'www.example.org A 192.0.2.10'], None, False)}},
            'tls': {}, 'http': {}, 'ports': {'192.0.2.10': PORTS}, 'skipped': [],
            'timeout': ['tls', 'http']},
        'mail.example.net': {
            'dns': {'zone': None, 'records': {
                'A': _rec(['mail.example.net A 192.0.2.10'], None, False)}},
            'tls': {}, 'http': {}, 'ports': {'192.0.2.10': {'22': {'error': 'OSError'},
                                                            '80': 'open', '443': 'closed'}},
            'skipped': [], 'timeout': ['ports']},
        'broken.example.org': {'error': 'RuntimeError'},
    },
    'not_probed': [{'name': '*.example.org', 'reason': 'invalid'},
                   {'name': 'shop.example.net', 'reason': 'not allowed'}],
    'elapsed_s': 12.5,
}


def _parse(outside=OUTSIDE, target=TARGET):
    fs = facts.FactSet()
    parsers.parse_outside(copy.deepcopy(outside), copy.deepcopy(target), fs)
    return fs


def _data(fs, ftype, *key):
    fact = fs.get(facts.fact_id(ftype, None, *key))
    assert fact is not None, (ftype, key)
    assert fact['src'] == {'outside': True}
    return fact['data']


def _coverage(fs):
    fact = fs.get(facts.fact_id('coverage', 'outside', 'outside'))
    assert fact['src'] == {'outside': True}
    return fact['data']


def test_dns_facts_keep_both_answers_and_union_their_values():
    fs = _parse()
    a = _data(fs, 'dns', 'www.example.org', 'A')
    assert a == {'values': ['192.0.2.10'], 'resolver': ['www.example.org A 192.0.2.10'],
                 'nameserver': ['www.example.org A 192.0.2.10'], 'agree': True}
    aaaa = _data(fs, 'dns', 'www.example.org', 'AAAA')
    assert aaaa['values'] == ['2001:db8::10']
    assert aaaa['nameserver'] == {'error': 'Timeout'} and aaaa['agree'] is False
    mx = _data(fs, 'dns', 'www.example.org', 'MX')
    assert mx == {'values': [], 'resolver': [], 'nameserver': None, 'agree': False}
    assert _data(fs, 'dns', 'www.example.org', 'TXT')['values'] == ['"v=spf1 -all"']
    # A CNAME chain: the final A answer counts, the CNAME line does not.
    assert _data(fs, 'dns', 'api.example.org', 'A')['values'] == ['192.0.2.10']


def test_hostname_facts_for_probed_names():
    fs = _parse()
    www = _data(fs, 'hostname', 'www.example.org')
    assert www == {'zone': ZONE, 'addresses': ['192.0.2.10', '2001:db8::10'],
                   'allowed': 'listed', 'not_probed': None,
                   'skipped': [{'address': '2001:db8::10', 'parts': ['ports'],
                                'reason': 'not listed'}],
                   'timeout': []}
    assert _data(fs, 'hostname', 'api.example.org')['allowed'] == 'domain'
    mail = _data(fs, 'hostname', 'mail.example.net')
    assert mail['allowed'] == 'address' and mail['zone'] is None
    assert mail['timeout'] == ['ports']


def test_not_probed_names_hold_their_reason():
    fs = _parse()
    assert _data(fs, 'hostname', '*.example.org') == {
        'zone': None, 'addresses': [], 'allowed': None, 'not_probed': 'invalid',
        'skipped': [], 'timeout': []}
    assert _data(fs, 'hostname', 'shop.example.net')['not_probed'] == 'not allowed'


def test_an_empty_not_probed_name_is_dropped_with_a_note():
    outside = copy.deepcopy(OUTSIDE)
    outside['not_probed'].append({'name': '', 'reason': 'invalid'})
    fs = _parse(outside)
    assert len(fs.of_type('hostname')) == 6
    assert _coverage(fs)['notes'][-1] == 'an empty not-probed name was dropped'


def test_a_failed_name_keeps_its_error():
    fs = _parse()
    broken = _data(fs, 'hostname', 'broken.example.org')
    assert broken['error'] == 'RuntimeError' and broken['addresses'] == []
    assert broken['allowed'] == 'domain'
    assert not [f for f, _ in fs.of_type('dns') if 'broken' in f]


def test_certificate_facts_per_name_and_address():
    fs = _parse()
    cert = _data(fs, 'certificate', 'www.example.org', '192.0.2.10')
    assert cert == {**CERT, 'key_mode': None, 'key_owner': None}
    assert _data(fs, 'certificate', 'www.example.org', '2001:db8::10') == {
        'error': 'NoCertificate'}


def test_http_facts_per_name_address_and_scheme():
    fs = _parse()
    assert _data(fs, 'http', 'www.example.org', '192.0.2.10', 'http') == REDIRECT
    https = _data(fs, 'http', 'www.example.org', '192.0.2.10', 'https')
    for key in ('status', 'location', 'server', 'title', 'hsts', 'cookies', 'body_bytes',
                'body_sha256'):
        assert https[key] == PAGE[key]
    assert _data(fs, 'http', 'www.example.org', '2001:db8::10', 'http') == {
        'error': 'ConnectionRefusedError'}
    assert len(fs.of_type('http')) == 4


def test_port_facts_are_listed_and_merged_across_names():
    fs = _parse()
    assert _data(fs, 'port', '192.0.2.10', 'tcp', '80') == {'state': 'open',
                                                           'source': 'listed'}
    assert _data(fs, 'port', '192.0.2.10', 'tcp', '443')['state'] == 'closed'
    assert len(fs.of_type('port')) == 3


def test_a_failed_port_probe_keeps_its_error():
    outside = copy.deepcopy(OUTSIDE)
    del outside['names']['www.example.org']['ports']
    del outside['names']['api.example.org']['ports']
    fs = _parse(outside)
    assert _data(fs, 'port', '192.0.2.10', 'tcp', '22') == {'error': 'OSError',
                                                           'source': 'listed'}


def test_inside_ports_become_port_facts():
    outside = {**OUTSIDE, 'inside_ports': {
        '192.0.2.10': {'tcp/8443': 'open', 'tcp/5672': 'filtered', 'udp/1194': 'not tested',
                       'tcp/9000': {'error': 'ValueError'}},
        '2001:db8::10': {'tcp/8443': 'closed'}}}
    fs = _parse(outside)
    assert _data(fs, 'port', '192.0.2.10', 'tcp', '8443') == {'state': 'open',
                                                             'source': 'inside'}
    assert _data(fs, 'port', '192.0.2.10', 'tcp', '5672')['state'] == 'filtered'
    assert _data(fs, 'port', '192.0.2.10', 'udp', '1194')['state'] == 'not tested'
    assert _data(fs, 'port', '192.0.2.10', 'tcp', '9000') == {'error': 'ValueError',
                                                             'source': 'inside'}
    assert _data(fs, 'port', '2001:db8::10', 'tcp', '8443')['state'] == 'closed'
    assert _data(fs, 'port', '192.0.2.10', 'tcp', '80')['source'] == 'listed'
    assert len(fs.of_type('port')) == 8


def test_a_failed_inside_port_pass_is_a_coverage_note():
    fs = _parse({**OUTSIDE, 'inside_ports': {}, 'inside_ports_error': 'RuntimeError'})
    assert _coverage(fs)['notes'][-1] == 'inside ports failed: RuntimeError'
    assert len(fs.of_type('port')) == 3


def test_timeouts_become_coverage_notes():
    cover = _coverage(_parse())
    assert cover == {'status': 'ok', 'reason': '-', 'rc': None, 'ms': None, 'bytes': None,
                     'parsed': 'ok', 'partial': True,
                     'notes': ['timeout: tls, http: 1 name', 'timeout: ports: 1 name']}
    assert 'example' not in ' '.join(cover['notes'])


def test_a_whole_run_error_is_a_coverage_error():
    fs = _parse({'error': 'OSError', 'tools': {}, 'names': {}, 'not_probed': [],
                 'elapsed_s': None})
    cover = _coverage(fs)
    assert cover['status'] == 'error' and cover['partial'] is False
    assert cover['notes'] == ['outside probes failed: OSError']
    assert [f for f in fs.facts if not f.startswith('coverage:')] == []


def test_parse_run_writes_outside_facts(tmp_path):
    run = make_run(tmp_path / 't', [], outside=OUTSIDE, target=TARGET)
    doc = facts.parse_run(run, strict=True)
    assert doc['errors'] == []
    assert doc['facts'][facts.fact_id('hostname', None, 'www.example.org')]['data'][
        'allowed'] == 'listed'
    assert facts.check_facts(doc) == []


def test_a_run_without_outside_json_has_no_outside_facts(tmp_path):
    run = make_run(tmp_path / 't', [], target=TARGET)
    doc = facts.parse_run(run, strict=True)
    assert doc['errors'] == []
    kinds = {f['type'] for f in doc['facts'].values()}
    assert kinds.isdisjoint({'hostname', 'dns', 'http', 'port'})
    assert facts.fact_id('coverage', 'outside', 'outside') not in doc['facts']
