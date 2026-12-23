"""Tests for the lookups (OSV, endoflife.date, crt.sh, whois, GeoIP); no network is used."""
import json
import re
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest

import facts
import lookups
from conftest import fixture_text, make_run, section
from test_mmdb import build_db

HERE = Path(__file__).parent
ANSWERS = HERE / 'fixtures' / 'lookups'
NOW = datetime(2026, 11, 27, 10, 30, 0, tzinfo=timezone.utc)
BATCH = 'https://api.osv.dev/v1/querybatch'
VULN = 'https://api.osv.dev/v1/vulns/'
EOL = 'https://endoflife.date/api/v1/products/'
UBUNTU = {'id': 'ubuntu', 'version_id': '18.04', 'pretty': 'Ubuntu 18.04.6 LTS'}
DEBIAN = {'id': 'debian', 'version_id': '12', 'pretty': 'Debian GNU/Linux 12 (bookworm)'}


def _answer(name):
    return json.loads((ANSWERS / f'{name}.json').read_text(encoding='utf-8'))


class Fake:
    """A fake `fetch`: answers querybatch from `vulns`, details and products from dicts."""

    def __init__(self, *, vulns=None, records=None, products=None, pages=None, fail=()):
        self.vulns = vulns or {}  # (ecosystem, name, version) -> [id]
        self.records = records or {}
        self.products = products or {}
        self.pages = pages or {}  # (ecosystem, name, version) -> ids on the second page
        self.fail = fail  # url prefixes that raise TimeoutError
        self.calls = []
        self.lock = threading.Lock()

    def __call__(self, url, *, data=None, timeout):
        with self.lock:
            self.calls.append((url, data))
        assert timeout > 0
        if any(url.startswith(prefix) for prefix in self.fail):
            raise TimeoutError
        if url == BATCH:
            return json.dumps({'results': [self._result(q)
                                           for q in json.loads(data)['queries']]}).encode()
        if url.startswith(VULN):
            return json.dumps(self.records[url[len(VULN):]]).encode()
        if url.startswith(EOL):
            product = url[len(EOL):].rstrip('/')
            if product not in self.products:
                raise OSError('404')
            return json.dumps(self.products[product]).encode()
        raise AssertionError('unexpected url')

    def _result(self, query):
        key = (query['package']['ecosystem'], query['package']['name'], query['version'])
        if 'page_token' in query:
            assert query['page_token'] == 'page-2'
            ids = self.pages[key]
        else:
            ids = self.vulns.get(key, [])
        out = {'vulns': [{'id': i, 'modified': '2099-01-02T00:00:00Z'} for i in ids]}
        if 'page_token' not in query and key in self.pages:
            out['next_page_token'] = 'page-2'
        return out if ids or 'next_page_token' in out else {}

    def batches(self):
        return [json.loads(data)['queries'] for url, data in self.calls if url == BATCH]


def _pkg(name, version, source=None, source_version=None, status='ii'):
    return {'version': version, 'source': source or name,
            'source_version': source_version or version, 'status': status, 'manager': 'dpkg'}


def _doc(scopes, *, docker=None, enabled=('osv', 'endoflife'), services=None):
    """A facts document and target: `scopes` maps (host, target) to os, kernel, packages."""
    fs = facts.FactSet()
    for (host, target), spec in scopes.items():
        scope = facts.scope_of(host, target)
        src = {'host': host, 'target': target, 'probes': ['base.identity']}
        own = {'os': spec['os']}
        if 'kernel' in spec:
            own['kernel'] = {'release': spec['kernel'], 'machine': 'x86_64', 'version': '#1'}
        if target == 'host':
            fs.merge('host', host, (), own, src)
        else:
            fs.merge('container', host, (target[len('container:'):],), own, src)
        psrc = {'host': host, 'target': target, 'probes': ['base.packages']}
        for row in spec.get('packages', ()):
            fs.add('package', scope, (row[0],), _pkg(*row), psrc)
        fs.add('coverage', scope, ('base.packages',), {'status': 'ok', 'notes': []}, psrc)
    for host, server in (docker or {}).items():
        fs.add('docker', host, (), {'client': server, 'server': server, 'components': {},
                                    'daemon': {}},
               {'host': host, 'target': 'host', 'probes': ['docker.version']})
    for (scope, ftype), version in (services or {}).items():
        host, _, name = scope.partition('/')
        fs.add(ftype, scope, (), {'version': version},
               {'host': host, 'target': f'container:{name}' if name else 'host',
                'probes': ['svc.x']})
    hosts = sorted({host for host, _ in scopes})
    doc = {'schema': 1, 'target': 'demo', 'run': '20261127T100000Z',
           'collected': '2026-11-27T10:00:00Z', 'profile': 'quick',
           'hosts': {h: {'reached': True, 'privilege': 'root'} for h in hosts},
           'facts': fs.facts, 'errors': fs.errors,
           'lookups': {name: {'status': 'off', 'fetched': None, 'error': None, 'queries': 0}
                       for name in facts.LOOKUPS}}
    target = {'schema': 1, 'id': 'demo',
              'hosts': [{'id': h, 'ssh': f'{h}.example.org', 'names': [f'{h}.example.org'],
                         'addresses': ['192.0.2.10']} for h in hosts],
              'lookups': {name: True for name in enabled}}
    return doc, target


def _run(doc, target, tmp_path, fetch, **kw):
    lookups.run_lookups(doc, target, tmp_path, fetch=fetch, now=NOW, **kw)
    assert facts.check_facts(doc) == []
    return doc


def _of(doc, ftype):
    return {fid: f['data'] for fid, f in doc['facts'].items() if f['type'] == ftype}


def test_job_add_names_scope_or_only_the_lookup():
    fs = facts.FactSet()
    job = lookups.Job({}, {}, None, None, fs)
    job.add('support', 'web/app', ('nginx',), {}, 'endoflife')
    job.add('geo', None, ('192.0.2.10',), {}, 'geoip')
    assert fs.facts['support:web/app/nginx']['src'] == {
        'host': 'web', 'target': 'container:app', 'lookup': 'endoflife'}
    assert fs.facts['geo:192.0.2.10']['src'] == {'lookup': 'geoip'}


def test_ecosystem_names():
    assert lookups.ecosystems(UBUNTU) == ['Ubuntu:18.04:LTS', 'Ubuntu:Pro:18.04:LTS']
    assert lookups.ecosystems({'id': 'ubuntu', 'version_id': '22.10'}) == ['Ubuntu:22.10']
    assert lookups.ecosystems({'id': 'ubuntu', 'version_id': '19.04'}) == ['Ubuntu:19.04']
    assert lookups.ecosystems(DEBIAN) == ['Debian:12']
    assert lookups.ecosystems({'id': 'alpine', 'version_id': '3.18.4'}) == ['Alpine:v3.18']
    assert lookups.ecosystems({'id': 'centos', 'version_id': '7'}) == []
    assert lookups.ecosystems({'id': None, 'version_id': None}) == []


def test_one_query_per_source_package_and_version(tmp_path):
    rows = [('libssl3', '3.0.11-1~deb12u2', 'openssl'), ('openssl', '3.0.11-1~deb12u2'),
            ('adduser', '3.134'), ('oldtool', '1.0-1', None, None, 'rc')]
    doc, target = _doc({('web', 'host'): {'os': DEBIAN, 'packages': rows},
                        ('web', 'container:app'): {'os': DEBIAN, 'packages': rows},
                        ('db', 'host'): {'os': UBUNTU, 'packages': [('adduser', '3.116')]}})
    fake = Fake()
    _run(doc, target, tmp_path, fake)
    queries = [q for batch in fake.batches() for q in batch]
    assert sorted((q['package']['ecosystem'], q['package']['name'], q['version'])
                  for q in queries) == [
        ('Debian:12', 'adduser', '3.134'), ('Debian:12', 'openssl', '3.0.11-1~deb12u2'),
        ('Ubuntu:18.04:LTS', 'adduser', '3.116'), ('Ubuntu:Pro:18.04:LTS', 'adduser', '3.116')]
    assert doc['lookups']['osv'] == {'status': 'ok', 'fetched': '2026-11-27T10:30:00Z',
                                     'error': None, 'queries': 1}


def test_two_versions_of_one_source_keep_the_highest_per_id(tmp_path):
    rows = [('libfoo1', '1.2-3', 'foo'), ('libfoo2', '1.10-1', 'foo')]
    doc, target = _doc({('web', 'host'): {'os': DEBIAN, 'packages': rows}}, enabled=('osv',))
    record = dict(_answer('osv-debian'), affected=[])
    fake = Fake(vulns={('Debian:12', 'foo', '1.2-3'): ['V-1', 'V-2'],
                       ('Debian:12', 'foo', '1.10-1'): ['V-1']},
                records={'V-1': dict(record, id='V-1'), 'V-2': dict(record, id='V-2')})
    _run(doc, target, tmp_path, fake)
    got = _of(doc, 'vuln')
    assert (got['vuln:web/foo/V-1']['version'], got['vuln:web/foo/V-2']['version']) == (
        '1.10-1', '1.2-3')
    assert len(fake.batches()[0]) == 2


def test_querybatch_pages_and_batches_of_1000(tmp_path):
    rows = [(f'pkg{i:04d}', '1.0-1') for i in range(2300)]
    doc, target = _doc({('web', 'host'): {'os': DEBIAN, 'packages': rows}})
    first, paged = ('Debian:12', 'pkg0000', '1.0-1'), ('Debian:12', 'pkg2299', '1.0-1')
    record = _answer('osv-debian')
    records = {i: dict(record, id=i, affected=[]) for i in ('V-1', 'V-2', 'V-3')}
    fake = Fake(vulns={first: ['V-1'], paged: ['V-2']}, pages={paged: ['V-3']},
                records=records)
    _run(doc, target, tmp_path, fake)
    sizes = [len(batch) for batch in fake.batches()]
    assert sizes == [1000, 1000, 300, 1]
    assert fake.batches()[3][0]['page_token'] == 'page-2'
    assert sorted(_of(doc, 'vuln')) == ['vuln:web/pkg0000/V-1', 'vuln:web/pkg2299/V-2',
                                        'vuln:web/pkg2299/V-3']
    assert sorted(url for url, _ in fake.calls if url.startswith(VULN)) == [
        VULN + 'V-1', VULN + 'V-2', VULN + 'V-3']
    assert doc['lookups']['osv']['queries'] == 7


def test_vuln_facts_take_fixed_version_of_this_ecosystem(tmp_path):
    doc, target = _doc({('web', 'host'): {'os': UBUNTU, 'packages': [
        ('nginx-core', '1.14.0-0ubuntu1.7', 'nginx'), ('nginx', '1.14.0-0ubuntu1.7')]}},
        enabled=('osv',))
    record = _answer('osv-nginx-lts')
    rid = record['id']
    fake = Fake(vulns={('Ubuntu:18.04:LTS', 'nginx', '1.14.0-0ubuntu1.7'): [rid],
                       ('Ubuntu:Pro:18.04:LTS', 'nginx', '1.14.0-0ubuntu1.7'): [rid]},
                records={rid: record})
    _run(doc, target, tmp_path, fake)
    assert doc['facts'][f'vuln:web/nginx/{rid}'] == {
        'type': 'vuln', 'src': {'host': 'web', 'target': 'host', 'lookup': 'osv'},
        'data': {'package': 'nginx', 'version': '1.14.0-0ubuntu1.7', 'id': rid,
                 'aliases': ['CVE-2099-0101'], 'summary': 'made-up flaw in the request parser',
                 'severity': record['severity'], 'priority': 'medium',
                 'fixed': '1.14.0-0ubuntu1.11', 'fixed_pro': '1.14.0-0ubuntu1.11+esm2',
                 'published': '2099-01-01T00:00:00Z',
                 'ecosystems': ['Ubuntu:18.04:LTS', 'Ubuntu:Pro:18.04:LTS']}}
    assert [url for url, _ in fake.calls if url.startswith(VULN)] == [VULN + rid]
    assert doc['lookups']['endoflife']['status'] == 'off'


def test_vuln_priority_falls_back_to_urgency_then_database_severity(tmp_path):
    doc, target = _doc({('web', 'host'): {'os': DEBIAN, 'packages': [
        ('libssl3', '3.0.11-1~deb12u2', 'openssl')]}}, enabled=('osv',))
    record = _answer('osv-debian')
    plain = dict(record, id='DEBIAN-CVE-2099-0203',
                 affected=[dict(record['affected'][0], ecosystem_specific={})])
    key = ('Debian:12', 'openssl', '3.0.11-1~deb12u2')
    fake = Fake(vulns={key: [record['id'], plain['id']]},
                records={record['id']: record, plain['id']: plain})
    _run(doc, target, tmp_path, fake)
    got = _of(doc, 'vuln')
    first = got[f'vuln:web/openssl/{record["id"]}']
    assert (first['priority'], first['fixed'], first['fixed_pro'], first['severity'],
            first['summary'], first['ecosystems']) == (
        'low', '3.0.99-1~deb12u1', None, [], None, ['Debian:12'])
    assert got[f'vuln:web/openssl/{plain["id"]}']['priority'] == 'high'


def test_unsupported_ecosystem_is_noted(tmp_path):
    centos = {'id': 'centos', 'version_id': '7', 'pretty': 'CentOS Linux 7'}
    doc, target = _doc({('web', 'host'): {'os': centos, 'packages': [('bash', '4.2')]}},
                       enabled=('osv',))
    fake = Fake()
    _run(doc, target, tmp_path, fake)
    assert fake.calls == []
    assert doc['lookups']['osv'] == {'status': 'error', 'fetched': None,
                                     'error': 'unsupported ecosystem', 'queries': 0}
    assert doc['facts']['coverage:web/base.packages']['data']['notes'] == [
        'unsupported ecosystem']
    doc, target = _doc({('web', 'host'): {'os': centos, 'packages': [('bash', '4.2')]},
                        ('web', 'container:app'): {'os': DEBIAN, 'packages': [('bash', '5.2')]}},
                       enabled=('osv',))
    _run(doc, target, tmp_path / 'b', Fake())
    assert doc['lookups']['osv']['status'] == 'ok'
    assert doc['facts']['coverage:web/app/base.packages']['data']['notes'] == []


def test_upstream_version_and_cycle():
    assert lookups.upstream('1:8.0.19-0ubuntu5') == '8.0.19'
    assert lookups.upstream('4.15.0-88-generic') == '4.15.0'
    assert lookups.upstream('1.1.1-1ubuntu2.1~18.04.23') == '1.1.1'
    assert lookups.upstream('1.1.1f-1ubuntu2') == '1.1.1'
    assert lookups.upstream('2.4.7+dfsg-1') == '2.4.7'
    assert lookups.upstream('7.4.33~rc1') == '7.4.33'
    cycles = ['3.0', '1.1.1', '1.1.0', '1.0.2', '18', '1']
    assert lookups.cycle('1.1.1', cycles) == '1.1.1'
    assert lookups.cycle('3.0.11', cycles) == '3.0'
    assert lookups.cycle('18.19.1', cycles) == '18'
    assert lookups.cycle('10.2', cycles) is None
    assert lookups.cycle('', cycles) is None


def test_endoflife_cycle_matching(tmp_path):
    doc, target = _doc({('web', 'host'): {'os': UBUNTU, 'kernel': '4.15.0-88-generic',
                                          'packages': [
        ('mysql-server-core-8.0', '1:8.0.19-0ubuntu5', 'mysql-8.0'),
        ('libssl1.1', '1.1.1-1ubuntu2.1~18.04.23', 'openssl'),
        ('libssl1.0.0', '1.0.2n-1ubuntu5.13', 'openssl1.0'),
        ('bash', '4.4.18-2ubuntu1')]}}, enabled=('endoflife',))
    fake = Fake(products={p: _answer(f'endoflife-{p}')
                          for p in ('mysql', 'linux', 'openssl', 'ubuntu')})
    _run(doc, target, tmp_path, fake)
    got = _of(doc, 'support')
    assert sorted(got) == ['support:web/linux', 'support:web/mysql', 'support:web/openssl',
                           'support:web/ubuntu']
    assert got['support:web/mysql'] == {
        'product': 'mysql', 'version': '1:8.0.19-0ubuntu5', 'cycle': '8.0', 'lts': False,
        'eol': True, 'eol_from': '2098-04-30', 'eoas_from': '2098-01-16', 'eoes_from': None,
        'latest': '8.0.99', 'reason': None}
    assert (got['support:web/linux']['cycle'], got['support:web/linux']['version']) == (
        '4.15', '4.15.0-88-generic')
    assert got['support:web/openssl']['cycle'] == '1.1.1'
    assert got['support:web/openssl']['eoes_from'] == '2099-09-11'
    assert (got['support:web/ubuntu']['cycle'], got['support:web/ubuntu']['lts']) == (
        '18.04', True)
    assert doc['facts']['support:web/ubuntu']['src'] == {
        'host': 'web', 'target': 'host', 'lookup': 'endoflife'}
    assert sorted(url for url, _ in fake.calls) == [
        EOL + 'linux/', EOL + 'mysql/', EOL + 'openssl/', EOL + 'ubuntu/']
    assert doc['lookups']['endoflife'] == {'status': 'ok', 'fetched': '2026-11-27T10:30:00Z',
                                           'error': None, 'queries': 4}


def test_endoflife_docker_engine_and_service_versions(tmp_path):
    engine = {'result': {'releases': [
        {'name': '27', 'isLts': False, 'isEol': False, 'eolFrom': None, 'isEoas': None,
         'eoasFrom': None, 'isEoes': None, 'eoesFrom': None, 'latest': {'name': '27.9.9'}}]}}
    nginx = {'result': {'releases': [
        {'name': '1.14', 'isLts': False, 'isEol': True, 'eolFrom': '2090-04-23',
         'isEoas': None, 'eoasFrom': None, 'isEoes': None, 'eoesFrom': None,
         'latest': {'name': '1.14.2'}}]}}
    doc, target = _doc({('web', 'host'): {'os': {'id': 'arch', 'version_id': None},
                                          'packages': [('nginx', '1.20.1-1', 'nginx')]},
                        ('web', 'container:app'): {'os': {'id': 'arch', 'version_id': None}}},
                       docker={'web': '27.3.1'}, enabled=('endoflife',),
                       services={('web', 'nginx'): '1.99.0', ('web/app', 'nginx'): '1.14.0'})
    fake = Fake(products={'docker-engine': engine, 'nginx': nginx})
    _run(doc, target, tmp_path, fake)
    got = _of(doc, 'support')
    assert got['support:web/docker-engine']['cycle'] == '27'
    assert (got['support:web/nginx']['version'], got['support:web/nginx']['cycle'],
            got['support:web/nginx']['reason']) == ('1.20.1-1', None, 'no cycle')
    assert (got['support:web/app/nginx']['version'], got['support:web/app/nginx']['cycle']) == (
        '1.14.0', '1.14')
    assert sorted(got) == ['support:web/app/nginx', 'support:web/docker-engine',
                           'support:web/nginx']


def test_no_matching_cycle_is_recorded(tmp_path):
    doc, target = _doc({('web', 'host'): {'os': {'id': 'ubuntu', 'version_id': '16.04'}}},
                       enabled=('endoflife',))
    _run(doc, target, tmp_path, Fake(products={'ubuntu': _answer('endoflife-ubuntu')}))
    assert _of(doc, 'support') == {'support:web/ubuntu': {
        'product': 'ubuntu', 'version': '16.04', 'cycle': None, 'lts': None, 'eol': None,
        'eol_from': None, 'eoas_from': None, 'eoes_from': None, 'latest': None,
        'reason': 'no cycle'}}


def _both(tmp_path):
    doc, target = _doc({('web', 'host'): {'os': UBUNTU, 'kernel': '4.15.0-88-generic',
                                          'packages': [('nginx', '1.14.0-0ubuntu1.7')]}})
    record = _answer('osv-nginx-lts')
    fake = Fake(vulns={('Ubuntu:18.04:LTS', 'nginx', '1.14.0-0ubuntu1.7'): [record['id']]},
                records={record['id']: record},
                products={p: _answer(f'endoflife-{p}') for p in ('linux', 'ubuntu')})
    fake.products['nginx'] = {'result': {'releases': [{'name': '1.14', 'isLts': False}]}}
    return doc, target, fake


def test_answers_are_cached_and_reused(tmp_path):
    doc, target, fake = _both(tmp_path)
    _run(doc, target, tmp_path, fake)
    for name in ('osv', 'endoflife'):
        path = tmp_path / 'lookups' / f'{name}.json'
        assert path.stat().st_mode & 0o777 == 0o600
    again, target, _ = _both(tmp_path)

    def offline(url, *, data=None, timeout):
        raise AssertionError('fetched although cached')
    lookups.run_lookups(again, target, tmp_path, fetch=offline,
                        now=datetime(2026, 11, 28, tzinfo=timezone.utc))
    assert again['facts'] == doc['facts']
    for name in ('osv', 'endoflife'):
        assert again['lookups'][name] == {'status': 'cached', 'fetched': '2026-11-27T10:30:00Z',
                                          'error': None, 'queries': 0}


def test_refresh_fetches_again(tmp_path):
    doc, target, fake = _both(tmp_path)
    _run(doc, target, tmp_path, fake)
    count = len(fake.calls)
    again, target, _ = _both(tmp_path)
    lookups.run_lookups(again, target, tmp_path, fetch=fake, refresh=True,
                        now=datetime(2026, 11, 28, tzinfo=timezone.utc))
    assert len(fake.calls) == 2 * count
    assert again['lookups']['osv']['status'] == 'ok'
    assert again['lookups']['osv']['fetched'] == '2026-11-28T00:00:00Z'
    assert again['facts'] == doc['facts']


def test_osv_failure_keeps_facts(tmp_path):
    doc, target, fake = _both(tmp_path)
    fake.fail = (BATCH,)
    before = set(doc['facts'])
    _run(doc, target, tmp_path, fake)
    assert doc['lookups']['osv'] == {'status': 'error', 'fetched': None,
                                     'error': 'TimeoutError', 'queries': 2}
    assert doc['lookups']['endoflife']['status'] == 'ok'
    assert before <= set(doc['facts'])
    assert _of(doc, 'vuln') == {}
    assert sorted(_of(doc, 'support')) == ['support:web/linux', 'support:web/nginx',
                                           'support:web/ubuntu']
    assert not (tmp_path / 'lookups' / 'osv.json').exists()
    fake.fail = ()
    again, target, _ = _both(tmp_path)
    _run(again, target, tmp_path, fake)
    assert again['lookups']['osv']['status'] == 'ok'
    assert again['lookups']['endoflife']['status'] == 'cached'
    assert len(_of(again, 'vuln')) == 1


def test_endoflife_failure_of_one_product_keeps_the_others(tmp_path):
    doc, target, fake = _both(tmp_path)
    del fake.products['linux']
    _run(doc, target, tmp_path, fake)
    assert doc['lookups']['endoflife'] == {'status': 'error', 'error': 'OSError',
                                           'fetched': '2026-11-27T10:30:00Z', 'queries': 4}
    assert sorted(_of(doc, 'support')) == ['support:web/nginx', 'support:web/ubuntu']


def test_lookups_off_when_not_enabled(tmp_path):
    doc, target, fake = _both(tmp_path)
    target['lookups'] = {'osv': False, 'whois': False}
    _run(doc, target, tmp_path, fake)
    del target['lookups']
    _run(doc, target, tmp_path, fake)
    assert fake.calls == []
    assert all(entry['status'] == 'off' for entry in doc['lookups'].values())
    assert not (tmp_path / 'lookups').exists()


def test_only_names_versions_and_ecosystems_are_sent(tmp_path):
    doc, target, fake = _both(tmp_path)
    _run(doc, target, tmp_path, fake)
    allowed = re.compile(r'^https://(api\.osv\.dev/v1/(querybatch|vulns/[\w.-]+)'
                         r'|endoflife\.date/api/v1/products/[\w.-]+/)\Z')
    assert len(fake.calls) == 5
    for url, data in fake.calls:
        assert allowed.match(url), url
        text = url.split('/')[-1] + (data or b'').decode()
        for secret in ('web', 'example.org', '192.0.2.10', 'demo', '/', 'x86_64'):
            assert secret not in text, secret
    for batch in fake.batches():
        for query in batch:
            assert set(query) <= {'package', 'version', 'page_token'}
            assert set(query['package']) == {'name', 'ecosystem'}


def test_https_fetch_sets_agent_and_refuses_non_2xx(monkeypatch):
    seen = {}

    class Answer:
        def __init__(self, status):
            self.status = status

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{}'

    def urlopen(request, timeout):
        seen.update(agent=request.get_header('User-agent'), timeout=timeout,
                    method=request.get_method(), kind=request.get_header('Content-type'))
        return Answer(seen.get('status', 200))
    monkeypatch.setattr(lookups.urllib.request, 'urlopen', urlopen)
    assert lookups.https_fetch('https://example.org/x', data=b'{}', timeout=5) == b'{}'
    assert seen == {'agent': 'infra-map-lookup/1', 'timeout': 5, 'method': 'POST',
                    'kind': 'application/json'}
    seen['status'] = 204
    assert lookups.https_fetch('https://example.org/x', timeout=5) == b'{}'
    assert seen['method'] == 'GET'
    seen['status'] = 302
    with pytest.raises(lookups.LookupFailed):
        lookups.https_fetch('https://example.org/x', timeout=5)


def test_parsed_run_feeds_both_lookups(tmp_path):
    secs = [section('base.identity', fixture_text('base.identity')),
            section('base.packages', fixture_text('base.packages')),
            section('docker.version', fixture_text('docker.version'))]
    target = {'schema': 1, 'id': 'demo', 'hosts': [{'id': 'web', 'ssh': 'web'}],
              'lookups': {'osv': True, 'endoflife': True}}
    run = make_run(tmp_path, secs, target=target)
    doc = facts.parse_run(run, strict=True)
    fake = Fake(products={'debian': {'result': {'releases': [{'name': '12'}]}}})
    _run(doc, target, run, fake)
    queries = {(q['package']['ecosystem'], q['package']['name'], q['version'])
               for batch in fake.batches() for q in batch}
    assert ('Debian:12', 'openssl', '3.0.11-1~deb12u2') in queries
    assert ('Debian:12', 'foo', '1.2-3') in queries
    assert not any(name == 'oldtool' for _, name, _ in queries)
    assert sorted({url for url, _ in fake.calls if url.startswith(EOL)}) == [
        EOL + p + '/' for p in ('debian', 'docker-engine', 'linux', 'openssl')]
    assert doc['facts']['support:web/debian']['data']['cycle'] == '12'
    assert doc['lookups']['endoflife']['error'] == 'OSError'


def test_cli_runs_lookups_when_asked(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(lookups, 'run_lookups',
                        lambda doc, target, run_dir, *, refresh: calls.append(
                            (target['id'], Path(run_dir).name, refresh)))
    run = make_run(tmp_path, [])
    assert facts.main([str(run)]) == 0
    assert facts.main([str(run), '--lookups']) == 0
    assert facts.main([str(run), '--lookups', '--refresh']) == 0
    assert calls == [('demo', run.name, False), ('demo', run.name, True)]


CRTSH = 'https://crt.sh/?q=%25.'


def _net_doc(enabled, *, domains=(), geoip_db=None, logins=(), resolved=None):
    """A document with listed, resolved and login addresses, and its target."""
    doc, target = _doc({('web', 'host'): {'os': DEBIAN}}, enabled=enabled)
    target['hosts'][0].update(names=['www.example.org', 'Mail.example.org'],
                              addresses=['192.0.2.10', '2001:db8::10'])
    target['domains'] = list(domains)
    if geoip_db:
        target['lookups']['geoip_db'] = str(geoip_db)
    fs = facts.FactSet()
    fs.facts, fs.errors = doc['facts'], doc['errors']
    for name, (addresses, allowed) in (resolved or {}).items():
        fs.add('hostname', None, (name,), {'zone': 'example.org', 'addresses': addresses,
                                           'allowed': allowed, 'not_probed': None,
                                           'skipped': [], 'timeout': []}, {'outside': True})
    for user, source in logins:
        fs.add('login', 'web', (user, 'publickey', source),
               {'user': user, 'method': 'publickey', 'source': source, 'count': 1},
               {'host': 'web', 'target': 'host', 'probes': ['base.auth_log']})
    return doc, target


class CrtFake:
    """A fake `fetch` for crt.sh: `answers` maps a domain to a list, or raises TimeoutError."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, url, *, data=None, timeout):
        self.calls.append((url, timeout))
        assert url.startswith(CRTSH) and url.endswith('&output=json') and data is None
        answer = self.answers.get(url[len(CRTSH):-len('&output=json')])
        if answer is None:
            raise TimeoutError
        return json.dumps(answer).encode()


def test_crtsh_names_split_and_wildcards(tmp_path):
    doc, target = _net_doc(('crtsh',), domains=['example.org'])
    fake = CrtFake({'example.org': _answer('crtsh-example')})
    _run(doc, target, tmp_path, fake, sleep=lambda s: pytest.fail('slept'))
    assert fake.calls == [(CRTSH + 'example.org&output=json', 60)]
    assert _of(doc, 'ct_name') == {
        'ct_name:example.org': {'wildcard': True, 'first_seen': '2025-01-01T00:00:00',
                                'last_seen': '2026-04-01T00:00:00', 'certificates': 2,
                                'in_target': False},
        'ct_name:www.example.org': {'wildcard': False, 'first_seen': '2025-01-01T00:00:00',
                                    'last_seen': '2025-04-01T00:00:00', 'certificates': 1,
                                    'in_target': True},
        'ct_name:old.example.org': {'wildcard': False, 'first_seen': '2020-01-01T00:00:00',
                                    'last_seen': '2020-12-31T00:00:00', 'certificates': 1,
                                    'in_target': False}}
    assert doc['facts']['ct_name:example.org']['src'] == {'lookup': 'crtsh'}
    assert doc['lookups']['crtsh'] == {'status': 'ok', 'fetched': '2026-11-27T10:30:00Z',
                                       'error': None, 'queries': 1}


def test_crtsh_timeout_is_recorded(tmp_path):
    doc, target = _net_doc(('crtsh',), domains=['example.org', 'example.net'])
    fake = CrtFake({'example.net': []})
    slept = []
    _run(doc, target, tmp_path, fake, sleep=slept.append)
    assert slept == [10]
    assert [url for url, _ in fake.calls].count(CRTSH + 'example.org&output=json') == 2
    assert doc['lookups']['crtsh'] == {'status': 'error', 'fetched': '2026-11-27T10:30:00Z',
                                       'error': 'TimeoutError', 'queries': 3}
    assert _of(doc, 'ct_name') == {}
    cached = json.loads((tmp_path / 'lookups' / 'crtsh.json').read_text(encoding='utf-8'))
    assert cached['answers'] == {'example.net': []}


class WhoisFake:
    """A fake `subprocess.run` for whois: `answers` maps a query to a fixture name."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []
        self.lock = threading.Lock()

    def __call__(self, argv, **kw):
        with self.lock:
            self.calls.append(argv)
        assert argv[0] == 'whois' and kw['timeout'] == 20 and kw['capture_output']
        name = self.answers.get(argv[-1])
        if name is None:
            raise subprocess.TimeoutExpired(argv, 20)
        text = (ANSWERS / f'whois-{name}.txt').read_bytes()
        return subprocess.CompletedProcess(argv, 1 if name == 'it' else 0, text, b'')


def _whois(doc, target, tmp_path, fake):
    lookups.run_lookups(doc, target, tmp_path, fetch=None, run=fake, now=NOW)
    assert facts.check_facts(doc) == []
    return doc


def test_whois_address_and_domain_fields(tmp_path):
    doc, target = _net_doc(('whois',), domains=['example.it'], resolved={
        'shop.example.org': (['198.51.100.7', '192.0.2.10'], 'domain'),
        'far.example.net': (['203.0.113.50'], None)})
    fake = WhoisFake({'192.0.2.10': 'ripe', '2001:db8::10': 'ripe',
                      '198.51.100.7': 'arin', 'example.it': 'it'})
    _whois(doc, target, tmp_path, fake)
    assert sorted(argv[-1] for argv in fake.calls) == [
        '192.0.2.10', '198.51.100.7', '2001:db8::10', 'example.it']
    got = _of(doc, 'whois')
    assert got['whois:192.0.2.10'] == {
        'kind': 'address', 'netname': 'EXAMPLE-NET', 'org': 'Example Hosting',
        'country': 'DE', 'cidr': '192.0.2.0 - 192.0.2.255', 'asn': 'AS64500',
        'registrar': None, 'expires': None, 'nameservers': []}
    assert got['whois:198.51.100.7'] == {
        'kind': 'address', 'netname': 'EXAMPLE-ARIN', 'org': 'Example Cloud',
        'country': 'US', 'cidr': '198.51.100.0/24', 'asn': 'AS64501',
        'registrar': None, 'expires': None, 'nameservers': []}
    assert got['whois:example.it'] == {
        'kind': 'domain', 'netname': None, 'org': 'Example Srl', 'country': None,
        'cidr': None, 'asn': None, 'registrar': 'Example Registrar Spa',
        'expires': '2027-03-01', 'nameservers': ['ns1.example.org', 'ns2.example.org']}
    assert doc['facts']['whois:example.it']['src'] == {'lookup': 'whois'}
    assert doc['lookups']['whois'] == {'status': 'ok', 'fetched': '2026-11-27T10:30:00Z',
                                       'error': None, 'queries': 4}
    again, target = _net_doc(('whois',), domains=['example.it'])
    _whois(again, target, tmp_path, WhoisFake({}))
    assert again['lookups']['whois']['status'] == 'cached'
    assert _of(again, 'whois')['whois:example.it'] == got['whois:example.it']


def test_whois_rate_limit_answer_is_an_error(tmp_path):
    doc, target = _net_doc(('whois',))
    fake = WhoisFake({'192.0.2.10': 'ratelimit', '2001:db8::10': 'ripe'})
    _whois(doc, target, tmp_path, fake)
    assert doc['lookups']['whois']['status'] == 'error'
    assert doc['lookups']['whois']['error'] == 'no whois fields'
    assert sorted(_of(doc, 'whois')) == ['whois:2001:db8::10']
    cached = json.loads((tmp_path / 'lookups' / 'whois.json').read_text(encoding='utf-8'))
    assert sorted(cached['answers']) == ['2001:db8::10']
    again, target = _net_doc(('whois',))
    fake = WhoisFake({})
    _whois(again, target, tmp_path, fake)
    assert fake.calls == [['whois', '192.0.2.10']]
    assert again['lookups']['whois']['error'] == 'TimeoutExpired'


GEO = {'country': {'iso_code': 'DE', 'names': {'en': 'Germany'}},
       'subdivisions': [{'iso_code': 'BE', 'names': {'en': 'Berlin', 'de': 'Berlin'}}],
       'city': {'names': {'en': 'Berlin'}}}


def test_geoip_for_logins_and_listed_addresses(tmp_path):
    db = tmp_path / 'geo.mmdb'
    db.write_bytes(build_db([('192.0.2.0/24', GEO),
                             ('198.51.100.0/24', {'country': {'iso_code': 'US'}}),
                             ('203.0.113.0/24', {'country': {'iso_code': 'FR'}})]))
    doc, target = _net_doc(('geoip',), geoip_db=db,
                           logins=[('root', '198.51.100.20'), ('ops', 'jump.example.org'),
                                   ('ops', '2001:db8::99')],
                           resolved={'shop.example.org': (['203.0.113.5'], 'listed'),
                                     'far.example.net': (['203.0.113.50'], None)})
    _run(doc, target, tmp_path, lambda *a, **k: pytest.fail('network'))
    assert _of(doc, 'geo') == {
        'geo:192.0.2.10': {'country': 'DE', 'subdivision': 'Berlin', 'city': 'Berlin'},
        'geo:198.51.100.20': {'country': 'US', 'subdivision': None, 'city': None},
        'geo:203.0.113.5': {'country': 'FR', 'subdivision': None, 'city': None}}
    assert doc['facts']['geo:192.0.2.10']['src'] == {'lookup': 'geoip'}
    assert doc['lookups']['geoip'] == {'status': 'ok', 'fetched': None, 'error': None,
                                       'queries': 0}


def test_geoip_off_without_a_path(tmp_path):
    doc, target = _net_doc(('crtsh', 'whois'), logins=[('root', '192.0.2.10')])
    target['lookups'] = {'geoip_db': ''}
    _run(doc, target, tmp_path, lambda *a, **k: pytest.fail('network'))
    assert doc['lookups']['geoip']['status'] == 'off'
    assert _of(doc, 'geo') == {}


def test_geoip_unreadable_database_is_an_error(tmp_path):
    db = tmp_path / 'geo.mmdb'
    db.write_bytes(b'not a database')
    doc, target = _net_doc(('geoip',), geoip_db=db)
    _run(doc, target, tmp_path, None)
    assert doc['lookups']['geoip']['status'] == 'error'
    assert doc['lookups']['geoip']['error'] == 'MMDBError'
