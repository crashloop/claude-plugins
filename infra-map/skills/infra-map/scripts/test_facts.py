"""Tests for the facts core: ids, parts, the fact set, the clock, the driver and the CLI."""
import hashlib
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

import bundle
import facts
import parsers
import probes
from conftest import fixture_text, make_run, parse_sections, section

HERE = Path(__file__).parent


@pytest.fixture
def register():
    """Registers fake parsers under made-up probe ids; removes them after the test."""
    parsers.load_all()
    added = []

    def reg(*probe_ids):
        def wrap(fn):
            parsers.parser(*probe_ids)(fn)
            added.extend(probe_ids)
            return fn
        return wrap
    yield reg
    for pid in added:
        parsers.PARSERS.pop(pid, None)


def _rows(sec, ctx):
    """A fake parser: one metric fact per line of its `rows` part."""
    for part in facts.parts(sec.text):
        if part.title == 'rows':
            for line in part.lines:
                ctx.add('metric', (line,), {'name': line, 'values': {}})


def test_fact_id_encodes_segments_and_keeps_a_final_path():
    assert facts.fact_id('listener', 'web/app', 'tcp', '443') == 'listener:web/app/tcp/443'
    assert facts.fact_id('mount', 'web', '/var/www') == 'mount:web//var/www'
    assert facts.fact_id('process', 'web', 'root', 'a b/c') == 'process:web/root/a%20b%2Fc'
    assert facts.fact_id('hostname', None, 'www.example.org') == 'hostname:www.example.org'
    assert facts.fact_id('host', 'web') == 'host:web'
    assert facts.fact_id('listener', 'web', 'udp', 53) == 'listener:web/udp/53'
    assert facts.fact_id('user', 'web', 'a:b@c+d=e,f~g') == 'user:web/a:b@c+d=e,f~g'


@pytest.mark.parametrize('ftype, scope, key', [
    ('nope', 'web', ('x',)),            # unknown type
    ('listener', 'web', ('tcp',)),      # wrong arity
    ('hostname', 'web', ('x',)),        # a type without a host given one
    ('host', None, ()),                 # a host type given none
    ('user', 'web', ('',)),             # empty segment
    ('user', 'bad scope', ('x',)),      # bad scope
])
def test_fact_id_rejects_programmer_errors(ftype, scope, key):
    with pytest.raises(ValueError):
        facts.fact_id(ftype, scope, *key)


def test_scope_of_host_and_container():
    assert facts.scope_of('web', 'host') == 'web'
    assert facts.scope_of('web', 'container:app') == 'web/app'
    with pytest.raises(ValueError):
        facts.scope_of('web', 'pod:app')


def test_parts_split_on_headers_and_keep_line_numbers():
    assert facts.parts(b'x\n## one\na\n## two\n') == [
        facts.Part('', ['x'], 0), facts.Part('one', ['a'], 2), facts.Part('two', [], 4)]
    assert facts.parts(b'## one\na\nb') == [facts.Part('one', ['a', 'b'], 1)]
    assert facts.parts(b'') == []


def test_parts_decode_invalid_utf8_with_replacement():
    assert facts.parts(b'## t\n\xffa\n') == [facts.Part('t', ['�a'], 1)]


def test_merge_appends_probes_and_rejects_conflicting_values():
    fs = facts.FactSet()
    fid = fs.merge('host', 'web', (), {'a': 1, 'tools': {'x': '/bin/x'}},
                   {'host': 'web', 'probes': ['p.one']})
    fs.merge('host', 'web', (), {'b': 2, 'tools': {'y': None}},
             {'host': 'web', 'target': 'host', 'probes': ['p.two']})
    fs.merge('host', 'web', (), {'a': 1}, {'host': 'web', 'probes': ['p.one']})
    assert fid == 'host:web'
    assert fs.get(fid) == {
        'type': 'host', 'data': {'a': 1, 'b': 2, 'tools': {'x': '/bin/x', 'y': None}},
        'src': {'host': 'web', 'target': 'host', 'probes': ['p.one', 'p.two']}}
    with pytest.raises(facts.FactConflict) as exc:
        fs.merge('host', 'web', (), {'a': 2}, {'probes': ['p.three']})
    assert '2' not in str(exc.value)
    with pytest.raises(facts.FactConflict):
        fs.merge('host', 'web', (), {'tools': {'x': '/usr/bin/x'}}, {})
    assert fs.of_type('host') == [(fid, fs.get(fid))]
    assert fs.get('host:other') is None


def test_add_twice_raises():
    fs = facts.FactSet()
    fs.add('user', 'web', ('root',), {'uid': 0}, {'probes': ['p.one']})
    with pytest.raises(facts.FactConflict):
        fs.add('user', 'web', ('root',), {'uid': 0}, {'probes': ['p.one']})


def test_identity_runs_first_and_sets_the_clock(register, monkeypatch):
    seen = []

    @register('aaa.first', 'zzz.last')
    def record(sec, ctx):
        seen.append((sec.probe, ctx.target, ctx.clock))

    for pid in ('base.identity', 'base.listeners'):
        monkeypatch.setitem(parsers.PARSERS, pid, record)
    own = fixture_text('base.identity').replace('+0100 CET', '+0000 UTC').replace(
        'T10:00:01', 'T09:00:01').replace('Europe/Paris', 'Etc/UTC')
    parse_sections([
        section('zzz.last', ''), section('aaa.first', ''), section('base.listeners', ''),
        section('aaa.first', '', target='container:app'),
        section('aaa.first', '', target='container:bare'),
        section('base.identity', own, target='container:app')], identity='base.identity')
    host_clock = facts.HostClock(datetime(2026, 11, 27, 10, 0, 1), '+0100', 'Europe/Paris')
    app_clock = facts.HostClock(datetime(2026, 11, 27, 9, 0, 1), '+0000', 'Etc/UTC')
    assert seen == [
        ('base.identity', 'host', host_clock), ('base.listeners', 'host', host_clock),
        ('aaa.first', 'host', host_clock), ('zzz.last', 'host', host_clock),
        ('base.identity', 'container:app', app_clock),
        ('aaa.first', 'container:app', app_clock),
        ('aaa.first', 'container:bare', host_clock)]


def test_clock_from_identity_without_offset_or_zone_file():
    text = b'## clock\n2026-11-27T10:30:00 CET\n2026-11-27T09:30:00Z\n## zone\n'
    assert facts.HostClock.from_identity(text) == facts.HostClock(
        datetime(2026, 11, 27, 10, 30), '+0100', 'CET')
    assert facts.HostClock.from_identity(b'## clock\ngarbage\n') is None
    assert facts.HostClock.from_identity(b'## kernel\nLinux\n') is None


def test_syslog_time_takes_the_latest_year_not_after_the_clock():
    clock = facts.HostClock(datetime(2026, 1, 2, 8, 0), '+0100', 'Europe/Paris')
    assert clock.syslog_time('Dec 31 23:59:59') == '2025-12-31T23:59:59'
    assert clock.syslog_time('Jan  2 07:00:00') == '2026-01-02T07:00:00'
    # Probes run after identity: a stamp within a day of the clock stays in its year.
    assert clock.syslog_time('Jan  2 09:00:00') == '2026-01-02T09:00:00'
    assert clock.syslog_time('Feb 29 12:00:00') == '2024-02-29T12:00:00'
    with pytest.raises(facts.ParseError):
        clock.syslog_time('Foo 31 23:59:59')


def test_parse_error_records_class_and_line_never_text(register, tmp_path):
    @register('fake.boom')
    def boom(sec, ctx):
        ctx.add('metric', ('kept',), {'name': 'kept', 'values': {}})
        raise ValueError('SECRETVALUE')

    @register('fake.bad')
    def bad(sec, ctx):
        raise facts.ParseError(3, 'bad row')

    run = make_run(tmp_path, [section('fake.boom', 'SECRETVALUE\n'),
                              section('fake.bad', 'x\n', target='container:app')])
    doc = facts.parse_run(run)
    assert doc['errors'] == [
        {'host': 'web', 'target': 'host', 'probe': 'fake.boom', 'line': None,
         'error': 'ValueError'},
        {'host': 'web', 'target': 'container:app', 'probe': 'fake.bad', 'line': 3,
         'error': 'bad row'}]
    assert 'SECRETVALUE' not in json.dumps(doc)
    assert doc['facts']['metric:web/kept']['data'] == {'name': 'kept', 'values': {}}
    assert doc['facts']['coverage:web/fake.boom']['data']['parsed'] == 'error'
    with pytest.raises(ValueError):
        facts.parse_run(run, strict=True)


def test_cut_section_parses_partially(register, tmp_path):
    register('fake.rows')(_rows)
    cut = section('fake.rows', '## rows\none\ntw', reason='cut')
    timed = section('fake.rows', '## rows\nthree\n', target='container:app',
                    status='timeout')
    stream_cut = bundle.Section('fake.rows', 'container:db', 'full', 'error', '-', None,
                                None, b'## rows\nfour')
    run = make_run(tmp_path, [cut, timed, stream_cut])
    doc = facts.parse_run(run, strict=True)
    assert {'metric:web/one', 'metric:web/tw', 'metric:web/app/three',
            'metric:web/db/four'} <= set(doc['facts'])
    for fid in ('coverage:web/fake.rows', 'coverage:web/app/fake.rows',
                'coverage:web/db/fake.rows'):
        assert doc['facts'][fid]['data']['partial'] is True
        assert doc['facts'][fid]['data']['parsed'] == 'ok'
    assert doc['errors'] == []


def test_unknown_probe_gets_coverage_parsed_none(tmp_path):
    doc = facts.parse_run(make_run(tmp_path, [section('fake.nobody', 'a\n')]), strict=True)
    assert doc['facts']['coverage:web/fake.nobody']['data'] == {
        'status': 'ok', 'reason': '-', 'rc': 0, 'ms': 0, 'bytes': 2, 'parsed': 'none',
        'partial': False, 'notes': []}
    assert doc['errors'] == []


def test_coverage_facts_for_every_probe_and_target(tmp_path):
    secs = [section('zz.ok', 'abc\n'), section('zz.skip', '', status='skipped', reason='priv'),
            section('zz.ok', 'a\n', target='container:app'),
            section('zz.miss', '', target='container:app', status='missing')]
    run = make_run(tmp_path, secs, expected={'web': {'host': ['zz.ok', 'zz.gone']},
                                             'db': {'host': ['zz.ok']}})
    got = {fid: f['data'] for fid, f in facts.parse_run(run, strict=True)['facts'].items()
           if f['type'] == 'coverage'}
    assert set(got) == {'coverage:web/zz.ok', 'coverage:web/zz.skip', 'coverage:web/zz.gone',
                        'coverage:web/app/zz.ok', 'coverage:web/app/zz.miss',
                        'coverage:db/zz.ok'}
    assert got['coverage:web/zz.ok']['bytes'] == 4
    assert (got['coverage:web/zz.skip']['status'], got['coverage:web/zz.skip']['reason']) == (
        'skipped', 'priv')
    assert got['coverage:web/app/zz.miss']['status'] == 'missing'
    for fid in ('coverage:web/zz.gone', 'coverage:db/zz.ok'):
        assert got[fid] == {'status': 'error', 'reason': '-', 'rc': None, 'ms': None,
                            'bytes': 0, 'parsed': 'none', 'partial': False, 'notes': []}


def test_unsupported_parts_become_notes(register):
    @register('fake.noting')
    def noting(sec, ctx):
        ctx.note('fixed note')

    text = ('## by cpu unsupported: x\n## mem\n1\n## logs not read\n## db not queried\n'
            '## deep skipped: blackout\n## plain\n')
    fs = parse_sections([section('zz.notes', text), section('fake.noting', text)])
    assert fs.get('coverage:web/zz.notes')['data']['notes'] == [
        'by cpu unsupported: x', 'logs not read', 'db not queried', 'deep skipped: blackout']
    assert fs.get('coverage:web/fake.noting')['data']['notes'][-1] == 'fixed note'


def test_containers_with_a_stream_are_marked_streamed(register):
    @register('fake.containers')
    def containers(sec, ctx):
        for name in ('app', 'stopped', 'set'):
            data = {'name': name, 'streamed': False} if name == 'set' else {'name': name}
            ctx.add('container', (name,), data)

    fs = parse_sections([section('fake.containers', ''),
                         section('zz.ok', '', target='container:app'),
                         section('zz.ok', '', target='container:set')])
    assert fs.get('container:web/app')['data']['streamed'] is True
    assert 'streamed' not in fs.get('container:web/stopped')['data']
    assert fs.get('container:web/set')['data']['streamed'] is False


def test_host_facts_for_unreached_and_outside_only_hosts(tmp_path):
    target = {'schema': 1, 'id': 'demo', 'hosts': [
        {'id': 'web', 'ssh': 'web', 'names': ['www.example.org'],
         'addresses': ['192.0.2.10']},
        {'id': 'db', 'ssh': 'db'},
        {'id': 'cdn', 'names': ['cdn.example.org'], 'addresses': ['2001:db8::1']}]}
    doc = facts.parse_run(make_run(tmp_path, [section('zz.ok', '')], target=target),
                          strict=True)
    assert doc['hosts'] == {'web': {'reached': True, 'privilege': 'root'},
                            'db': {'reached': False, 'privilege': None},
                            'cdn': {'reached': False, 'privilege': None}}
    assert doc['facts']['host:web'] == {
        'type': 'host', 'src': {'host': 'web'},
        'data': {'reached': True, 'names': ['www.example.org'], 'addresses': ['192.0.2.10']}}
    assert doc['facts']['host:db']['data'] == {'reached': False, 'names': [], 'addresses': []}
    assert doc['facts']['host:cdn']['data'] == {
        'reached': False, 'names': ['cdn.example.org'], 'addresses': ['2001:db8::1']}
    assert (doc['schema'], doc['target'], doc['run'], doc['profile']) == (
        1, 'demo', '20261127T100000Z', 'quick')
    assert doc['collected'] == '2026-11-27T10:00:00Z'
    assert doc['lookups'] == {name: {'status': 'off', 'fetched': None, 'error': None,
                                     'queries': 0}
                              for name in ('osv', 'endoflife', 'crtsh', 'whois', 'geoip')}


def test_supplied_inputs_become_facts(tmp_path):
    supplied = [{'id': 'contract', 'file': 'supplied/contract.txt', 'statement': 'Signed',
                 'content': b'made-up\n'},
                {'id': 'verbal', 'note': 'Told on a call'}]
    doc = facts.parse_run(make_run(tmp_path, [], supplied=supplied), strict=True)
    assert doc['facts']['supplied:contract'] == {
        'type': 'supplied', 'src': {'supplied': True},
        'data': {'statement': 'Signed', 'note': None, 'file': 'supplied/contract.txt',
                 'sha256': hashlib.sha256(b'made-up\n').hexdigest(), 'bytes': 8}}
    assert doc['facts']['supplied:verbal']['data'] == {
        'statement': None, 'note': 'Told on a call', 'file': None, 'sha256': None,
        'bytes': None}


def test_outside_json_is_handed_to_parse_outside(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(parsers, 'parse_outside',
                        lambda outside, target, fs: calls.append((outside, target['id'])))
    facts.parse_run(make_run(tmp_path / 'a', [], outside={'names': {}}), strict=True)
    facts.parse_run(make_run(tmp_path / 'b', []), strict=True)
    assert calls == [({'names': {}}, 'demo')]


def _cli(*args):
    return subprocess.run([sys.executable, '-I', str(HERE / 'facts.py'), *map(str, args)],
                          capture_output=True, timeout=120, check=False)


def test_quarantined_run_is_refused(tmp_path):
    run = make_run(tmp_path, [section('zz.ok', '')], quarantined=True)
    with pytest.raises(bundle.Quarantined):
        facts.parse_run(run)
    proc = _cli(run)
    assert proc.returncode == 2
    assert not (run / 'facts.json').exists()


def test_check_facts_rejects_bad_ids_and_unknown_types(tmp_path):
    doc = facts.parse_run(make_run(tmp_path, [section('zz.ok', '')]), strict=True)
    assert facts.check_facts(doc) == []
    doc['facts']['user:web/x'] = {'type': 'host', 'src': {}, 'data': {}}
    doc['facts']['nope:web/x'] = {'type': 'nope', 'src': {}, 'data': {}}
    doc['facts']['metric:web/y'] = {'type': 'metric', 'src': {'bad': 1}, 'data': []}
    doc['errors'].append({'host': 'web'})
    del doc['lookups']['geoip']
    problems = facts.check_facts(doc)
    assert any('id prefix' in p for p in problems)
    assert any('unknown type' in p for p in problems)
    assert any('src' in p for p in problems)
    assert any('data' in p for p in problems)
    assert any(p.startswith('errors[0]') for p in problems)
    assert any(p.startswith('lookups') for p in problems)
    assert not any('user:web/x' in p or 'nope' in p.split(':')[0] for p in problems)
    assert facts.check_facts([]) == ['(root): expected an object']
    del doc['schema']
    assert 'schema: expected 1' in facts.check_facts(doc)


def test_cli_writes_facts_json_and_exit_5_on_parse_errors(register, tmp_path):
    run = make_run(tmp_path / 'ok', [section('zz.ok', 'a\n')])
    proc = _cli(run, '--lookups', '--refresh')
    assert proc.returncode == 0, proc.stderr
    written = json.loads((run / 'facts.json').read_text(encoding='utf-8'))
    assert facts.check_facts(written) == []
    assert 'coverage:web/zz.ok' in written['facts']
    assert (run / 'facts.json').stat().st_mode & 0o777 == 0o600
    assert json.loads((run / 'changes.json').read_text(encoding='utf-8'))['previous'] is None
    assert _cli(tmp_path / 'nowhere').returncode == 2
    assert _cli(run, '--bogus').returncode == 2

    @register('fake.boom')
    def boom(sec, ctx):
        raise KeyError('x')

    bad = make_run(tmp_path / 'bad', [section('fake.boom', 'a\n')])
    assert facts.main([str(bad)]) == 5
    written = json.loads((bad / 'facts.json').read_text(encoding='utf-8'))
    assert written['errors'][0]['error'] == 'KeyError'
    assert 'coverage:web/fake.boom' in written['facts']


@pytest.mark.xfail(strict=True, reason='parsers land in #3 to #10 and #23; #10 removes this')
def test_every_shipped_probe_has_a_parser():
    shipped = {p.id for p in probes.load_probes([HERE / 'probes'])}
    assert sorted(shipped - set(parsers.load_all())) == []
