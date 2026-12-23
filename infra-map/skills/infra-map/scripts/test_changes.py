"""Tests for `changes.json`: the diff against the previous run and its CLI wiring."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

import changes
from conftest import STAMP, make_run, section

HERE = Path(__file__).parent
EARLY, EARLIER, LATER = '20261125T100000Z', '20261126T100000Z', '20261128T100000Z'


def _doc(run, facts, schema=1):
    return {'schema': schema, 'run': run, 'facts': {
        fid: {'type': fid.split(':', 1)[0], 'src': {'probes': ['x.y']}, 'data': data}
        for fid, data in facts.items()}}


def _save(runs, stamp, doc=None, *, quarantined=False, raw=None):
    run = Path(runs) / stamp
    run.mkdir(parents=True)
    if raw is not None:
        (run / 'facts.json').write_text(raw, encoding='utf-8')
    elif doc is not None:
        (run / 'facts.json').write_text(json.dumps(doc), encoding='utf-8')
    if quarantined:
        (run / 'QUARANTINED').write_text('q\n', encoding='utf-8')
    return run


def test_added_removed_and_changed_facts():
    old = _doc(EARLIER, {
        'user:web/ann': {'uid': 1000, 'shell': '/bin/sh', 'groups': ['a']},
        'user:web/bob': {'uid': 1001},
        'sshd:web': {'settings': {'permitrootlogin': 'no', 'port': '22'}}})
    new = _doc(STAMP, {
        'user:web/ann': {'uid': 1000, 'shell': '/bin/bash', 'home': '/home/ann',
                         'groups': ['a']},
        'user:web/cid': {'uid': 1002},
        'sshd:web': {'settings': {'permitrootlogin': 'yes', 'port': '22'}}})
    new['facts']['user:web/ann']['src'] = {'probes': ['x.y', 'x.z']}
    got = changes.diff(old, new)
    assert got['schema'] == 1 and got['run'] == STAMP and got['previous'] == EARLIER
    assert got['added'] == ['user:web/cid']
    assert got['removed'] == ['user:web/bob']
    assert got['changed'] == [
        {'id': 'sshd:web', 'fields': [
            {'path': 'settings.permitrootlogin', 'old': 'no', 'new': 'yes'}]},
        {'id': 'user:web/ann', 'fields': [
            {'path': 'home', 'old': None, 'new': '/home/ann'},
            {'path': 'shell', 'old': '/bin/sh', 'new': '/bin/bash'}]}]


def test_noise_fields_and_types_are_ignored():
    old = _doc(EARLIER, {
        'host:web': {'uptime_s': 10, 'load': [0.1, 0.2, 0.3], 'clock': 'a', 'mem_bytes': 1,
                     'hostname': 'web'},
        'disk:web/sda': {'smart': {'temperature': 30, 'power_on_hours': 5,
                                   'health': 'PASSED'}},
        'metric:web/cpu': {'values': {'user': 1}},
        'connection:web/nginx/192.0.2.1/out/443': {'count': 1},
        'coverage:web/base.identity': {'status': 'ok', 'ms': 10, 'bytes': 5},
        'coverage:web/base.tools': {'status': 'ok', 'ms': 1}})
    new = _doc(STAMP, {
        'host:web': {'uptime_s': 99, 'load': [1.0, 2.0, 3.0], 'clock': 'b', 'mem_bytes': 2,
                     'hostname': 'web'},
        'disk:web/sda': {'smart': {'temperature': 41, 'power_on_hours': 9,
                                   'health': 'FAILED'}},
        'metric:web/cpu': {'values': {'user': 7}},
        'metric:web/disk': {'values': {}},
        'connection:web/nginx/192.0.2.2/out/443': {'count': 4},
        'coverage:web/base.identity': {'status': 'ok', 'ms': 20, 'bytes': 9},
        'coverage:web/base.tools': {'status': 'timeout', 'ms': 1},
        'coverage:web/base.swap': {'status': 'ok'}})
    got = changes.diff(old, new)
    assert got['added'] == ['coverage:web/base.swap']
    assert got['removed'] == []
    assert got['changed'] == [
        {'id': 'coverage:web/base.tools', 'fields': [
            {'path': 'status', 'old': 'ok', 'new': 'timeout'}]},
        {'id': 'disk:web/sda', 'fields': [
            {'path': 'smart.health', 'old': 'PASSED', 'new': 'FAILED'}]}]
    assert changes.NOISE['metric'] is None and changes.ONLY == {'coverage': {'status'}}


def test_list_fields_report_added_and_removed_items():
    lines = [f'cmd {i}' for i in range(10_000)]
    old = _doc(EARLIER, {'history:web//root/.bash_history': {'lines': lines},
                         'vhost:web/abc': {'listen': ['80', '443'], 'names': ['a']}})
    new = _doc(STAMP, {
        'history:web//root/.bash_history': {'lines': lines + ['new 1', 'new 2', 'new 3']},
        'vhost:web/abc': {'listen': ['443', '80'], 'names': ['a'],
                          'locations': [{'path': f'/p{i}'} for i in range(60)]}})
    got = {c['id']: c['fields'] for c in changes.diff(old, new)['changed']}
    assert got['history:web//root/.bash_history'] == [
        {'path': 'lines', 'added': ['new 1', 'new 2', 'new 3'], 'removed': [],
         'added_count': 3, 'removed_count': 0}]
    [loc] = got['vhost:web/abc']
    assert loc['path'] == 'locations' and loc['added_count'] == 60
    assert loc['added'] == [{'path': f'/p{i}'} for i in range(50)]
    removed = changes.diff(new, old)['changed']
    by_id = {c['id']: c['fields'] for c in removed}
    assert by_id['history:web//root/.bash_history'][0]['removed_count'] == 3


def test_first_run_has_no_previous(tmp_path):
    new = _doc(STAMP, {'user:web/ann': {'uid': 1}})
    assert changes.diff(None, new) == {'schema': 1, 'run': STAMP, 'previous': None,
                                       'added': [], 'removed': [], 'changed': []}
    run = _save(tmp_path / 'runs', STAMP, new)
    assert changes.previous_run(tmp_path / 'runs', STAMP) is None
    assert changes.pick_previous(run, None) is None


def test_quarantined_and_other_schema_runs_are_skipped(tmp_path):
    runs = tmp_path / 'runs'
    good = _save(runs, EARLY, _doc(EARLY, {}))
    _save(runs, '20261125T110000Z', _doc('x', {}, schema=2))
    _save(runs, '20261125T120000Z', raw='{not json')
    _save(runs, '20261125T130000Z')
    _save(runs, EARLIER, _doc(EARLIER, {}), quarantined=True)
    _save(runs, 'notes', _doc('x', {}))
    _save(runs, LATER, _doc(LATER, {}))
    _save(runs, STAMP, _doc(STAMP, {}))
    assert changes.previous_run(runs, STAMP) == good
    assert changes.previous_run(runs, EARLY) is None


def _cli(*args):
    return subprocess.run([sys.executable, '-I', str(HERE / 'facts.py'), *map(str, args)],
                          capture_output=True, timeout=120, check=False)


def test_previous_flag_picks_a_given_stamp(tmp_path):
    run = make_run(tmp_path, [section('zz.ok', 'a\n')])
    runs = run.parent
    _save(runs, EARLY, _doc(EARLY, {'user:web/gone': {'uid': 5}}))
    _save(runs, EARLIER, _doc(EARLIER, {}))
    proc = _cli(run, '--previous', EARLY)
    assert proc.returncode == 0, proc.stderr
    got = json.loads((run / 'changes.json').read_text(encoding='utf-8'))
    assert got['previous'] == EARLY and got['removed'] == ['user:web/gone']
    assert (run / 'changes.json').stat().st_mode & 0o777 == 0o600
    assert _cli(run).returncode == 0
    got = json.loads((run / 'changes.json').read_text(encoding='utf-8'))
    assert got['previous'] == EARLIER and got['removed'] == []
    _save(runs, '20261124T100000Z', _doc('x', {}, schema=2))
    _save(runs, '20261123T100000Z', _doc('x', {}), quarantined=True)
    (run / 'facts.json').unlink()
    (run / 'changes.json').unlink()
    for bad in ('20261120T100000Z', '20261124T100000Z', '20261123T100000Z', '../x', 'a'):
        proc = _cli(run, '--previous', bad)
        assert proc.returncode == 2, bad
        assert b'previous' in proc.stderr
    assert not (run / 'facts.json').exists() and not (run / 'changes.json').exists()


@pytest.mark.parametrize('value', [3, 'x', ['a']])
def test_shape_changes_use_old_and_new(value):
    old = _doc(EARLIER, {'php:web': {'settings': {'a': 1}, 'version': '8.1'}})
    new = _doc(STAMP, {'php:web': {'settings': value, 'version': '8.1'}})
    [change] = changes.diff(old, new)['changed']
    assert change['fields'] == [{'path': 'settings', 'old': {'a': 1}, 'new': value}]


def test_a_null_dict_or_list_counts_as_empty():
    old = _doc(EARLIER, {'php:web': {'settings': {'a': 1}, 'modules': None}})
    new = _doc(STAMP, {'php:web': {'settings': None, 'modules': ['gd']}})
    [change] = changes.diff(old, new)['changed']
    assert change['fields'] == [
        {'path': 'modules', 'added': ['gd'], 'removed': [], 'added_count': 1,
         'removed_count': 0},
        {'path': 'settings.a', 'old': 1, 'new': None}]
