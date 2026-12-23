"""Tests for `expect.py`: hand-written expectations checked against a facts document."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import expect

HERE = Path(__file__).parent


def _fact(ftype, data, host='web', target='host'):
    src = {'probes': ['x.y']}
    if host is not None:
        src.update(host=host, target=target)
    return {'type': ftype, 'src': src, 'data': data}


DOC = {'schema': 1, 'facts': {
    'host:web': _fact('host', {'os': {'id': 'debian', 'version_id': '12'},
                               'kernel': {'release': '6.1.0-28-amd64'},
                               'addresses': ['192.0.2.10', '2001:db8::10']}),
    'mysql:web/db': _fact('mysql', {'total_bytes': 5000, 'version': '8.0.40'},
                          target='container:db'),
    'listener:web/tcp/22': _fact('listener', {'proto': 'tcp', 'port': 22, 'process': 'sshd'}),
    'listener:web/tcp/443': _fact('listener', {'proto': 'tcp', 'port': 443,
                                               'process': 'nginx'}),
    'listener:web/db/tcp/3306': _fact('listener', {'proto': 'tcp', 'port': 3306,
                                                   'process': 'mysqld'},
                                      target='container:db'),
    'user:web/db/app': _fact('user', {'can_login': True, 'uid': 1}, target='container:db'),
    'dns:www.example.org/A': _fact('dns', {'values': ['198.51.100.7']}, host=None),
    'rsyncd:web': _fact('rsyncd', {'modules': [{'name': 'a'}, {'name': 'b'}],
                                   'log_file': None, 'secrets': 'none'}),
    'rsyncd:web/db': _fact('rsyncd', {'modules': [], 'log_file': None},
                           target='container:db'),
    'rabbitmq:web/db': _fact('rabbitmq', {'users': None, 'vhosts': ['/']},
                             target='container:db'),
}}


def _spec(*items):
    return {'schema': 1, 'baseline': '2026-11-26', 'items': list(items)}


def _item(iid, **kw):
    return {'id': iid, 'label': f'label of {iid}', **kw}


def _by_id(results):
    return {r['id']: r for r in results}


def test_matched_drifted_missing_and_out_of_reach():
    results = expect.check(DOC, _spec(
        _item('os', fact='host:web', field='os.version_id', expect='12'),
        _item('kernel', fact='host:web', field='kernel.release', expect='6.2'),
        _item('gone', fact='nginx:web', field='version', expect='1.22'),
        _item('nofield', fact='host:web', field='boot', expect='x'),
        _item('far', reach='out', reason='not reached by ssh'),
    ))
    got = _by_id(results)
    assert [r['id'] for r in results] == ['os', 'kernel', 'gone', 'nofield', 'far']
    assert got['os'] == {'id': 'os', 'label': 'label of os', 'status': 'matched',
                         'found': '12', 'expect': '12'}
    assert got['kernel']['status'] == 'drifted'
    assert got['kernel']['found'] == '6.1.0-28-amd64'
    assert got['gone']['status'] == 'missing' and got['gone']['found'] is None
    assert got['nofield']['status'] == 'missing'
    assert got['far']['status'] == 'out of reach' and got['far']['found'] is None
    assert got['far']['expect'] is None


def test_select_with_where_and_count():
    got = _by_id(expect.check(DOC, _spec(
        _item('all', select={'type': 'listener'}, expect=3),
        _item('host', select={'type': 'listener', 'scope': 'web'}, expect=2),
        _item('db', select={'type': 'listener', 'scope': 'web/db',
                            'where': {'process': 'mysqld'}}, expect=1),
        _item('none', select={'type': 'listener', 'where': {'port': 80}}, expect=1),
        _item('zero', select={'type': 'listener', 'where': {'port': 80}}, expect=0),
        _item('few', select={'type': 'listener'}, expect=4),
        _item('outside', select={'type': 'dns', 'scope': 'web'}, expect=0),
        _item('bool', select={'type': 'user', 'where': {'uid': True}}, expect=0),
    )))
    assert got['all']['status'] == 'matched' and got['all']['found'] == 3
    assert got['host']['status'] == 'matched'
    assert got['db']['status'] == 'matched'
    assert got['none']['status'] == 'missing' and got['none']['found'] == 0
    assert got['zero']['status'] == 'matched'
    assert got['few']['status'] == 'drifted'
    assert got['outside']['status'] == 'matched'
    assert got['bool']['status'] == 'matched'


def test_prefix_and_at_least():
    got = _by_id(expect.check(DOC, _spec(
        _item('pre', fact='host:web', field='kernel.release', match='prefix', expect='6.1.'),
        _item('pre_no', fact='host:web', field='kernel.release', match='prefix',
              expect='6.10'),
        _item('pre_num', fact='mysql:web/db', field='total_bytes', match='prefix',
              expect='50'),
        _item('big', fact='mysql:web/db', field='total_bytes', match='at_least',
              expect=4500),
        _item('small', fact='mysql:web/db', field='total_bytes', match='at_least',
              expect=5001),
        _item('str', fact='mysql:web/db', field='version', match='at_least', expect=8),
        _item('count', select={'type': 'listener'}, match='at_least', expect=2),
        _item('count0', select={'type': 'vhost'}, match='at_least', expect=1),
        _item('in', fact='host:web', field='addresses', match='contains',
              expect='192.0.2.10'),
        _item('in_no', fact='host:web', field='addresses', match='contains',
              expect='192.0.2.11'),
        _item('sub', fact='mysql:web/db', field='version', match='contains', expect='.0.'),
    )))
    assert {k: v['status'] for k, v in got.items()} == {
        'pre': 'matched', 'pre_no': 'drifted', 'pre_num': 'drifted', 'big': 'matched',
        'small': 'drifted', 'str': 'drifted', 'count': 'matched', 'count0': 'missing',
        'in': 'matched', 'in_no': 'drifted', 'sub': 'matched'}


def test_several_selected_facts_must_all_match():
    got = _by_id(expect.check(DOC, _spec(
        _item('tcp', select={'type': 'listener'}, field='proto', expect='tcp'),
        _item('port', select={'type': 'listener'}, field='port', match='at_least',
              expect=100),
        _item('lacks', select={'type': 'listener'}, field='user', expect='root'),
        _item('empty', select={'type': 'vhost'}, field='root', expect='/srv'),
    )))
    assert got['tcp']['status'] == 'matched'
    assert got['tcp']['found'] == ['tcp', 'tcp', 'tcp']
    assert got['port']['status'] == 'drifted'
    assert got['port']['found'] == [3306, 22, 443]
    assert got['lacks']['status'] == 'missing'
    assert got['empty']['status'] == 'missing' and got['empty']['found'] == []


def test_count_of_a_list_field():
    results = expect.check(DOC, _spec(
        _item('eq', fact='rsyncd:web', field='modules', match='count_equal', expect=2),
        _item('eq_no', fact='rsyncd:web', field='modules', match='count_equal', expect=3),
        _item('least', fact='rsyncd:web', field='modules', match='count_at_least',
              expect=1),
        _item('least_no', fact='rsyncd:web', field='modules', match='count_at_least',
              expect=3),
        _item('empty', fact='rsyncd:web/db', field='modules', match='count_equal',
              expect=0),
        _item('notlist', fact='rsyncd:web', field='secrets', match='count_equal',
              expect=4),
        _item('gone', fact='rsyncd:other', field='modules', match='count_equal',
              expect=2),
        _item('all', select={'type': 'rsyncd'}, field='modules', match='count_at_least',
              expect=0),
        _item('all_no', select={'type': 'rsyncd'}, field='modules', match='count_at_least',
              expect=1),
    ))
    got = _by_id(results)
    assert {k: v['status'] for k, v in got.items()} == {
        'eq': 'matched', 'eq_no': 'drifted', 'least': 'matched', 'least_no': 'drifted',
        'empty': 'matched', 'notlist': 'drifted', 'gone': 'missing', 'all': 'matched',
        'all_no': 'drifted'}
    assert got['eq']['found'] == 2 and got['eq']['expect'] == 2
    assert got['notlist']['found'] == 'none'
    assert got['gone']['found'] is None
    assert got['all']['found'] == [2, 0]


def test_null_field_is_missing():
    got = _by_id(expect.check(DOC, _spec(
        _item('users', fact='rabbitmq:web/db', field='users', expect=404),
        _item('least', fact='rabbitmq:web/db', field='users', match='at_least', expect=1),
        _item('count', fact='rabbitmq:web/db', field='users', match='count_equal',
              expect=1),
        _item('logs', select={'type': 'rsyncd'}, field='log_file', match='prefix',
              expect='/var/log'),
        _item('vhosts', fact='rabbitmq:web/db', field='vhosts', match='contains',
              expect='/'),
    )))
    assert got['users']['status'] == 'missing' and got['users']['found'] is None
    assert got['least']['status'] == 'missing'
    assert got['count']['status'] == 'missing' and got['count']['found'] is None
    assert got['logs']['status'] == 'missing' and got['logs']['found'] == [None, None]
    assert got['vhosts']['status'] == 'matched'


def _write(tmp_path, name, obj):
    path = tmp_path / name
    path.write_text(json.dumps(obj), encoding='utf-8')
    return path


def _cli(*args):
    return subprocess.run([sys.executable, '-I', str(HERE / 'expect.py'), *map(str, args)],
                          capture_output=True, text=True, timeout=60)


def test_exit_1_only_on_missing(tmp_path):
    facts = _write(tmp_path, 'facts.json', DOC)
    ok = _write(tmp_path, 'ok.json', _spec(
        _item('os', fact='host:web', field='os.version_id', expect='12'),
        _item('kernel', fact='host:web', field='kernel.release', expect='6.2'),
        _item('far', reach='out', reason='not reached by ssh')))
    bad = _write(tmp_path, 'bad.json', _spec(
        _item('gone', fact='nginx:web', field='version', expect='1.22')))
    done = _cli(facts, ok)
    assert done.returncode == 0, done.stderr
    assert 'drifted' in done.stdout and 'kernel' in done.stdout
    assert 'not reached by ssh' in done.stdout
    assert '6.1.0-28-amd64' not in done.stdout and "'12'" not in done.stdout
    assert '1 matched, 1 drifted, 0 missing, 1 out of reach' in done.stdout
    out = tmp_path / 'res.json'
    done = _cli(facts, bad, '--json', out)
    assert done.returncode == 1
    assert json.loads(out.read_text(encoding='utf-8'))[0]['status'] == 'missing'
    assert os.stat(out).st_mode & 0o777 == 0o600


def test_spec_errors_exit_2(tmp_path):
    facts = _write(tmp_path, 'facts.json', DOC)
    spec = _write(tmp_path, 'spec.json', _spec(
        _item('a', fact='host:web', field='os.id', match='like', expect='x'),
        _item('b', fact='host:web', select={'type': 'host'}, expect=1),
        _item('c', expect=1),
        _item('d', fact='host:web', field='os.id', expect='x', colour='red'),
        _item('a', fact='host:web', field='os.id', expect='x')))
    done = _cli(facts, spec)
    assert done.returncode == 2
    lines = done.stderr.splitlines()
    assert 'a: unknown match' in lines
    assert 'b: needs exactly one of fact or select' in lines
    assert 'c: needs exactly one of fact or select' in lines
    assert 'd: unknown key' in lines
    assert 'a: duplicate id' in lines
    assert done.stdout == ''


@pytest.mark.parametrize('spec, problem', [
    ({'schema': 2, 'baseline': '2026-11-26', 'items': []}, 'spec: schema must be 1'),
    ({'schema': 1, 'baseline': '26/11', 'items': []}, 'spec: baseline must be YYYY-MM-DD'),
    ({'schema': 1, 'baseline': '2026-11-26', 'items': [], 'x': 1}, 'spec: unknown key'),
    (_spec({'label': 'l', 'fact': 'host:web', 'expect': 1}), 'items[0]: id must be a slug'),
    (_spec(_item('a', fact='host:web', field='os.id')), 'a: needs expect'),
    (_spec(_item('a', select={'type': 'host'}, match='prefix', expect=1)),
     'a: match needs a field'),
    (_spec(_item('a', select={'type': 'host', 'kind': 1}, expect=1)),
     'a: unknown select key'),
    (_spec(_item('a', select={'scope': 'web'}, expect=1)), 'a: select needs a type'),
    (_spec(_item('a', fact='host:web', field='os.id', match='at_least', expect='1')),
     'a: at_least needs a number expect'),
    (_spec(_item('a', fact='host:web', field='os.id', match='prefix', expect=1)),
     'a: prefix needs a string expect'),
    (_spec(_item('a', select={'type': 'rsyncd'}, match='count_equal', expect=1)),
     'a: match needs a field'),
    (_spec(_item('a', fact='rsyncd:web', field='modules', match='count_equal',
                 expect='1')), 'a: count_equal needs a number expect'),
    (_spec(_item('a', fact='rsyncd:web', field='modules', match='count_at_least',
                 expect=True)), 'a: count_at_least needs a number expect'),
    (_spec(_item('a', fact='host:web', field='boot', expect=None)),
     'a: expect must not be null'),
    (_spec(_item('a', reach='far')), 'a: reach must be out'),
    (_spec(_item('a', reach='out', fact='host:web', field='os.id', expect='x')), None),
])
def test_validate_problems(spec, problem):
    problems = expect.validate(spec)
    assert problems == ([] if problem is None else [problem])
    if problem:
        with pytest.raises(expect.SpecError):
            expect.check(DOC, spec)


def test_unreadable_inputs_exit_2(tmp_path):
    spec = _write(tmp_path, 'spec.json', _spec())
    junk = tmp_path / 'junk.json'
    junk.write_text('{', encoding='utf-8')
    notdoc = _write(tmp_path, 'list.json', [1])
    for args, text in [((tmp_path / 'none.json', spec), 'facts: unreadable'),
                       ((junk, spec), 'facts: unreadable'),
                       ((notdoc, spec), 'facts: not a facts document'),
                       ((notdoc.parent / 'facts.json', junk), None)]:
        if text is None:
            _write(tmp_path, 'facts.json', DOC)
            text = 'spec: unreadable'
        done = _cli(*args)
        assert done.returncode == 2 and text in done.stderr
