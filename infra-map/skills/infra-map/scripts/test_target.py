"""Tests for the target file loader, init_target and the run folder."""
import json
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

import target

HERE = target.Path(__file__).parent


def minimal():
    return {'schema': 1, 'id': 'lab', 'hosts': [{'id': 'web', 'ssh': 'web1'}]}


def test_minimal_target_is_valid():
    assert target.validate(minimal()) == []


def test_full_target_is_valid(tmp_path):
    db = tmp_path / 'g.mmdb'
    db.write_bytes(b'')
    doc = minimal()
    doc['hosts'].append({'id': 'me', 'local': True, 'names': ['a.example.org'],
                         'addresses': ['192.0.2.7', '2001:db8::1']})
    doc['hosts'].append({'id': 'far'})
    doc.update(domains=['example.org'], profile='deep', exclude=['/home/x'],
               heavy_blackout=['22:00-03:00'],
               outside={'resolver': '9.9.9.9', 'ports': [22, 443]},
               lookups={'osv': True, 'geoip_db': str(db)},
               supplied=[{'id': 'dpa', 'file': 'dpa.pdf', 'note': 'n'}], packs=['p'])
    assert target.validate(doc) == []


def test_geoip_db_must_be_an_absolute_path_to_a_regular_file(tmp_path):
    db = tmp_path / 'g.mmdb'
    db.write_bytes(b'')
    for bad in ('', 'g.mmdb', str(tmp_path / 'missing.mmdb'), str(tmp_path), 7):
        doc = minimal()
        doc['lookups'] = {'geoip_db': bad}
        errors = target.validate(doc)
        assert errors == ['lookups.geoip_db: expected an absolute path to a regular file'], bad


def test_host_needs_at_most_one_transport():
    doc = minimal()
    doc['hosts'][0]['local'] = True
    errors = target.validate(doc)
    assert len(errors) == 1
    assert errors[0].startswith('hosts[0]:')


def test_bad_values_are_named():
    doc = minimal()
    doc['hosts'].append({'id': 'web'})
    doc['exclude'] = ['home/x']
    doc['heavy_blackout'] = ['25:00-03:00']
    doc['outside'] = {'ports': [70000]}
    doc['schema'] = 1.0
    errors = target.validate(doc)
    assert len(errors) == 5
    for path in ('schema', 'hosts[1].id', 'exclude[0]', 'heavy_blackout[0]',
                 'outside.ports[0]'):
        assert sum(e.startswith(path + ':') for e in errors) == 1, (path, errors)


@pytest.mark.parametrize('path', [
    '/', '/home/', '/home//x', '/home/./x', '/home/../x', '/home/x/..', '/home/x/.',
    '/home/x y', '/home/\tx', '/home/x\n', "/home/'x", '/home/"x', '/home/$x', '/home/*',
    '/home/x?', '/home/[x]', '/home/x]', '/home/\\x', '/home/`x`', '/home/x|y', '/home/\x7f',
    'home/x', '', '//x',
])
def test_exclude_paths_must_be_normalised_and_plain(path):
    doc = minimal()
    doc['exclude'] = ['/srv/ok', path]
    errors = target.validate(doc)
    assert [e.split(':')[0] for e in errors] == ['exclude[1]'], errors


def test_db_credentials_name_files_never_secrets():
    doc = minimal()
    doc['db_credentials'] = [
        {'engine': 'mysql', 'file': '/data/conf/client.cnf', 'format': 'my-cnf'},
        {'engine': 'rabbitmq', 'file': '/data/mq/r.conf', 'format': 'rabbitmq-conf'},
        {'engine': 'postgres', 'file': '/srv/app/config.php', 'format': 'php-config'},
        {'engine': 'redis', 'file': '/opt/stack/compose.yml', 'format': 'compose'}]
    assert target.validate(doc) == []
    assert target.db_files_text(doc['db_credentials']) == (
        'mysql\tmy-cnf\t/data/conf/client.cnf\nrabbitmq\trabbitmq-conf\t/data/mq/r.conf\n'
        'postgres\tphp-config\t/srv/app/config.php\nredis\tcompose\t/opt/stack/compose.yml')


def test_db_credentials_accept_the_symfony_format():
    doc = minimal()
    doc['db_credentials'] = [{'engine': engine, 'file': '/srv/app/app/config/parameters.yml',
                              'format': 'symfony'} for engine in target.DB_ENGINES]
    assert target.validate(doc) == []


@pytest.mark.parametrize('item,where', [
    ({'engine': 'oracle', 'file': '/x.cnf', 'format': 'my-cnf'}, 'engine'),
    ({'engine': 'mysql', 'file': 'x.cnf', 'format': 'my-cnf'}, 'file'),
    ({'engine': 'mysql', 'file': '/a/../x.cnf', 'format': 'my-cnf'}, 'file'),
    ({'engine': 'mysql', 'file': '/a\tb', 'format': 'my-cnf'}, 'file'),
    ({'engine': 'mysql', 'file': '/x.cnf', 'format': 'ini'}, 'format'),
    ({'engine': 'mysql', 'file': '/x.cnf'}, 'format'),
    ({'engine': 'mysql', 'file': '/x.cnf', 'format': 'my-cnf', 'password': 'x'}, 'password'),
])
def test_bad_db_credentials_are_named(item, where):
    doc = minimal()
    doc['db_credentials'] = [item]
    assert [e.split(':')[0] for e in target.validate(doc)] == [f'db_credentials[0].{where}']


def test_db_credentials_must_be_a_list_of_objects():
    for bad, want in (({}, 'db_credentials'), (['x'], 'db_credentials[0]')):
        doc = minimal()
        doc['db_credentials'] = bad
        assert [e.split(':')[0] for e in target.validate(doc)] == [want]


@pytest.mark.parametrize('path', ['/home/um', '/srv/a.b/c-d_e', '/var/lib/x@y+z', '/a'])
def test_plain_exclude_paths_pass(path):
    doc = minimal()
    doc['exclude'] = [path]
    assert target.validate(doc) == []


@pytest.mark.parametrize('text', [
    '{"schema": 1, "id": "lab", "hosts": [{"id": "web"}], "exclude": ["/a"], "exclude": []}',
    '{"schema": 1, "id": "lab", "id": "lab", "hosts": [{"id": "web"}]}',
    '{"schema": 1, "id": "lab", "hosts": [{"id": "web", "ssh": "a", "ssh": "b"}]}',
    '{"schema": 1, "id": "lab", "hosts": [{"id": "web"}], "outside": {"ports": [1], '
    '"ports": [2]}}',
])
def test_duplicate_keys_are_refused(tmp_path, text):
    path = tmp_path / 'target.json'
    path.write_text(text, encoding='utf-8')
    with pytest.raises(target.TargetError) as err:
        target.load_target(path)
    assert 'duplicate key' in str(err.value)


def test_booleans_and_nan_are_not_numbers():
    doc = minimal()
    doc['schema'] = True
    doc['outside'] = {'ports': [True, float('nan')]}
    assert len(target.validate(doc)) == 3


def test_unknown_key_and_bad_ssh_alias():
    doc = minimal()
    doc['extra'] = 1
    doc['hosts'][0]['ssh'] = '-oProxyCommand=x'
    errors = target.validate(doc)
    assert any(e.startswith('extra:') for e in errors)
    assert any(e.startswith('hosts[0].ssh:') for e in errors)


def test_load_target_raises_with_all_errors(tmp_path):
    path = tmp_path / 'target.json'
    path.write_text(json.dumps({'schema': 2}), encoding='utf-8')
    with pytest.raises(target.TargetError) as err:
        target.load_target(path)
    assert len(err.value.errors) == 3
    path.write_text('{nope', encoding='utf-8')
    with pytest.raises(target.TargetError):
        target.load_target(path)


def test_load_target_reads_valid_file(tmp_path):
    path = tmp_path / 'target.json'
    path.write_text(json.dumps(minimal()), encoding='utf-8')
    assert target.load_target(path) == minimal()


def test_init_writes_target_and_gitignore(tmp_path):
    folder = tmp_path / 't'
    path = target.init_target(folder, 'lab', 'web1')
    assert path == folder / 'target.json'
    assert target.load_target(path)['hosts'] == [{'id': 'lab', 'ssh': 'web1'}]
    lines = (folder / '.gitignore').read_text(encoding='utf-8').splitlines()
    assert lines == ['runs/', 'map-private.js', 'map-artifact.html', '*.quarantined']


def test_init_without_ssh_has_no_transport(tmp_path):
    path = target.init_target(tmp_path, 'lab', None)
    assert target.load_target(path)['hosts'] == [{'id': 'lab'}]


def test_init_rejects_bad_id(tmp_path):
    with pytest.raises(ValueError):
        target.init_target(tmp_path, 'Bad Id', None)


def test_init_does_not_overwrite(tmp_path):
    (tmp_path / 'target.json').write_text('keep', encoding='utf-8')
    with pytest.raises(FileExistsError):
        target.init_target(tmp_path, 'lab', None)
    assert (tmp_path / 'target.json').read_text(encoding='utf-8') == 'keep'


def test_new_run_is_private(tmp_path):
    now = datetime(2026, 11, 26, 9, 5, 7, tzinfo=timezone.utc)
    run = target.new_run(tmp_path, now)
    assert run.name == '20261126T090507Z'
    for path in (run / 'bundle', run / 'net'):
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert stat.S_IMODE(run.stat().st_mode) == 0o700
    with pytest.raises(FileExistsError):
        target.new_run(tmp_path, now)


def test_new_run_uses_utc_and_rejects_naive(tmp_path):
    zone = timezone(timedelta(hours=2))
    run = target.new_run(tmp_path, datetime(2026, 1, 2, 1, 0, 0, tzinfo=zone))
    assert run.name == '20260101T230000Z'
    with pytest.raises(ValueError):
        target.new_run(tmp_path, datetime(2026, 1, 2, 1, 0, 0))


def test_new_run_adds_the_ignore_rule(tmp_path):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    target.new_run(tmp_path, now)
    assert (tmp_path / '.gitignore').read_text(encoding='utf-8').splitlines() == ['runs/']
    target.new_run(tmp_path, now + timedelta(seconds=1))
    assert (tmp_path / '.gitignore').read_text(encoding='utf-8').count('runs/') == 1


def test_new_run_appends_after_missing_newline(tmp_path):
    (tmp_path / '.gitignore').write_text('x', encoding='utf-8')
    target.new_run(tmp_path, datetime(2026, 1, 1, tzinfo=timezone.utc))
    text = (tmp_path / '.gitignore').read_text(encoding='utf-8')
    assert text.splitlines() == ['x', 'runs/']


def cli(*args):
    return subprocess.run([sys.executable, '-I', str(HERE / 'target.py'), *args],
                          capture_output=True, text=True, timeout=30)


def test_cli_init_then_check(tmp_path):
    folder = tmp_path / 't'
    assert cli('init', str(folder), '--id', 'lab', '--ssh', 'web1').returncode == 0
    assert cli('check', str(folder / 'target.json')).returncode == 0
    (folder / 'target.json').write_text('{"schema": 2}', encoding='utf-8')
    bad = cli('check', str(folder / 'target.json'))
    assert bad.returncode == 1
    assert 'schema:' in bad.stdout
