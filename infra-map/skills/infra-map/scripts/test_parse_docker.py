"""Tests of the docker parsers (`parsers/docker.py`)."""
import json

import pytest

from conftest import fixture_text, parse_sections, section
from facts import ParseError
from parsers.docker import published_ports

PROBES = ('containers', 'inspect', 'layers', 'stats', 'env', 'df', 'networks', 'version')


def _all(**extra):
    secs = [section(f'docker.{p}', fixture_text(f'docker.{p}')) for p in PROBES]
    return parse_sections(secs + list(extra.get('more', ())))


def _one(probe, text=None):
    return parse_sections([section(probe, fixture_text(probe) if text is None else text)])


def _data(fs, fid):
    fact = fs.get(fid)
    assert fact is not None, fid
    return fact['data']


def test_containers():
    fs = _one('docker.containers')
    web = _data(fs, 'container:web/web')
    assert web == {'name': 'web', 'image': 'nginx:1.25', 'state': 'running',
                   'streamed': False}
    assert _data(fs, 'container:web/old')['state'] == 'restarting'
    assert _data(fs, 'container:web/job')['image'] == 'example.org/tools:2'


def test_containers_link_aliases_use_the_plain_name():
    lines = [{'Names': 'app/db,db', 'Image': 'postgres:16', 'State': 'running'},
             {'Names': 'x/y,z/y', 'Image': 'busybox:1', 'State': 'exited'}]
    fs = _one('docker.containers', ''.join(json.dumps(o) + '\n' for o in lines))
    assert _data(fs, 'container:web/db')['image'] == 'postgres:16'
    assert _data(fs, 'container:web/x%2Fy')['image'] == 'busybox:1'
    assert len(fs.of_type('container')) == 2


def test_inspect():
    fs = _one('docker.inspect')
    web = _data(fs, 'container:web/web')
    assert web['image_id'] == ('sha256:0123456789ab0123456789ab0123456789ab0123456789ab'
                               '0123456789ab0123')
    assert web['created'] == '2026-11-01T09:00:00Z'
    assert web['started'] == '2026-11-06T08:30:00Z'
    assert web['restart'] == 'unless-stopped'
    assert web['networks'] == {'front': '198.51.100.2'}
    assert web['mounts'] == [{'type': 'bind', 'source': '/srv/www',
                              'destination': '/usr/share/nginx/html', 'rw': False}]
    assert web['ports'] == [
        {'host_ip': '0.0.0.0', 'host_port': 80, 'port': 80, 'proto': 'tcp'},
        {'host_ip': '::', 'host_port': 80, 'port': 80, 'proto': 'tcp'},
        {'host_ip': '192.0.2.10', 'host_port': 443, 'port': 443, 'proto': 'tcp'}]
    db = _data(fs, 'container:web/db')
    assert db['ports'] == [{'host_ip': '127.0.0.1', 'host_port': 3306, 'port': 3306,
                            'proto': 'tcp'}]
    assert db['mounts'][0]['type'] == 'volume' and db['mounts'][0]['rw'] is True
    old = _data(fs, 'container:web/old')
    assert old['networks'] == {'bridge': None} and old['ports'] == []
    job = _data(fs, 'container:web/job')
    assert job['ports'] == [
        {'host_ip': '', 'host_port': 8081, 'port': 8080, 'proto': 'tcp'},
        {'host_ip': '', 'host_port': None, 'port': 9000, 'proto': 'tcp'}]
    assert job['restart'] == 'no'


def test_inspect_zero_start_is_null_and_dropped_line_is_a_note():
    line = json.dumps({'Id': 'e' * 64, 'Created': '2026-10-01T00:00:00Z', 'Name': '/new',
                       'Image': 'sha256:' + 'f' * 64,
                       'State': {'Running': False, 'StartedAt': '0001-01-01T00:00:00Z'},
                       'HostConfig': {'RestartPolicy': {'Name': ''}, 'PortBindings': None},
                       'Mounts': None, 'NetworkSettings': {'Ports': None, 'Networks': {}}})
    text = 'line dropped: an Env list was left in it\n' + line + '\n'
    fs = parse_sections([section('docker.inspect', text)])
    new = _data(fs, 'container:web/new')
    assert new['started'] is None and new['restart'] is None
    assert new['ports'] == [] and new['mounts'] == [] and new['networks'] == {}
    notes = _data(fs, 'coverage:web/docker.inspect')['notes']
    assert notes == ['inspect line dropped']


def test_layers():
    fs = _one('docker.layers')
    assert _data(fs, 'container:web/web')['size_rw'] == 1090
    assert _data(fs, 'container:web/db')['size_rw'] == 2_500_000
    assert _data(fs, 'container:web/old')['size_rw'] == 0
    assert _data(fs, 'container:web/job')['size_rw'] == 12_000


def test_stats():
    fs = _one('docker.stats')
    web = _data(fs, 'container:web/web')
    assert web['cpu_pct'] == 0.5 and web['mem_bytes'] == int(10.5 * 1024 ** 2)
    db = _data(fs, 'container:web/db')
    assert db['cpu_pct'] == 12.25 and db['mem_bytes'] == 512 * 1024 ** 2
    old = _data(fs, 'container:web/old')
    assert old['cpu_pct'] is None and old['mem_bytes'] is None


def test_env():
    fs = _one('docker.env')
    assert _data(fs, 'container:web/web')['env_names'] == ['NGINX_VERSION', 'PATH']
    assert _data(fs, 'container:web/db')['env_names'] == [
        'MYSQL_DATABASE', 'MYSQL_ROOT_PASSWORD', 'PATH']


def test_env_values_never_reach_facts():
    fs = _one('docker.env', 'IMENV app DB_PASSWORD=SECRET:0123456789ab\n')
    fact = fs.get('container:web/app')
    assert fact['data']['env_names'] == ['DB_PASSWORD']
    assert 'SECRET:' not in json.dumps(fs.facts)


def test_env_line_of_another_shape_raises():
    with pytest.raises(ParseError) as err:
        _one('docker.env', 'IMENV web A=SECRET:0123456789ab\nsomething else\n')
    assert err.value.line == 2


def test_df():
    fs = _one('docker.df')
    assert _data(fs, 'image:web/0123456789ab') == {
        'tags': ['nginx:1.25'], 'size': 187_000_000, 'created': None, 'containers': 1}
    tools = _data(fs, 'image:web/89abcdef0123')
    assert tools['tags'] == ['example.org/tools:2', 'example.org/tools:latest']
    assert tools['containers'] == 2
    assert _data(fs, 'image:web/fedcba987654')['tags'] == []
    assert _data(fs, 'volume:web/dbdata') == {'size': 1_234_000_000, 'links': 1}
    anon = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0'
    assert _data(fs, f'volume:web/{anon}') == {'size': 0, 'links': 0}
    assert _data(fs, 'volume:web/nfsdata')['size'] is None
    assert not fs.of_type('container')


def test_system_df_sizes_in_decimal_units():
    fs = _one('docker.df')
    assert _data(fs, 'image:web/456789abcdef')['size'] == 600 * 1000 ** 2
    assert _data(fs, 'image:web/fedcba987654')['size'] == 12 * 100 * 1000 ** 2


def test_df_without_tables_raises():
    with pytest.raises(ParseError):
        _one('docker.df', 'unexpected text\n')


def test_networks():
    fs = _one('docker.networks')
    assert _data(fs, 'network:web/front') == {
        'driver': 'bridge', 'subnet': '198.51.100.0/28', 'gateway': '198.51.100.1',
        'containers': ['web']}
    assert _data(fs, 'network:web/back')['containers'] == ['db']
    host = _data(fs, 'network:web/host')
    assert host['driver'] == 'host' and host['subnet'] is None and host['gateway'] is None
    assert _data(fs, 'network:web/none') == {
        'driver': 'null', 'subnet': None, 'gateway': None, 'containers': []}


def test_version():
    fs = _one('docker.version')
    assert _data(fs, 'docker:web') == {
        'client': '27.3.1', 'server': '27.3.1',
        'components': {'containerd': '1.7.22', 'runc': '1.1.14', 'docker-init': '0.19.0'},
        'daemon': {'log-driver': 'json-file', 'live-restore': True,
                   'log-opts': {'max-size': '10m', 'max-file': '3'}}}


def test_version_without_daemon():
    text = ('## version\nClient:\n Version:           27.3.1\n API version:       1.47\n'
            'Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n'
            '## daemon.json\nabsent\n')
    fs = _one('docker.version', text)
    assert _data(fs, 'docker:web') == {'client': '27.3.1', 'server': None,
                                       'components': {}, 'daemon': {}}


def test_version_daemon_json_ignored_is_a_note():
    text = '## version\nClient:\n Version: 1.0\n## daemon.json\nignored: not a regular file\n'
    fs = _one('docker.version', text)
    assert _data(fs, 'docker:web')['daemon'] is None
    assert _data(fs, 'coverage:web/docker.version')['notes'] == ['daemon.json not read']


def test_all_probes_merge_into_one_container():
    fs = _all()
    web = _data(fs, 'container:web/web')
    assert set(web) == {'name', 'image', 'state', 'streamed', 'image_id', 'created',
                        'started', 'restart', 'networks', 'ports', 'mounts', 'size_rw',
                        'cpu_pct', 'mem_bytes', 'env_names'}
    assert fs.get('container:web/web')['src']['probes'] == [
        'docker.containers', 'docker.env', 'docker.inspect', 'docker.layers',
        'docker.stats']


def test_container_without_stream_and_stream_without_inspect():
    fs = _all(more=[section('base.identity', fixture_text('base.identity'),
                            target='container:web'),
                    section('base.identity', fixture_text('base.identity'),
                            target='container:extra')])
    assert _data(fs, 'container:web/old')['streamed'] is False
    assert _data(fs, 'container:web/web')['streamed'] is True
    extra = _data(fs, 'container:web/extra')
    assert extra['streamed'] is True and 'image_id' not in extra


def test_published_ports_from_inspect():
    fs = _all()
    web = _data(fs, 'container:web/web')
    bound = sorted((b['HostPort'], k) for k, v in json.loads(
        fixture_text('docker.inspect').splitlines()[0])['HostConfig']['PortBindings'].items()
        for b in v)
    live = sorted((str(p['host_port']), f"{p['port']}/{p['proto']}") for p in web['ports'])
    assert sorted(set(live)) == bound
    assert published_ports(fs, 'web') == [
        ('0.0.0.0', 'tcp', 80), ('127.0.0.1', 'tcp', 3306), ('192.0.2.10', 'tcp', 443),
        ('::', 'tcp', 80)]
    assert published_ports(fs, 'other') == []


def test_line_that_is_not_json_raises_with_its_line():
    with pytest.raises(ParseError) as err:
        _one('docker.containers', '{"Names":"a","Image":"i","State":"running"}\nnot json\n')
    assert err.value.line == 2 and err.value.what == 'not a JSON object'
