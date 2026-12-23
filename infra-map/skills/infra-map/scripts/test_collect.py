"""Tests for the collect driver. Every host is the fake target; nothing is contacted."""
import dataclasses
import gzip
import hashlib
import io
import json
import os
import signal
import stat
import subprocess
import threading
import time
import zlib

import pytest

import bundle
import collect
import inside_ports
import mask
import outside
import scan
import stream
from conftest import FAKEBIN, run_fake, section
from test_stream import ALL

FAST = [p for p in ALL if p.id in ('t.ok', 't.fail', 't.needs', 't.root', 't.container',
                                   't.heavy')]
RUN_KEYS = {'schema', 'stamp', 'target', 'profile', 'only', 'hosts', 'elapsed_s', 'rules',
            'scanner', 'supplied', 'quarantined', 'quarantine_reason'}
HOST_KEYS = {'id', 'reachable', 'elapsed_s', 'privilege', 'gzip'}
LEAK = 'PLANTED_LEAK_77'
OUTSIDE = {'tools': {'dig': True, 'openssl': True},
           'names': {'www.demo.test': {'dns': {}, 'tls': {}, 'http': {}, 'ports': {}}},
           'not_probed': [{'name': 'cdn.supplier.test', 'reason': 'not allowed'}],
           'elapsed_s': 0.1}


@pytest.fixture(autouse=True)
def _fixture_probes(monkeypatch):
    monkeypatch.setattr(collect, 'available_probes', lambda: list(FAST))
    monkeypatch.setattr(scan, 'external_scanner', lambda: None)


@pytest.fixture(autouse=True)
def outside_calls(monkeypatch):
    """Replaces the outside probes: nothing is contacted. `docs` records each call's target;
    `reply` is what the next call returns."""
    state = {'docs': [], 'reply': OUTSIDE}

    def probe(doc, **kwargs):
        state['docs'].append(doc)
        return json.loads(json.dumps(state['reply']))
    monkeypatch.setattr(outside, 'probe_target', probe)
    return state


def make_target(folder, hosts=None, **extra):
    doc = {'schema': 1, 'id': 'demo', 'hosts': hosts or [{'id': 'web', 'ssh': 'web-alias'}],
           **extra}
    (folder / 'target.json').write_text(json.dumps(doc), encoding='utf-8')
    return folder


def fake(calls=None, *, containers=None, no_shell=(), priv='root', mangle=None):
    """A transport running each script on the fake target; `containers` maps host id."""
    def transport(host, script):
        if calls is not None:
            calls.append((host['id'], script))
        boot = script.replace(f'PATH="{stream.SYSTEM_PATH}:',
                              f'PATH="{FAKEBIN}:{stream.SYSTEM_PATH}:')
        raw, _ = run_fake(boot, priv=priv, containers=(containers or {}).get(host['id'], ()),
                          no_shell=no_shell)
        if mangle is not None:
            raw = mangle(host, raw)
        for at in range(0, len(raw), 4096):
            yield raw[at:at + 4096]
    return transport


def plain(raw):
    """A raw host output as (first line, uncompressed body)."""
    head, _, body = raw.partition(b'\n')
    if head.startswith(b'IM1 gzip'):
        body = zlib.decompress(body, 31)
    return head.replace(b'gzip', b'plain'), body


def run_dir(folder):
    (one,) = (folder / 'runs').iterdir()
    return one


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def test_quick_run_writes_the_run_folder(tmp_path, capsys):
    target = make_target(tmp_path)
    assert collect.collect(target, transport=fake(containers={'web': ['c1']})) == 0
    run = run_dir(target)
    assert stat.S_IMODE((run / 'bundle' / 'web.txt.gz').stat().st_mode) == 0o600
    meta = load(run / 'run.json')
    assert set(meta) == RUN_KEYS
    assert (meta['schema'], meta['target'], meta['profile'], meta['only']) == (
        1, 'demo', 'quick', None)
    assert meta['stamp'] == run.name and meta['quarantined'] is False
    assert meta['scanner'] is None and meta['supplied'] == []
    assert meta['rules'] == {
        'params': hashlib.sha256(mask.PARAMS.read_bytes()).hexdigest(),
        'tokens': hashlib.sha256(mask.TOKENS.read_bytes()).hexdigest()}
    (host,) = meta['hosts']
    assert set(host) == HOST_KEYS
    assert (host['id'], host['reachable'], host['privilege'], host['gzip']) == (
        'web', True, 'root', True)
    cov = load(run / 'coverage.json')
    assert sorted(cov['hosts']['web']) == ['container:c1', 'host']
    assert cov['hosts']['web']['host']['t.ok']['status'] == 'ok'
    assert cov['hosts']['web']['host']['t.fail']['status'] == 'error'
    assert cov['hosts']['web']['container:c1']['t.container']['status'] == 'ok'
    assert 't.heavy' not in cov['hosts']['web']['host']
    assert cov['summary'] == {'ok': 4, 'skipped': 0, 'missing': 1, 'timeout': 0, 'error': 1}
    sections = bundle.read_run(run)['web']
    assert {(s.target, s.probe) for s in sections} >= {('host', 't.ok'),
                                                        ('container:c1', 't.ok')}
    out = capsys.readouterr().out
    assert 'web' in out and 'ok' in out and not (run / 'QUARANTINED').exists()


def test_profile_comes_from_the_target_file(tmp_path):
    target = make_target(tmp_path, profile='deep')
    calls = []
    assert collect.collect(target, transport=fake(calls)) == 0
    assert 'im_run t.heavy' in calls[0][1]
    assert load(run_dir(target) / 'run.json')['profile'] == 'deep'


def test_only_runs_one_probe(tmp_path, capsys):
    target = make_target(tmp_path)
    calls = []
    assert collect.collect(target, only='t.ok', transport=fake(calls)) == 0
    assert 'im_run t.ok ' in calls[0][1] and 'im_run t.fail ' not in calls[0][1]
    cov = load(run_dir(target) / 'coverage.json')
    assert list(cov['hosts']['web']['host']) == ['t.ok']
    assert load(run_dir(target) / 'run.json')['only'] == 't.ok'
    assert collect.collect(target, only='t.nothing', transport=fake()) == 2
    assert 't.nothing' in capsys.readouterr().err


def test_dry_run_contacts_nothing(tmp_path, capsys):
    target = make_target(tmp_path, hosts=[{'id': 'web', 'ssh': 'web-alias'},
                                          {'id': 'db', 'ssh': 'db-alias'}])

    def refuse(host, script):
        raise AssertionError('the dry run called the transport')
    assert collect.collect(target, dry_run=True, transport=refuse) == 0
    out = capsys.readouterr().out
    assert out.count('# infra-map bootstrap') == 2
    assert 'im_run t.ok ' in out and '<<' not in out
    assert not (target / 'runs').exists()


def test_two_hosts_in_one_run(tmp_path):
    target = make_target(tmp_path, hosts=[{'id': 'web', 'ssh': 'web-alias'},
                                          {'id': 'db', 'ssh': 'db-alias'}])
    calls = []
    assert collect.collect(target, transport=fake(calls, containers={'web': ['c1']})) == 0
    run = run_dir(target)
    assert sorted(p.name for p in (run / 'bundle').iterdir()) == ['db.txt.gz', 'web.txt.gz']
    assert sorted(h for h, _ in calls) == ['db', 'web']
    nonces = {s.split('im_n=')[1][:16] for _, s in calls}
    assert len(nonces) == 1
    cov = load(run / 'coverage.json')
    assert sorted(cov['hosts']) == ['db', 'web']
    assert sorted(cov['hosts']['db']) == ['host']
    assert [h['id'] for h in load(run / 'run.json')['hosts']] == ['web', 'db']


def test_host_option_picks_one_host(tmp_path):
    target = make_target(tmp_path, hosts=[{'id': 'web', 'ssh': 'web-alias'},
                                          {'id': 'db', 'ssh': 'db-alias'}, {'id': 'cdn'}])
    calls = []
    assert collect.collect(target, host='db', transport=fake(calls)) == 0
    assert [h for h, _ in calls] == ['db']
    assert collect.collect(target, host='nope', transport=fake()) == 2
    assert collect.collect(target, host='cdn', transport=fake()) == 2


def test_unreachable_host(tmp_path, capsys):
    target = make_target(tmp_path, hosts=[{'id': 'a', 'ssh': 'a-alias'},
                                          {'id': 'b', 'ssh': 'b-alias'}])
    good = fake()

    def transport(host, script):
        if host['id'] == 'b':
            raise OSError('ssh exited 255')
        return good(host, script)
    assert collect.collect(target, transport=transport) == 4
    run = run_dir(target)
    hosts = {h['id']: h for h in load(run / 'run.json')['hosts']}
    assert hosts['a']['reachable'] is True and hosts['b']['reachable'] is False
    assert hosts['b']['privilege'] is None
    assert (run / 'bundle' / 'a.txt.gz').exists()
    assert not (run / 'bundle' / 'b.txt.gz').exists()
    cov = load(run / 'coverage.json')
    assert {r['status'] for r in cov['hosts']['b']['host'].values()} == {'error'}
    assert cov['hosts']['a']['host']['t.ok']['status'] == 'ok'
    assert 'unreachable' in capsys.readouterr().out


def cut_in_t_ok(host, raw):
    head, body = plain(raw)
    at = body.index(b'\tone\n') + 3
    return head + b'\n' + body[:at]


def test_cut_stream_keeps_partial_bundle(tmp_path, capsys):
    target = make_target(tmp_path)
    assert collect.collect(target, transport=fake(mangle=cut_in_t_ok)) == 4
    run = run_dir(target)
    got = {s.probe: s for s in bundle.read_run(run)['web']}
    assert (got['t.fail'].status, got['t.needs'].status) == ('error', 'missing')
    assert got['t.fail'].rc == 3
    assert (got['t.ok'].status, got['t.ok'].rc) == ('error', None)
    cov = load(run / 'coverage.json')['hosts']['web']['host']
    assert cov['t.root'] == {'status': 'error', 'reason': '-', 'rc': None, 'ms': None,
                             'bytes': 0}
    assert load(run / 'run.json')['hosts'][0]['reachable'] is True
    assert 'cut' in capsys.readouterr().out


def test_cut_inside_a_record_drops_only_that_piece(tmp_path):
    def mangle(host, raw):
        head, body = plain(raw)
        return head + b'\n' + body[:body.index(b'\tone\n') - 2]
    target = make_target(tmp_path)
    assert collect.collect(target, transport=fake(mangle=mangle)) == 4
    got = {s.probe: s for s in bundle.read_run(run_dir(target))['web']}
    assert got['t.needs'].status == 'missing'


def test_container_without_shell_shows_as_error(tmp_path):
    target = make_target(tmp_path)
    transport = fake(containers={'web': ['c1', 'c2']}, no_shell=['c2'])
    assert collect.collect(target, transport=transport) == 0
    cov = load(run_dir(target) / 'coverage.json')['hosts']['web']
    assert {r['status'] for r in cov['container:c2'].values()} == {'error'}
    assert sorted(cov['container:c2']) == ['t.container', 't.ok']
    assert cov['container:c1']['t.ok']['status'] == 'ok'


class Hanging:
    """A transport stream that sends a first part, then waits until it is closed."""

    def __init__(self, first):
        self.first, self.closed, self.sent = first, threading.Event(), False

    def __iter__(self):
        return self

    def __next__(self):
        if not self.sent:
            self.sent = True
            return self.first
        self.closed.wait(60)
        raise StopIteration

    def close(self):
        self.closed.set()


def test_deadline_kills_a_hanging_transport(tmp_path, monkeypatch):
    ok = [p for p in FAST if p.id == 't.ok']
    raw, _ = run_fake(stream.build_bootstrap(ok, nonce='0' * 16, path_prefix=str(FAKEBIN)))
    streams = {}

    def transport(host, script):
        nonce = script.split('im_n=')[1][:16].encode()
        head, body = plain(raw)
        body = body.replace(b'0' * 16, nonce)
        streams['it'] = Hanging(head + b'\n' + body[:body.index(b'\tone\n') + 5])
        return streams['it']
    monkeypatch.setattr(collect, 'host_deadline', lambda probes: 1.0)
    monkeypatch.setattr(collect, 'available_probes', lambda: ok)
    target = make_target(tmp_path)
    start = time.monotonic()
    assert collect.collect(target, transport=transport) == 4
    assert time.monotonic() - start < 10
    assert streams['it'].closed.is_set()
    (sec,) = bundle.read_run(run_dir(target))['web']
    assert (sec.probe, sec.status, sec.text) == ('t.ok', 'error', b'one')


def test_host_deadline():
    light = [dataclasses.replace(FAST[0], timeout=10)] * 3
    assert collect.host_deadline(light) == 90
    assert collect.host_deadline([dataclasses.replace(FAST[0], timeout=900)] * 3) == 1800


def test_quarantine_on_hit(tmp_path, capsys):
    def mangle(host, raw):
        head, body = plain(raw)
        at = body.index(b'\tone\n')
        line = f'S0.\tpassword={LEAK}\n'.encode()
        return head + b'\n' + body[:at - 3] + line + body[at - 3:]
    target = make_target(tmp_path)
    assert collect.collect(target, transport=fake(mangle=mangle)) == 3
    run = run_dir(target)
    assert (run / 'QUARANTINED').exists()
    assert load(run / 'run.json')['quarantined'] is True
    out = capsys.readouterr()
    for text in (out.out, out.err, (run / 'QUARANTINED').read_text(encoding='utf-8'),
                 (run / 'run.json').read_text(encoding='utf-8'),
                 (run / 'coverage.json').read_text(encoding='utf-8')):
        assert LEAK not in text
    assert 't.ok host line 1' in (run / 'QUARANTINED').read_text(encoding='utf-8')
    assert 't.ok' in out.out
    with pytest.raises(bundle.Quarantined):
        bundle.read_run(run)
    assert LEAK.encode() in gzip.decompress((run / 'bundle' / 'web.txt.gz').read_bytes())


def test_supplied_file_is_recorded(tmp_path):
    (tmp_path / 'notes.txt').write_bytes(b'rack 4, row 2\n')
    target = make_target(tmp_path, supplied=[{'id': 'notes', 'file': 'notes.txt'},
                                             {'id': 'said', 'statement': 'no backups'}])
    assert collect.collect(target, transport=fake()) == 0
    assert load(run_dir(target) / 'run.json')['supplied'] == [
        {'id': 'notes', 'sha256': hashlib.sha256(b'rack 4, row 2\n').hexdigest(),
         'bytes': 14}]


def test_missing_supplied_file_is_refused(tmp_path, capsys):
    target = make_target(tmp_path, supplied=[{'id': 'notes', 'file': 'gone.txt'}])
    assert collect.collect(target, transport=fake()) == 2
    assert 'supplied' in capsys.readouterr().err and not (target / 'runs').exists()


def test_bad_target_is_refused(tmp_path, capsys):
    assert collect.collect(tmp_path, transport=fake()) == 2
    (tmp_path / 'target.json').write_text('{"schema": 2}', encoding='utf-8')
    assert collect.collect(tmp_path, transport=fake()) == 2
    assert 'schema' in capsys.readouterr().err


def test_overhead_budget(tmp_path, monkeypatch):
    ok = [p for p in FAST if p.id == 't.ok'][0]
    many = [dataclasses.replace(ok, id=f't.ok_{i:03d}') for i in range(150)]
    monkeypatch.setattr(collect, 'available_probes', lambda: many)
    target = make_target(tmp_path)
    start = time.monotonic()
    code = collect.collect(target, transport=fake(containers={'web': ['c1', 'c2', 'c3']}))
    assert code == 0
    assert time.monotonic() - start < 10
    assert load(run_dir(target) / 'coverage.json')['summary']['ok'] == 600


def test_ssh_command_line():
    assert collect.transport_command({'id': 'web', 'ssh': 'web-alias'}) == [
        'ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'LogLevel=ERROR',
        '-o', 'ServerAliveInterval=15', '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no',
        '-o', 'ClearAllForwardings=yes', '-o', 'PermitLocalCommand=no', 'web-alias', 'sh', '-s']


class FakePopen:
    """Records argv and stdin; stdout and the exit code are set by the test."""
    made = []

    def __init__(self, argv, *, out=b'', code=0, **kwargs):
        self.argv, self.kwargs, self.code = argv, kwargs, code
        self.stdin, self.stdout = io.BytesIO(), io.BytesIO(out)
        self.stdin.close = lambda: None
        self.returncode, self.killed = None, False
        FakePopen.made.append(self)

    def wait(self, timeout=None):
        self.returncode = self.code
        return self.code

    def kill(self):
        self.killed = True


def test_local_host_uses_sh(monkeypatch):
    assert collect.transport_command({'id': 'me', 'local': True}) == ['sh', '-s']
    FakePopen.made.clear()
    monkeypatch.setattr(collect.subprocess, 'Popen',
                        lambda argv, **kw: FakePopen(argv, out=b'IM1 plain root\n', **kw))
    got = b''.join(collect.default_transport({'id': 'me', 'local': True}, 'echo hi\n'))
    assert got == b'IM1 plain root\n'
    (proc,) = FakePopen.made
    assert proc.argv == ['sh', '-s'] and proc.stdin.getvalue() == b'echo hi\n'


def test_ssh_failure_is_unreachable(monkeypatch):
    monkeypatch.setattr(collect.subprocess, 'Popen',
                        lambda argv, **kw: FakePopen(argv, code=255, **kw))
    with pytest.raises(OSError):
        list(collect.default_transport({'id': 'web', 'ssh': 'web-alias'}, 'true\n'))


def test_cli(tmp_path, capsys):
    target = make_target(tmp_path)
    assert collect.main([str(target), '--dry-run', '--profile', 'deep']) == 0
    assert 'im_run t.heavy' in capsys.readouterr().out
    assert collect.main([str(target), '--profile', 'huge']) == 2
    assert collect.main([str(target), '--dry-run', '--only', 't.ok', '--host', 'web',
                         '--no-outside']) == 0


def test_process_reads_stdout_and_feeds_stdin():
    got = b''.join(collect._Process(['cat'], 'IM1 plain root\nS0.\tx\n'))
    assert got == b'IM1 plain root\nS0.\tx\n'
    with pytest.raises(OSError):
        list(collect._Process(['sh', '-c', 'exit 255'], ''))
    assert list(collect._Process(['sh', '-c', 'exit 3'], '')) == []


def _alive(pid):
    """True while `pid` runs; a zombie waiting for its reaper counts as gone."""
    try:
        with open(f'/proc/{pid}/stat', encoding='utf-8') as src:
            return src.read().rsplit(')', 1)[1].split()[0] != 'Z'
    except (FileNotFoundError, ProcessLookupError):
        return False


def test_deadline_kills_the_whole_process_group():
    start = time.monotonic()

    def transport(host, script):
        return collect._Process(
            ['sh', '-c', 'echo IM1 plain root; sleep 30 & echo "$!"; wait'], script)
    raw, state = collect._receive(transport, {'id': 'web'}, '', 1.0)
    took = time.monotonic() - start
    head, child = raw.split(b'\n')[:2]
    assert (head, state) == (b'IM1 plain root', 'cut')
    assert 1.0 <= took < 3.5
    deadline = time.monotonic() + 2
    while _alive(int(child)) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _alive(int(child))


def _reason(run):
    return load(run / 'run.json')['quarantine_reason']


@pytest.mark.parametrize('error', [subprocess.TimeoutExpired(['gitleaks'], 600),
                                   RuntimeError('mask: perl failed'), OSError('disk full')])
def test_a_failing_second_check_quarantines(tmp_path, monkeypatch, capsys, error):
    def broken(*args, **kwargs):
        raise error
    monkeypatch.setattr(scan, 'scan_bundle', broken)
    target = make_target(tmp_path)
    assert collect.collect(target, transport=fake()) == 3
    run = run_dir(target)
    assert load(run / 'run.json')['quarantined'] is True
    assert _reason(run) == f'error: {type(error).__name__}'
    assert 'perl failed' not in (run / 'QUARANTINED').read_text(encoding='utf-8')
    with pytest.raises(bundle.Quarantined):
        bundle.read_run(run)
    assert 'QUARANTINED' in capsys.readouterr().out


def test_a_failing_host_worker_quarantines(tmp_path):
    def transport(host, script):
        raise RuntimeError('worker bug')
    target = make_target(tmp_path)
    assert collect.collect(target, transport=transport) == 3
    run = run_dir(target)
    assert _reason(run) == 'error: RuntimeError'
    with pytest.raises(bundle.Quarantined):
        bundle.read_run(run)


def test_the_run_is_refused_until_the_scan_is_clean(tmp_path):
    seen = []
    good = fake()

    def transport(host, script):
        seen.append((run_dir(target) / 'QUARANTINED').exists())
        return good(host, script)
    target = make_target(tmp_path)
    assert collect.collect(target, transport=transport) == 0
    assert seen == [True]
    run = run_dir(target)
    assert not (run / 'QUARANTINED').exists() and _reason(run) is None
    assert sorted(bundle.read_run(run)) == ['web']


def test_a_line_between_sections_is_scanned(tmp_path):
    def mangle(host, raw):
        head, body = plain(raw)
        at = body.index(b' end t.fail ')
        at = body.index(b'\n', at) + 1
        return head + b'\n' + body[:at] + f'S0.\tpassword={LEAK}\n'.encode() + body[at:]
    target = make_target(tmp_path)
    assert collect.collect(target, transport=fake(mangle=mangle)) == 3
    run = run_dir(target)
    text = (run / 'QUARANTINED').read_text(encoding='utf-8')
    assert 'web: - host line ' in text and LEAK not in text
    assert _reason(run) == 'hits'


@pytest.mark.parametrize('script', ['collect.py', 'target.py', 'build.py', 'probelint.py'])
def test_entry_points_run_under_isolated_mode(tmp_path, script):
    # python3 -I drops the script folder from sys.path; each entry point must add it back.
    proc = subprocess.run(['python3', '-I', str(collect.HERE / script), '--help'],
                          cwd=tmp_path, capture_output=True, timeout=30, check=False)
    assert proc.returncode == 0, proc.stderr.decode(errors='replace')[-500:]


def test_collect_writes_outside_json(tmp_path, outside_calls, capsys):
    hosts = [{'id': 'web', 'ssh': 'web-alias', 'names': ['www.demo.test']},
             {'id': 'cdn', 'names': ['cdn.demo.test']}]
    folders = [tmp_path / name for name in ('all', 'one', 'none')]
    for folder in folders:
        folder.mkdir()
        make_target(folder, hosts=hosts)
    assert collect.collect(folders[0], transport=fake()) == 0
    path = run_dir(folders[0]) / 'net' / 'outside.json'
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert load(path) == {**OUTSIDE, 'inside_ports': {}}
    assert [h['id'] for h in outside_calls['docs'][0]['hosts']] == ['web', 'cdn']
    assert 'outside: 1 names probed, 1 not probed' in capsys.readouterr().out
    assert collect.collect(folders[1], host='web', transport=fake()) == 0
    assert [h['id'] for h in outside_calls['docs'][1]['hosts']] == ['web']
    assert collect.collect(folders[2], outside=False, transport=fake()) == 0
    assert collect.collect(folders[2], dry_run=True, transport=fake()) == 0
    assert len(outside_calls['docs']) == 2
    assert not (run_dir(folders[2]) / 'net' / 'outside.json').exists()


@pytest.mark.parametrize('sig, code', [(signal.SIGINT, 130), (signal.SIGTERM, 143)])
def test_a_signal_stops_every_host_session(tmp_path, sig, code):
    made = []

    def transport(host, script):  # a session that would run for a minute
        made.append(collect._Process(['sh', '-c', 'sleep 60 & sleep 60; wait'], script))
        return made[-1]
    target = make_target(tmp_path, hosts=[{'id': 'a', 'ssh': 'a-alias'},
                                          {'id': 'b', 'ssh': 'b-alias'}])
    before = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))
    timer = threading.Timer(1.0, os.kill, (os.getpid(), sig))
    timer.start()
    start = time.monotonic()
    try:
        got = collect.collect(target, transport=transport)
    finally:
        timer.cancel()
    assert got == code and time.monotonic() - start < 5
    assert len(made) == 2
    for proc in made:
        assert proc.proc.poll() is not None
        with pytest.raises(ProcessLookupError):
            os.killpg(proc.proc.pid, 0)  # no child of the session is left
    run = run_dir(target)
    meta = load(run / 'run.json')
    assert meta['quarantined'] is True and meta['quarantine_reason'] == 'interrupted'
    assert (run / 'QUARANTINED').read_text().startswith('interrupted')
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == before


def test_ssh_forwards_nothing():
    argv = collect.transport_command({'id': 'web', 'ssh': 'web-alias'})
    opts = {argv[i + 1] for i, word in enumerate(argv) if word == '-o'}
    assert {'ForwardAgent=no', 'ForwardX11=no', 'ClearAllForwardings=yes',
            'PermitLocalCommand=no', 'BatchMode=yes'} <= opts
    assert argv[-3:] == ['web-alias', 'sh', '-s']


def test_outside_probes_run_while_hosts_are_collected(tmp_path, monkeypatch):
    started = threading.Event()

    def probe(doc, **kwargs):
        started.set()
        time.sleep(1.0)
        return json.loads(json.dumps(OUTSIDE))
    monkeypatch.setattr(outside, 'probe_target', probe)
    inner = fake()

    def transport(host, script):
        assert started.wait(5), 'the outside probes had not started'
        time.sleep(1.0)
        yield from inner(host, script)
    target = make_target(tmp_path, hosts=[{'id': 'web', 'ssh': 'web-alias',
                                           'names': ['www.demo.test']}])
    start = time.monotonic()
    assert collect.collect(target, transport=transport) == 0
    assert time.monotonic() - start < 1.9
    assert load(run_dir(target) / 'net' / 'outside.json') == {**OUTSIDE, 'inside_ports': {}}


def test_only_skips_the_outside_probes(tmp_path, outside_calls, capsys):
    target = make_target(tmp_path, hosts=[{'id': 'web', 'ssh': 'web-alias',
                                           'names': ['www.demo.test']}])
    assert collect.collect(target, only='t.ok', transport=fake()) == 0
    assert outside_calls['docs'] == []
    assert not (run_dir(target) / 'net' / 'outside.json').exists()
    assert 'outside:' not in capsys.readouterr().out
    assert collect.main(['--help']) == 0
    assert 'skips the outside probes' in ' '.join(capsys.readouterr().out.split())


def test_a_failing_outside_probe_does_not_quarantine(tmp_path, monkeypatch):
    def broken(doc, **kwargs):
        raise ValueError('Port could not be cast to integer value')
    monkeypatch.setattr(outside, 'probe_target', broken)
    target = make_target(tmp_path)
    assert collect.collect(target, transport=fake()) == 0
    run = run_dir(target)
    assert not (run / 'QUARANTINED').exists()
    assert load(run / 'net' / 'outside.json')['error'] == 'ValueError'
    assert sorted(bundle.read_run(run)) == ['web']


def test_outside_json_written_when_host_collection_raises(tmp_path, monkeypatch, capsys):
    def broken(*args):
        raise RuntimeError('host stream failed')
    monkeypatch.setattr(collect, '_collect_host', broken)
    target = make_target(tmp_path, hosts=[{'id': 'web', 'ssh': 'web-alias',
                                           'names': ['www.demo.test']}])
    assert collect.collect(target, transport=fake()) == collect.EXIT_QUARANTINED
    run = run_dir(target)
    assert load(run / 'net' / 'outside.json') == OUTSIDE
    assert load(run / 'run.json')['quarantine_reason'] == 'error: RuntimeError'
    assert 'host stream failed' not in capsys.readouterr().out


def test_outside_json_passes_the_second_check(tmp_path, outside_calls, capsys):
    outside_calls['reply'] = {**OUTSIDE, 'names': {'www.demo.test': {'dns': {'records': {
        'TXT': {'resolver': [f'www.demo.test TXT "password={LEAK}"'], 'nameserver': [],
                'agree': False}}}}}}
    target = make_target(tmp_path)
    assert collect.collect(target, transport=fake()) == 3
    run = run_dir(target)
    text = (run / 'QUARANTINED').read_text(encoding='utf-8')
    assert 'outside: outside net line ' in text and LEAK not in text
    assert load(run / 'run.json')['quarantined'] is True
    assert LEAK not in capsys.readouterr().out
    with pytest.raises(bundle.Quarantined):
        bundle.read_run(run)


def _ss(*binds):
    """A `base.listeners` ss part; each bind is `(proto, address:port)`."""
    rows = [f'{p} {"LISTEN" if p == "tcp" else "UNCONN"} 0 128 {b} 0.0.0.0:* '
            'users:(("app",pid=1,fd=3))' for p, b in binds]
    return '## ss\n' + '\n'.join(rows) + '\n'


MQ_PS = '{"Names":"mq","Image":"rabbitmq:3","State":"running"}\n'
MQ_INSPECT = ('{"Name":"/mq","Image":"sha256:aa","State":{"Running":true},"HostConfig":{},'
              '"NetworkSettings":{"Ports":{"5672/tcp":[{"HostIp":"192.0.2.10",'
              '"HostPort":"5672"}],"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}]}}}\n')


def _connects(calls, answer='open'):
    def state(address, port, timeout):
        assert 0 < timeout <= outside.CONNECT_TIMEOUT
        calls.append((address, port))
        return answer
    return state


def _hosts_doc(*hosts):
    return {'schema': 1, 'id': 'demo', 'hosts': list(hosts)}


def test_inside_ports_probe_only_listed_addresses():
    doc = _hosts_doc({'id': 'web', 'ssh': 'w', 'addresses': ['192.0.2.10']},
                     {'id': 'db', 'ssh': 'd', 'addresses': ['198.51.100.20']})
    results = [{'id': 'web', 'reachable': True, 'sections': [
        section('base.listeners', _ss(('tcp', '0.0.0.0:8443'))),
        section('docker.containers', MQ_PS), section('docker.inspect', MQ_INSPECT)]},
               {'id': 'db', 'reachable': False, 'sections': []}]
    calls = []
    got = inside_ports.probe(doc, results, OUTSIDE, state=_connects(calls))
    assert sorted(calls) == [('192.0.2.10', 5672), ('192.0.2.10', 8443)]
    assert got == {'192.0.2.10': {'tcp/5672': 'open', 'tcp/8443': 'open'}}


def test_inside_ports_skip_loopback_and_already_tested():
    doc = _hosts_doc({'id': 'web', 'ssh': 'w',
                      'addresses': ['192.0.2.10', '2001:0db8:0:0::10', '127.0.0.1']})
    listeners = _ss(('tcp', '127.0.0.1:3306'), ('tcp', '[::1]:631'), ('tcp', '0.0.0.0:22'),
                    ('tcp', '0.0.0.0:443'), ('tcp', '198.51.100.99:8080'),
                    ('udp', '0.0.0.0:1194'), ('tcp', '[::]:9090'), ('tcp', '*:9100'))
    results = [{'id': 'web', 'reachable': True, 'sections': [
        section('base.listeners', listeners),
        section('base.listeners', _ss(('tcp', '0.0.0.0:7000')), target='container:c1')]}]
    tested = {**OUTSIDE, 'names': {'www.demo.test': {'ports': {
        '192.0.2.10': {'22': 'open', '443': 'open'}}}}}
    calls = []
    got = inside_ports.probe(doc, results, tested, state=_connects(calls, 'closed'))
    assert sorted(calls) == [('192.0.2.10', 9090), ('192.0.2.10', 9100),
                             ('2001:db8::10', 9090), ('2001:db8::10', 9100)]
    assert got == {'192.0.2.10': {'tcp/9090': 'closed', 'tcp/9100': 'closed',
                                  'udp/1194': 'not tested'},
                   '2001:db8::10': {'tcp/9090': 'closed', 'tcp/9100': 'closed'}}


def test_inside_ports_past_the_deadline_are_not_tested():
    doc = _hosts_doc({'id': 'web', 'ssh': 'w', 'addresses': ['192.0.2.10']})
    results = [{'id': 'web', 'reachable': True, 'sections': [
        section('base.listeners', _ss(('tcp', '0.0.0.0:8443')))]}]
    calls = []
    got = inside_ports.probe(doc, results, OUTSIDE, state=_connects(calls), deadline=0)
    assert calls == [] and got == {'192.0.2.10': {'tcp/8443': 'not tested'}}


def test_inside_ports_off_with_only_and_no_outside(tmp_path, monkeypatch):
    seen = []

    def spy(doc, results, out, **kwargs):
        seen.append(([r['id'] for r in results], out['names']))
        return {'192.0.2.10': {'tcp/8443': 'open'}}
    monkeypatch.setattr(inside_ports, 'probe', spy)
    folders = [tmp_path / name for name in ('only', 'off', 'on')]
    for folder in folders:
        folder.mkdir()
        make_target(folder, hosts=[{'id': 'web', 'ssh': 'w', 'addresses': ['192.0.2.10']}])
    assert collect.collect(folders[0], only='t.ok', transport=fake()) == 0
    assert collect.collect(folders[1], outside=False, transport=fake()) == 0
    assert seen == []
    assert collect.collect(folders[2], transport=fake()) == 0
    assert seen == [(['web'], OUTSIDE['names'])]
    written = load(run_dir(folders[2]) / 'net' / 'outside.json')
    assert written['inside_ports'] == {'192.0.2.10': {'tcp/8443': 'open'}}


def test_a_failing_inside_port_pass_does_not_fail_the_run(tmp_path, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError('pass failed')
    monkeypatch.setattr(inside_ports, 'probe', broken)
    target = make_target(tmp_path)
    assert collect.collect(target, transport=fake()) == 0
    written = load(run_dir(target) / 'net' / 'outside.json')
    assert (written['inside_ports'], written['inside_ports_error']) == ({}, 'RuntimeError')
