"""Tests for the stream bootstrap: run on the fake target under dash and bash."""
import dataclasses
import gzip
import os
import hashlib
import re
import shutil
import subprocess

import pytest

import bundle
import mask
import probelint
import probes
import stream
from conftest import FAKEBIN, HERE, check_fake_path, fake_env, new_sandbox, run_fake

FIX = HERE / 'fixtures' / 'probes'
ALLOWED = probes.read_allowed(probes.DEFAULT_ALLOWED) | probes.read_allowed(FIX / 'allowed.txt')
HASHES = probes.read_sidecars(FIX / 'sidecars.sha256')
ALL = probes.load_probes([FIX], ALLOWED, HASHES)
QUICK = probes.select(ALL, profile='quick', only=None)
DEEP = probes.select(ALL, profile='deep', only=None)
NONCE = '0123456789abcdef'
SHELLS = ['dash', 'bash']
WRITE_FLAGS = re.compile(r'O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND')


def make_probe(pid, body, *, lint=True, **fields):
    """A Probe built in memory; its body passes the lint unless `lint` is False."""
    values = dict(id=pid, about='test', scope='host', root='no', cost='light', timeout=10,
                  mask='full', needs=(), limit=256, sidecar=None, body=body,
                  path=FIX / 't' / 'x.sh')
    values.update(fields)
    if lint:
        problems = probelint.check(body, ALLOWED, cost=values['cost'], limit=values['limit'],
                                   sidecar=values['sidecar'] is not None)
        assert problems == [], problems
    return probes.Probe(**values)


def build(probe_list, **kwargs):
    """A bootstrap for the fake target: its commands come first on PATH."""
    return stream.build_bootstrap(probe_list, path_prefix=str(FAKEBIN), **kwargs)


def collect(probe_list, *, shell='dash', exclude=(), blackout=(), max_streams=4, **fake):
    """Builds, runs and parses one bootstrap; returns (sections by key, streams, records)."""
    boot = build(probe_list, nonce=NONCE, exclude=list(exclude), blackout=list(blackout),
                 max_streams=max_streams)
    raw, _ = run_fake(boot, shell=shell, **fake)
    records = stream.records(raw)
    streams = stream.demux(records)
    sections = bundle.parse_streams(streams, NONCE)
    return {(s.target, s.probe): s for s in sections}, streams, records


def marker(verb, *fields):
    return ' '.join(('@@IM1', NONCE, verb) + fields).encode()


@pytest.mark.parametrize('shell', SHELLS)
def test_all_fixture_probes_report(shell):
    got, _, _ = collect(QUICK, shell=shell)
    want = {'t.ok': ('ok', 0, '-'), 't.fail': ('error', 3, '-'), 't.slow': ('timeout', 124, '-'),
            't.needs': ('missing', 127, '-'), 't.big': ('ok', 0, 'cut'),
            't.root': ('ok', 0, '-'), 't.secret': ('ok', 0, '-')}
    assert sorted(got) == sorted(('host', pid) for pid in want)
    for pid, (status, rc, reason) in want.items():
        sec = got['host', pid]
        assert (sec.status, sec.rc, sec.reason) == (status, rc, reason), pid
        assert sec.mask == 'full'
    assert got['host', 't.ok'].text == b'one\ntwo\n'
    assert got['host', 't.big'].text == (b'0123456789abcdef0123456789abcde\n' * 2048)
    assert len(got['host', 't.big'].text) == 65536
    assert got['host', 't.root'].text == b'0\n'
    assert 1000 <= got['host', 't.slow'].ms < 9000


@pytest.mark.parametrize('shell', SHELLS)
def test_secret_is_masked_on_the_target_side(shell):
    boot = build([p for p in QUICK if p.id == 't.secret'], nonce=NONCE)
    raw, _ = run_fake(boot, shell=shell)
    assert b'PLANTED_ONE_1x9' not in raw
    plain = b'\n'.join(stream.records(raw))
    assert b'PLANTED_ONE_1x9' not in plain
    assert re.search(rb'-pSECRET:[0-9a-f]{12}', plain)


@pytest.mark.parametrize('shell', SHELLS)
def test_long_line_survives_the_mux(shell):
    noisy = make_probe('t.noisy', "yes 'container noise line 0123' | head -c 600000",
                       scope='container', limit=1024)
    chosen = [p for p in QUICK if p.id == 't.secret'] + [noisy]
    got, streams, _ = collect(chosen, shell=shell, containers=['c1', 'c2', 'c3'])
    lines = got['host', 't.secret'].text.split(b'\n')
    assert lines[1] == b'x' * 1048576
    assert re.fullmatch(rb'mysql -uroot -pSECRET:[0-9a-f]{12}', lines[0])
    for name in ('c1', 'c2', 'c3'):
        assert got[f'container:{name}', 't.noisy'].text == (
            b'container noise line 0123\n' * 23077)[:600000]
    assert sorted(streams) == ['S0', 'S1', 'S2', 'S3']


@pytest.mark.parametrize('shell', SHELLS)
def test_marker_lookalike_and_binary_output(shell):
    octal = ''.join('\\%03o' % b for b in range(256))
    look = make_probe('t.look', "echo '@@IM1 0000 end x ok 0 0 -'\n"
                      f"echo '@@IM1 {NONCE} end t.look ok 0 0 - tail'\n"
                      f"printf 'x@@IM1 {NONCE} done S0'\n", scope='both')
    binary = make_probe('t.binary', f"printf '{octal}'", mask='named')
    chosen = [look, binary] + [p for p in QUICK if p.id == 't.ok']
    got, _, _ = collect(chosen, shell=shell, containers=['c1'])
    assert sorted(got) == sorted([('host', 't.look'), ('host', 't.binary'), ('host', 't.ok'),
                                  ('container:c1', 't.look'), ('container:c1', 't.ok')])
    for target in ('host', 'container:c1'):
        sec = got[target, 't.look']
        assert sec.status == 'ok'
        assert sec.text == (b'@@IM1 0000 end x ok 0 0 -\n'
                            + f'@@IM1 {NONCE} end t.look ok 0 0 - tail\n'.encode()
                            + f'x@@IM1 {NONCE} done S0'.encode())
    assert got['host', 't.binary'].text == bytes(range(256))
    assert got['host', 't.binary'].mask == 'named'
    assert got['host', 't.ok'].text == b'one\ntwo\n'


@pytest.mark.parametrize('shell', SHELLS)
def test_streams_do_not_interleave(shell):
    body = ("awk 'BEGIN { for (i = 1; i <= 200; i++) { s = sprintf(\"%03d\", i);"
            " while (length(s) < 3000) s = s \"-\" i; print s } }'")
    lines = make_probe('t.lines', body, scope='container', limit=1024)
    got, streams, _ = collect([lines], shell=shell, containers=['c1', 'c2', 'c3'])
    want = []
    for i in range(1, 201):
        s = '%03d' % i
        while len(s) < 3000:
            s += '-%d' % i
        want.append(s.encode())
    for name in ('c1', 'c2', 'c3'):
        assert got[f'container:{name}', 't.lines'].text == b'\n'.join(want) + b'\n'
    assert sorted(streams) == ['S0', 'S1', 'S2', 'S3']


@pytest.mark.parametrize('shell', SHELLS)
def test_same_secret_same_fingerprint_across_streams(shell):
    leak = make_probe('t.leak', "echo 'mysql -uroot -pPLANTED_TWO_2y8'", scope='both')
    got, _, records = collect([leak], shell=shell, containers=['c1', 'c2'])
    assert not any(b'PLANTED_TWO' in r for r in records)
    prints = set()
    for target in ('host', 'container:c1', 'container:c2'):
        found = re.findall(rb'-pSECRET:([0-9a-f]{12})', got[target, 't.leak'].text)
        assert len(found) == 1, target
        prints.update(found)
    assert len(prints) == 1


@pytest.mark.parametrize('shell', SHELLS)
def test_no_privilege(shell):
    got, _, _ = collect(QUICK, shell=shell, priv='none')
    root = got['host', 't.root']
    assert (root.status, root.reason, root.text) == ('skipped', 'priv', b'')
    assert got['host', 't.ok'].status == 'ok'
    assert got['host', 't.fail'].status == 'error'


@pytest.mark.parametrize('shell', SHELLS)
def test_sudo_is_used_when_available(shell):
    got, _, _ = collect([p for p in QUICK if p.id in ('t.root', 't.ok')], shell=shell,
                        priv='sudo')
    assert (got['host', 't.root'].status, got['host', 't.root'].text) == ('ok', b'0\n')
    assert got['host', 't.ok'].text == b'one\ntwo\n'


@pytest.mark.parametrize('shell', SHELLS)
def test_no_docker(shell):
    got, streams, _ = collect(QUICK, shell=shell, containers=['c1'], docker=False)
    assert list(streams) == ['S0']
    assert {target for target, _ in got} == {'host'}
    assert streams['S0'][0] == marker('stream', 'S0', 'host')
    assert streams['S0'][-1] == marker('done', 'S0')


@pytest.mark.parametrize('shell', SHELLS)
def test_container_without_shell(shell):
    chosen = [p for p in QUICK if p.scope != 'host']
    got, streams, _ = collect(chosen, shell=shell, containers=['c1', 'c2'], no_shell=['c2'])
    assert streams['S2'] == [marker('stream', 'S2', 'container:c2'), marker('done', 'S2')]
    assert got['container:c1', 't.container'].status == 'ok'
    ids = sorted(p.id for p in chosen)
    cov = bundle.coverage(list(got.values()), {'container:c1': ids, 'container:c2': ids})
    assert {cov['targets']['container:c2'][pid]['status'] for pid in ids} == {'error'}
    assert {cov['targets']['container:c2'][pid]['reason'] for pid in ids} == {'-'}
    assert cov['targets']['container:c1']['t.ok']['status'] == 'ok'


@pytest.mark.parametrize('shell', SHELLS)
def test_only_running_containers_are_probed(shell):
    chosen = [p for p in QUICK if p.scope != 'host']
    got, streams, _ = collect(chosen, shell=shell, containers=['c1'], stopped=['c2'])
    targets = {lines[0] for lines in streams.values()}
    assert marker('stream', 'S1', 'container:c1') in targets
    assert not any(b'container:c2' in t for t in targets)  # restarting: never exec'd
    assert got['container:c1', 't.container'].status == 'ok'


def _marks(records):
    """(index, verb, tag, probe) for each begin and end record, in wire order."""
    out = []
    for i, rec in enumerate(records):
        tag, _, data = rec.partition(b'\t')
        parts = data.split(b' ')
        if data.startswith(b'@@IM1 ' + NONCE.encode()) and parts[2] in (b'begin', b'end'):
            out.append((i, parts[2], tag[:-1], parts[3]))
    return out


@pytest.mark.parametrize('shell', SHELLS)
def test_heavy_runs_last_and_alone(shell):
    heavy_c = make_probe('t.heavyc', 'echo heavy in container', scope='container',
                         cost='heavy', timeout=300, limit=65536)
    chosen = [p for p in DEEP if p.id in ('t.ok', 't.heavy', 't.container')] + [heavy_c]
    got, _, records = collect(chosen, shell=shell, containers=['c1', 'c2'])
    assert got['host', 't.heavy'].text == b'heavy\n'
    assert got['container:c2', 't.heavyc'].text == b'heavy in container\n'
    marks = _marks(records)
    heavy = [m for m in marks if m[3] in (b't.heavy', b't.heavyc')]
    light = [m for m in marks if m[3] not in (b't.heavy', b't.heavyc')]
    assert len(heavy) == 6 and len(light) == 2 * 5
    assert min(m[0] for m in heavy) > max(m[0] for m in light)
    assert [(m[1], m[2]) for m in heavy] == [
        (b'begin', b'S0'), (b'end', b'S0'), (b'begin', b'S1'), (b'end', b'S1'),
        (b'begin', b'S2'), (b'end', b'S2')]


@pytest.mark.parametrize('shell', SHELLS)
def test_blackout_skips_heavy(shell):
    chosen = [p for p in DEEP if p.id in ('t.ok', 't.heavy')]
    got, _, _ = collect(chosen, shell=shell, blackout=['00:00-23:59', '23:59-00:00'])
    heavy = got['host', 't.heavy']
    assert (heavy.status, heavy.reason, heavy.rc, heavy.text) == ('skipped', 'blackout', 0, b'')
    assert got['host', 't.ok'].status == 'ok'
    got, _, _ = collect(chosen, shell=shell, blackout=[])
    assert got['host', 't.heavy'].status == 'ok'


@pytest.mark.parametrize('shell', SHELLS)
@pytest.mark.parametrize('priv', ['root', 'sudo'])
def test_excluded_paths_reach_the_probe(shell, priv):
    body = ('echo "$IM_PRUNE"\necho "$IM_EXCLUDE"\n'
            'if im_skip /home/um; then echo a; fi\n'
            'if im_skip /home/um/x/y; then echo b; fi\n'
            'if im_skip /home/umx; then echo c; fi\n'
            'if im_skip /srv/a.b; then echo d; fi\n'
            'if im_skip /srv; then echo e; fi')
    probe = make_probe('t.excl', body, root='prefer')
    got, _, _ = collect([probe], shell=shell, priv=priv, exclude=['/home/um', '/srv/a.b'])
    assert got['host', 't.excl'].text == (
        b'-path /home/um -prune -o -path /srv/a.b -prune -o\n/home/um\n/srv/a.b\na\nb\nd\n')
    got, _, _ = collect([probe], shell=shell, priv=priv)
    assert got['host', 't.excl'].text == b'\n\n'


def test_prune_fragment_works_in_find(tmp_path):
    for sub in ('keep', 'skip/deep'):
        (tmp_path / sub).mkdir(parents=True)
        (tmp_path / sub / 'f').write_text('x', encoding='utf-8')
    skip = str(tmp_path / 'skip')
    frag = stream.prune_fragment([skip])
    proc = subprocess.run(['dash', '-c', 'find "$1" $2 -type f -print', 'sh', str(tmp_path),
                           frag], capture_output=True, text=True, timeout=30, check=True)
    assert proc.stdout.split() == [str(tmp_path / 'keep' / 'f')]


@pytest.mark.parametrize('shell', SHELLS)
def test_probe_runs_in_root_with_no_stdin_and_no_temp_folder(shell):
    body = ('pwd\numask\necho "$TMPDIR $TMP $TEMP"\ncat\necho end\n'
            'ps -o comm= -p $$\nif [ -n "$IM_SALT" ]; then echo salt; fi')
    probe = make_probe('t.where', body, lint=False, root='prefer')
    for priv in ('root', 'sudo'):
        got, _, _ = collect([probe], shell=shell, priv=priv)
        assert got['host', 't.where'].text == (
            b'/\n0077\n/nonexistent-infra-map /nonexistent-infra-map /nonexistent-infra-map\n'
            b'end\ndash\n')


SIDECAR = b"print \"sidecar ran\\n\";\nprint \"arg $ARGV[0]\\n\";\nprint \"it's here\\n\";\n"


def _sidecar_probe(tmp_path, data=SIDECAR, arg='$IM_EXCLUDE'):
    """Loads t.side, whose sidecar holds `data`, listed with its hash."""
    pack = tmp_path / 't'
    pack.mkdir()
    (pack / 'side.pl').write_bytes(data)
    (pack / 'side.sh').write_text(
        '# id: t.side\n# about: Runs its sidecar.\n# scope: both\n# sidecar: side.pl\n\n'
        f'perl "$IM_SIDECAR" "{arg}"\necho "$IM_SIDECAR"\n', encoding='utf-8')
    digest = hashlib.sha256((pack / 'side.pl').read_bytes()).hexdigest()
    return probes.load_files([pack / 'side.sh'], ALLOWED,
                             {(pack / 'side.pl').resolve(): digest})


@pytest.mark.parametrize('shell', SHELLS)
@pytest.mark.parametrize('priv', ['root', 'sudo'])
def test_sidecar_reaches_perl_through_fd_3(tmp_path, shell, priv):
    side = _sidecar_probe(tmp_path)
    assert side[0].sidecar is not None
    got, _, _ = collect(side, shell=shell, priv=priv, exclude=['/srv/x'],
                        containers=['c1'])
    for target in ('host', 'container:c1'):
        assert got[target, 't.side'].text == (
            b"sidecar ran\narg /srv/x\nit's here\n/dev/fd/3\n"), target


@pytest.mark.parametrize('priv', ['root', 'sudo'])
def test_db_credential_files_reach_the_sidecar(tmp_path, priv):
    side = _sidecar_probe(tmp_path, arg='$IM_DB_FILES')
    files = 'mysql\tmy-cnf\t/data/a.cnf\nredis\tcompose\t/srv/compose.yml'
    boot = build(side, nonce=NONCE, db_files=files)
    raw, _ = run_fake(boot, shell='dash', priv=priv, containers=['c1'])
    got = {(s.target, s.probe): s for s in bundle.parse_streams(
        stream.demux(stream.records(raw)), NONCE)}
    for where in ('host', 'container:c1'):
        assert got[where, 't.side'].text == (
            f"sidecar ran\narg {files}\nit's here\n/dev/fd/3\n".encode()), where
    for bad in ('mysql\tmy-cnf\t/a|b', '-x', 'a\n+b'):
        with pytest.raises(ValueError):
            build(side, nonce=NONCE, db_files=bad)


@pytest.mark.parametrize('shell', SHELLS)
def test_nothing_is_written(shell, tmp_path):
    chosen = QUICK + _sidecar_probe(tmp_path)
    boot = build(chosen, nonce=NONCE, exclude=['/srv/x'])
    for priv in ('root', 'sudo', 'none'):
        _, sandbox = run_fake(boot, shell=shell, priv=priv, containers=['c1', 'c2'],
                              no_shell=['c2'])
        assert sorted(p.name for p in sandbox.rglob('*')) == ['home', 'tmp']


def test_bootstrap_has_no_heredoc(tmp_path):
    boot = stream.build_bootstrap(DEEP + _sidecar_probe(tmp_path), nonce=NONCE,
                                  exclude=['/srv/x'], blackout=['01:00-02:00'])
    assert '<<' not in boot
    assert '<<' in mask.mask_source()


@pytest.mark.parametrize('shell', SHELLS)
def test_bootstrap_passes_shell_syntax_check(shell, tmp_path):
    boot = stream.build_bootstrap(DEEP + _sidecar_probe(tmp_path), nonce=NONCE,
                                  exclude=['/srv/x'], blackout=['01:00-02:00'])
    proc = subprocess.run([shell, '-n'], input=boot.encode(), capture_output=True,
                          timeout=60, check=False)
    assert (proc.returncode, proc.stderr) == (0, b'')
    heavy_c = make_probe('t.heavyc', 'echo h', scope='container', cost='heavy', timeout=300,
                         limit=65536)
    for light, heavy in (([], []), (DEEP, []), ([], [heavy_c]), (DEEP, [heavy_c])):
        inner = stream._container_script(light, heavy, ['/srv/x'], NONCE)
        proc = subprocess.run([shell, '-n'], input=inner.encode(), capture_output=True,
                              timeout=60, check=False)
        assert (proc.returncode, proc.stderr) == (0, b''), (len(light), len(heavy))


def _target_path(script, login_path):
    """The PATH each `PATH=` line of a script sets, evaluated by dash from a login PATH."""
    lines = [line.strip() for line in script.splitlines() if line.strip().startswith('PATH=')]
    assert lines
    found = set()
    for line in lines:
        proc = subprocess.run(['dash', '-c', line + '\nprintf %s "$PATH"'], capture_output=True,
                              text=True, env={'PATH': login_path}, timeout=30, check=True)
        found.add(proc.stdout)
    return found


def test_standard_folders_come_before_the_login_path():
    login = '/home/u/bin:/usr/bin:/opt/x'
    for script in (stream.build_bootstrap(QUICK, nonce=NONCE),
                   stream._container_script(QUICK, [], [], NONCE)):
        assert _target_path(script, login) == {f'{stream.SYSTEM_PATH}:{login}'}
    boot = stream.build_bootstrap(QUICK, nonce=NONCE, path_prefix='/fake/bin')
    assert _target_path(boot, login) == {f'/fake/bin:{stream.SYSTEM_PATH}:{login}'}
    for bad in ('', 'rel/bin', '/a:b', "/a'b", '/a\nb', '/a b'):
        with pytest.raises(ValueError):
            stream.build_bootstrap(QUICK, nonce=NONCE, path_prefix=bad)


@pytest.mark.parametrize('text', ['', 'a', "it's", "''", 'a<<b', '<<<', "x'<<'y", '\n\t $`"\\',
                                  'é ü', '%s %d'])
def test_shq_is_one_word(text):
    proc = subprocess.run(['dash', '-c', 'printf %s ' + stream.shq(text) + '; printf "|%s" $#',
                           'sh'], capture_output=True, timeout=30, check=True)
    assert proc.stdout == text.encode() + b'|0'
    assert '<<' not in stream.shq(text)


def test_shq_refuses_nul():
    with pytest.raises(ValueError):
        stream.shq('a\0b')


@pytest.mark.parametrize('kwargs', [
    {'exclude': ['/a b']}, {'exclude': ['/a|b']}, {'exclude': ['-a']}, {'exclude': ['/a*']},
    {'exclude': ['relative']}, {'exclude': ['/a/../b']}, {'exclude': ['/a/']},
    {'blackout': ['24:00-01:00']}, {'blackout': ['1:00-2:00']}, {'max_streams': 0},
    {'nonce': 'XYZ'},
])
def test_builder_refuses_unsafe_values(kwargs):
    args = {'nonce': NONCE, **kwargs}
    with pytest.raises(ValueError):
        stream.build_bootstrap(QUICK, **args)


@pytest.mark.parametrize('data', [b'print 1;\0\n', b'print "\xff";\n', b'\xef\xbb'])
def test_builder_refuses_unsafe_sidecar_bytes(tmp_path, data):
    side = _sidecar_probe(tmp_path, data)[0]
    assert side.sidecar_data == data
    with pytest.raises(ValueError):
        stream.build_bootstrap([side], nonce=NONCE)


def test_builder_needs_the_hashed_sidecar_bytes(tmp_path):
    side = _sidecar_probe(tmp_path)[0]
    with pytest.raises(ValueError):
        stream.build_bootstrap([dataclasses.replace(side, sidecar_data=None)], nonce=NONCE)


def test_sidecar_is_embedded_from_the_hashed_read(tmp_path):
    side = _sidecar_probe(tmp_path)[0]
    (tmp_path / 't' / 'side.pl').write_bytes(b'print "edited after the hash\\n";\n')
    boot = stream.build_bootstrap([side], nonce=NONCE)
    assert 'edited after the hash' not in boot and 'sidecar ran' in boot


@pytest.mark.parametrize('shell', SHELLS)
def test_sidecar_with_cr_bytes_runs_as_hashed(tmp_path, shell):
    data = b'print "a\rb\\n";\r\nprint "c\\r\\n";\r\n'
    side = _sidecar_probe(tmp_path, data)
    got, _, _ = collect(side, shell=shell, containers=['c1'])
    for target in ('host', 'container:c1'):
        assert got[target, 't.side'].text == b'a\rb\nc\r\n/dev/fd/3\n', target


def test_demux_joins_pieces_and_refuses_unknown_tags():
    got = stream.demux([b'S0+\tab', b'S1.\tz', b'S0+\tcd', b'S0.\tef\n', b'S0.\t', b'S1.\ty'])
    assert got == {'S0': [b'abcdef', b''], 'S1': [b'z', b'y']}
    for bad in (b'X0.\tx', b'S0\tx', b'S0.x', b'S0?\tx', b'plain line', b'S01x.\t'):
        with pytest.raises(stream.StreamError):
            stream.demux([bad])


def test_records_reads_both_headers():
    body = b'S0.\ta\nS0.\tb\n'
    assert stream.records(b'IM1 plain\n' + body) == [b'S0.\ta', b'S0.\tb']
    assert stream.records(b'IM1 gzip\n' + gzip.compress(body)) == [b'S0.\ta', b'S0.\tb']
    with pytest.raises(stream.StreamError):
        stream.records(b'hello\n' + body)
    assert stream.records(b'IM1 plain sudo\n' + body) == [b'S0.\ta', b'S0.\tb']
    for bad in (b'IM1 plain admin\n', b'IM1 gzip root \n'):
        with pytest.raises(stream.StreamError):
            stream.records(bad + body)


def test_header_reads_compression_and_privilege():
    assert stream.header(b'IM1 gzip root\n\x1f\x8b') == (True, 'root')
    assert stream.header(b'IM1 plain none\nS0.\tx\n') == (False, 'none')
    assert stream.header(b'IM1 plain\n') == (False, None)
    for bad in (b'', b'IM1 gzip', b'IM1 zip root\n', b'IM1 gzip admin\n'):
        with pytest.raises(stream.StreamError):
            stream.header(bad)


@pytest.mark.parametrize('priv', ['root', 'sudo', 'none'])
def test_first_line_names_the_privilege(priv):
    raw, _ = run_fake(build([p for p in QUICK if p.id == 't.ok'], nonce=NONCE), priv=priv)
    assert stream.header(raw) == (True, priv)


@pytest.mark.skipif(shutil.which('strace') is None, reason='strace is not installed')
def test_filter_writes_whole_records(tmp_path):
    text = b'x' * 20000 + b'\n' + b'short\n' * 3000 + b'y' * 3899 + b'\n'
    out = tmp_path / 'trace'
    read, write = os.pipe()
    os.write(write, b's')
    os.close(write)
    env = {'PATH': '/usr/bin:/bin', 'IM_SALT_FD': str(read), 'IM_RULES': mask.rules_text(),
           'IM_NONCE': NONCE, 'IM_TAG': 'S12', 'IM_MODE': 'full'}
    try:
        proc = subprocess.run(['strace', '-qq', '-e', 'trace=write', '-s', '0', '-o', str(out),
                               'perl', '-e', mask.mask_source()], input=text, env=env,
                              pass_fds=(read,), capture_output=True, timeout=120, check=True)
    finally:
        os.close(read)
    sizes = [int(m) for m in re.findall(r'^write\(1, .*\) += (\d+)$', out.read_text(),
                                        re.M)]
    assert sizes and max(sizes) <= 4096
    assert sum(sizes) == len(proc.stdout)
    at = 0
    for size in sizes:
        chunk = proc.stdout[at:at + size]
        assert chunk.endswith(b'\n') and chunk.startswith(b'S12')
        at += size


def _strace(boot, sandbox, shell, trace, extra=()):
    check_fake_path(boot)
    out = sandbox / 'trace'
    env = fake_env(sandbox, priv='sudo', containers=['c1', 'c2'], no_shell=['c2'])
    proc = subprocess.run(['strace', '-f', '-qq', '-o', str(out), '-e', f'trace={trace}',
                           *extra, shell, '-s'], input=boot.encode(), env=env,
                          cwd=sandbox / 'home', capture_output=True, timeout=240,
                          check=False)
    assert proc.returncode == 0, proc.stderr[-2000:]
    text = out.read_text(encoding='utf-8', errors='replace')
    out.unlink()
    return proc.stdout, text


@pytest.mark.skipif(shutil.which('strace') is None, reason='strace is not installed')
@pytest.mark.parametrize('shell', SHELLS)
def test_strace_sees_no_write_but_to_stdout_stderr_and_dev_null(shell, tmp_path):
    chosen = DEEP + _sidecar_probe(tmp_path)
    boot = build(chosen, nonce=NONCE, exclude=['/srv/x'])
    sandbox = new_sandbox()
    calls = ('openat,open,creat,mkdir,mkdirat,unlink,unlinkat,rename,renameat,renameat2,'
             'truncate,link,linkat,symlink,symlinkat')
    _, text = _strace(boot, sandbox, shell, calls)
    seen, bad = 0, []
    for line in text.splitlines():
        # Unfinished calls hold their arguments too; resumed lines hold only the result.
        call = re.match(r'^\d+ +(\w+)\((.*)', line)
        if not call:
            continue
        seen += 1
        name, args = call[1], call[2]
        if name in ('open', 'openat'):
            path = re.search(r'"((?:[^"\\]|\\.)*)"', args)[1]
            # Ruling exception: `bash -s` itself opens /dev/tty O_RDWR (ENXIO without one).
            if WRITE_FLAGS.search(args) and path not in ('/dev/null', '/dev/tty'):
                bad.append(line)
        else:
            bad.append(line)
    assert seen > 100
    assert bad == []
    assert sorted(p.name for p in sandbox.rglob('*')) == ['home', 'tmp']


STRACE_STR = re.compile(r'"((?:[^"\\]|\\.)*)"(?:\.\.\.)?')


def _strings(line, pos):
    """The strace strings of a `[...]` list starting at `pos`; returns (strings, end)."""
    out = []
    while line.startswith('"', pos):
        item = STRACE_STR.match(line, pos)
        out.append(item[1])
        pos = item.end() + (2 if line.startswith(', ', item.end()) else 0)
    assert line.startswith(']', pos), line[:200]
    return out, pos + 1


def _exec_lists(line):
    """The argv and environment strings of one strace `-v` execve line."""
    start = re.match(r'^\d+ +execve\("(?:[^"\\]|\\.)*", \[', line)
    assert start, line[:200]
    argv, pos = _strings(line, start.end())
    assert line.startswith(', [', pos), line[:200]
    env, _ = _strings(line, pos + 3)
    return argv, env


@pytest.mark.skipif(shutil.which('strace') is None, reason='strace is not installed')
@pytest.mark.parametrize('shell', SHELLS)
def test_salt_is_never_in_argv_env_or_output(shell, tmp_path):
    # Not lint-clean since fix round 1 (environ is refused); it shows what a probe could read.
    environ = make_probe('t.environ', "cat /proc/*/environ 2>/dev/null | tr '\\0' '\\n'"
                         " | grep -e '^IM_' -e '^FAKE_PRIV=' || true", lint=False)
    chosen = [p for p in QUICK if p.id in ('t.ok', 't.root')] + [environ]
    boot = build(chosen + _sidecar_probe(tmp_path), nonce=NONCE)
    sandbox = new_sandbox()
    raw, text = _strace(boot, sandbox, shell, 'execve,write', ('-v', '-s', '200000'))
    salts = set(re.findall(r'write\(\d+, "([0-9a-f]{64})", 64\)', text))
    assert len(salts) == 1
    salt = salts.pop()
    execs = [line for line in text.splitlines() if re.match(r'^\d+ +execve\(', line)]
    assert len(execs) > 20
    filters = 0
    for line in execs:
        argv, env = _exec_lists(line)
        assert all(salt not in item for item in argv + env), line[:200]
        assert not any(item.startswith('IM_SALT=') for item in env), line[:200]
        filters += 'IM_SALT_FD=4' in env
    assert filters >= 3
    data = b'\n'.join(stream.records(raw))
    assert salt.encode() not in raw and salt.encode() not in data
    assert bytes.fromhex(salt) not in data
    seen = bundle.parse_streams(stream.demux(stream.records(raw)), NONCE)
    read = [s.text for s in seen if s.probe == 't.environ'][0]
    found = (b'FAKE_PRIV=' in read, b'IM_MODE=full\n' in read,
             b'IM_SALT=' in read, salt.encode() in read)
    assert found == (True, True, False, False)
    assert str(FAKEBIN) in text
