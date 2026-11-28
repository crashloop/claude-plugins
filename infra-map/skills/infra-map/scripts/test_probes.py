"""Tests for the probe file format and registry."""
import hashlib

import pytest

import probes

HERE = probes.Path(__file__).parent
FIXTURES = HERE / 'fixtures' / 'probes'
FIXTURE_HASHES = probes.read_sidecars(FIXTURES / 'sidecars.sha256')
FIXTURE_IDS = ['t.big', 't.container', 't.fail', 't.heavy', 't.needs', 't.ok', 't.root',
               't.secret', 't.slow']


@pytest.fixture(name='allowed')
def fixture_allowed():
    return probes.read_allowed(probes.DEFAULT_ALLOWED) | probes.read_allowed(
        FIXTURES / 'allowed.txt')


def write_probe(root, rel, header, body='true\n'):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(''.join(f'# {line}\n' for line in header) + '\n' + body, encoding='utf-8')
    return path


def by_id(items):
    return {p.id: p for p in items}


def test_fixture_probes_load_sorted(allowed):
    loaded = probes.load_probes([FIXTURES], allowed, FIXTURE_HASHES)
    assert [p.id for p in loaded] == FIXTURE_IDS


def test_header_is_parsed_with_defaults(allowed):
    ok = by_id(probes.load_probes([FIXTURES], allowed, FIXTURE_HASHES))['t.ok']
    assert (ok.about, ok.scope, ok.root, ok.cost) == ('Prints two lines.', 'both', 'no', 'light')
    assert (ok.timeout, ok.limit, ok.mask, ok.needs, ok.sidecar) == (10, 256, 'full', (), None)
    assert ok.body.splitlines() == ['echo one', 'echo two']
    assert ok.path == FIXTURES / 't' / 'ok.sh'


def test_heavy_defaults(allowed):
    heavy = by_id(probes.load_probes([FIXTURES], allowed, FIXTURE_HASHES))['t.heavy']
    assert (heavy.cost, heavy.timeout, heavy.limit) == ('heavy', 300, 65536)


def test_other_fixture_headers(allowed):
    got = by_id(probes.load_probes([FIXTURES], allowed, FIXTURE_HASHES))
    assert got['t.root'].root == 'yes'
    assert got['t.needs'].needs == ('no-such-tool-xyz',)
    assert got['t.big'].limit == 64
    assert got['t.slow'].timeout == 1
    assert got['t.container'].scope == 'container'


BAD_HEADERS = [
    (['id: p.a', 'about: x', 'scope: host', 'colour: red'], 'colour: unknown key'),
    (['id: p.b', 'about: x', 'scope: host'], 'id: expected "p.a"'),
    (['id: p.a', 'about: x', 'scope: host', 'timeout: 31'], 'timeout: expected 1 to 30'),
    (['id: p.a', 'about: x', 'scope: host', 'mask: off'], 'mask: expected'),
    (['id: p.a', 'scope: host'], 'about: required'),
    (['id: p.a', 'about: x', 'scope: vm'], 'scope: expected'),
    (['id: p.a', 'about: ' + 'x' * 91, 'scope: host'], 'about: at most 90'),
    (['id: p.a', 'about: x', 'scope: host', 'limit: 1048577'], 'limit: expected'),
    (['id: p.a', 'about: x', 'scope: host', 'cost: heavy', 'timeout: 901'], 'timeout'),
    (['id: p.a', 'about: x', 'scope: host', 'root: maybe'], 'root: expected'),
    (['id: p.a', 'about: x', 'scope: host', 'scope: both'], 'scope: duplicate key'),
    (['id: p.a', 'about: x', 'scope: host', 'needs: a;b'], 'needs: expected'),
    (['id: p.a', 'about: x', 'scope: host', 'sidecar: gone.txt'], 'sidecar: missing'),
    (['id: p.a', 'about: x', 'scope: host', 'sidecar: ../x'], 'sidecar: expected'),
    (['id: p.a', 'about: x', 'scope: host', 'whole: maybe', 'limit: 64'], 'whole: expected'),
    (['id: p.a', 'about: x', 'scope: host', 'whole: yes'], 'whole: needs a stated limit'),
    (['id: p.a', 'about: x', 'scope: host', 'whole: yes', 'limit: 64', 'mask: named'],
     'whole: needs mask full'),
    (['id: p.a', 'about: x', 'scope: host', 'whole: yes', 'limit: 65537'],
     'whole: limit at most 65536 KB'),
]


def test_whole_limit_may_reach_its_cap(tmp_path, allowed):
    write_probe(tmp_path, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host', 'whole: yes',
                                     f'limit: {probes.WHOLE_MAX_LIMIT}'])
    assert probes.load_probes([tmp_path], allowed)[0].limit == 65536


def test_whole_probe_reads_a_log_in_full_within_its_stated_limit(tmp_path, allowed):
    write_probe(tmp_path, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host', 'whole: yes',
                                     'limit: 16384'], 'cat /var/log/x.log\n')
    write_probe(tmp_path, 'p/b.sh', ['id: p.b', 'about: x', 'scope: host'], 'true\n')
    got = by_id(probes.load_probes([tmp_path], allowed))
    assert (got['p.a'].whole, got['p.a'].limit) == (True, 16384)
    assert got['p.b'].whole is False


def test_a_log_read_in_full_needs_the_whole_header(tmp_path, allowed):
    write_probe(tmp_path, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host', 'limit: 16384'],
                'cat /var/log/x.log\n')
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path], allowed)
    text = '\n'.join(err.value.errors)
    assert 'a log read needs limit at most 256' in text
    assert 'a log read needs an aggregator' in text


@pytest.mark.parametrize('header,message', BAD_HEADERS)
def test_bad_headers_are_refused(tmp_path, allowed, header, message):
    write_probe(tmp_path, 'p/a.sh', header)
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path], allowed)
    assert len(err.value.errors) == 1, err.value.errors
    assert message in err.value.errors[0]
    assert err.value.errors[0].startswith(str(tmp_path / 'p' / 'a.sh'))


def test_malformed_files_are_refused(tmp_path, allowed):
    (tmp_path / 'p').mkdir()
    (tmp_path / 'p' / 'a.sh').write_text('# id: p.a\n#about x\n\ntrue\n', encoding='utf-8')
    (tmp_path / 'p' / 'b.sh').write_text('# id: p.b\n', encoding='utf-8')
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path], allowed)
    text = '\n'.join(err.value.errors)
    assert 'a.sh: line 2: expected "# key: value"' in text
    assert 'b.sh: no body' in text


def test_path_must_form_an_id(tmp_path, allowed):
    write_probe(tmp_path, 'my-pack/a.sh', ['id: my_pack.a', 'about: x', 'scope: host'])
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path], allowed)
    assert err.value.errors == [f'{tmp_path / "my-pack" / "a.sh"}: id: the path must be '
                                '<pack>/<name>.sh with [a-z0-9_] names']


def list_sidecar(root, rel):
    """Writes `root/sidecars.sha256` listing one sidecar; returns the parsed hashes."""
    digest = hashlib.sha256((root / rel).read_bytes()).hexdigest()
    (root / 'sidecars.sha256').write_text(f'# test\n{digest}  {rel}\n', encoding='utf-8')
    return probes.read_sidecars(root / 'sidecars.sha256')


def test_sidecar_is_resolved(tmp_path, allowed):
    write_probe(tmp_path, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host', 'sidecar: a.txt'])
    (tmp_path / 'p' / 'a.txt').write_text('data\n', encoding='utf-8')
    hashes = list_sidecar(tmp_path, 'p/a.txt')
    (probe,) = probes.load_probes([tmp_path], allowed, hashes)
    assert probe.sidecar == tmp_path / 'p' / 'a.txt'


def test_sidecars_must_be_listed_with_their_hash(tmp_path, allowed):
    write_probe(tmp_path, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host', 'sidecar: a.pl'],
                'perl "$IM_SIDECAR" /etc/passwd\n')
    sidecar = tmp_path / 'p' / 'a.pl'
    sidecar.write_text('print while <>;\n', encoding='utf-8')
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path], allowed)  # the shipped list does not hold it
    assert err.value.errors == [f'{sidecar}: sidecar is not listed in sidecars.sha256']
    hashes = list_sidecar(tmp_path, 'p/a.pl')
    assert [p.id for p in probes.load_probes([tmp_path], allowed, hashes)] == ['p.a']
    sidecar.write_text('print while <>; system("id");\n', encoding='utf-8')
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path], allowed, hashes)
    assert err.value.errors == [f'{sidecar}: sidecar differs from its listed SHA-256']


def test_expanded_perl_arguments_are_lint_problems(tmp_path, allowed):
    write_probe(tmp_path, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host', 'sidecar: a.pl'],
                'perl "$IM_SIDECAR" "$1"\nls | xargs perl "$IM_SIDECAR" --\n')
    (tmp_path / 'p' / 'a.pl').write_text('print;\n', encoding='utf-8')
    hashes = list_sidecar(tmp_path, 'p/a.pl')
    with pytest.raises(probes.ProbeError) as err:  # a lint problem, never an IndexError
        probes.load_probes([tmp_path], allowed, hashes)
    text = '\n'.join(err.value.errors)
    assert 'line 6: perl: arguments must be literal or a quoted $IM_ variable' in text
    assert 'line 7: perl: arguments must be literal or a quoted $IM_ variable' in text


def test_symlinked_sidecar_is_refused(tmp_path, allowed):
    write_probe(tmp_path, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host', 'sidecar: a.pl'])
    (tmp_path / 'p' / 'real.pl').write_text('print;\n', encoding='utf-8')
    (tmp_path / 'p' / 'a.pl').symlink_to('real.pl')
    hashes = list_sidecar(tmp_path, 'p/real.pl')
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path], allowed, hashes)
    assert 'must be a file, not a symbolic link' in err.value.errors[0]


def test_sidecar_hash_file_format(tmp_path):
    (tmp_path / 'sidecars.sha256').write_text('abc  x.pl\n', encoding='utf-8')
    with pytest.raises(probes.ProbeError):
        probes.read_sidecars(tmp_path / 'sidecars.sha256')
    shipped = [HERE / 'probes' / 'deep' / 'filelist.pl', HERE / 'probes' / 'svc' / 'db.pl']
    assert probes.read_sidecars(probes.DEFAULT_SIDECARS) == {
        p.resolve(): hashlib.sha256(p.read_bytes()).hexdigest() for p in shipped}
    assert probes.read_sidecars(FIXTURES / 'sidecars.sha256') == {}


def test_perl_needs_a_sidecar(tmp_path, allowed):
    write_probe(tmp_path, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host'],
                'perl "$IM_SIDECAR"\n')
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path], allowed)
    assert 'perl: the probe has no sidecar' in err.value.errors[0]


def test_duplicate_id_is_refused(tmp_path, allowed):
    for root in ('one', 'two'):
        write_probe(tmp_path / root, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host'])
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path / 'one', tmp_path / 'two'], allowed)
    assert err.value.errors == [f'{tmp_path / "two" / "p" / "a.sh"}: duplicate id "p.a"']


def test_lint_problems_refuse_the_load(tmp_path, allowed):
    write_probe(tmp_path, 'p/a.sh', ['id: p.a', 'about: x', 'scope: host'], 'rm -f /x\n')
    with pytest.raises(probes.ProbeError) as err:
        probes.load_probes([tmp_path], allowed)
    assert err.value.errors == [f'{tmp_path / "p" / "a.sh"}: line 5: command not allowed: rm']


def test_default_allowed_set_is_the_shipped_one():
    shipped = probes.read_allowed(probes.DEFAULT_ALLOWED)
    assert {'cat', 'awk', 'im_skip', '[', '.', ':'} <= shipped
    assert not {'sleep', 'yes', 'rm', 'eval', 'exec', 'sh'} & shipped
    with pytest.raises(probes.ProbeError):
        probes.load_probes([FIXTURES])  # t.slow uses sleep, not in the shipped set


def test_allowed_file_format(tmp_path):
    path = tmp_path / 'allowed.txt'
    path.write_text('# header\n\ncat  # reads files\nls\n', encoding='utf-8')
    assert probes.read_allowed(path) == {'cat', 'ls'}
    path.write_text('cat ls\n', encoding='utf-8')
    with pytest.raises(probes.ProbeError):
        probes.read_allowed(path)


def test_select_by_profile_and_only(allowed):
    loaded = probes.load_probes([FIXTURES], allowed, FIXTURE_HASHES)
    quick = probes.select(loaded, profile='quick', only=None)
    assert 't.heavy' not in [p.id for p in quick]
    assert len(quick) == len(loaded) - 1
    assert probes.select(loaded, profile='deep', only=None) == loaded
    assert [p.id for p in probes.select(loaded, profile='quick', only='t.ok')] == ['t.ok']
    with pytest.raises(probes.ProbeError):
        probes.select(loaded, profile='quick', only='t.nope')
    with pytest.raises(probes.ProbeError):
        probes.select(loaded, profile='quick', only='t.heavy')
    with pytest.raises(ValueError):
        probes.select(loaded, profile='slow', only=None)
