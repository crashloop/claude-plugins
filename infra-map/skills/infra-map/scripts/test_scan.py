"""Tests for the second secret check. Planted values are made up; most are built by joining
parts, so no scanner of this repository reads them as live secrets."""
import ast
import gzip
import json
import subprocess
import time
from pathlib import Path

import pytest

import bundle
import mask
import scan

HERE = Path(__file__).parent
AWS = 'AKIA' + 'PLANTEDXXQWERTY7'
JWT = 'eyJ' + 'hbGciOiJIUzI1NiJ9' + '.eyJ' + 'zdWIiOiJwbGFudGVkIn0' + '.' + 'c2lnbmF0dXJlcGxhbnRlZA'
KEY = '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----'


@pytest.fixture(autouse=True)
def _no_external_scanner(monkeypatch):
    monkeypatch.setattr(scan, 'external_scanner', lambda: None)


def sec(text, *, probe='t.ok', target='host', mode='full'):
    return bundle.Section(probe, target, mode, 'ok', '-', 0, 1, text.encode())


@pytest.mark.parametrize('mode', ['full', 'named'])
def test_scan_ignores_masked_forms(mode):
    text = ('one\nmysql -uroot -pSECRET:0123456789ab\npassword=SECRET:0123456789ab\n'
            'token: REDACTED\nAuthorization: SECRET:0123456789ab\n'
            'x https://bob:SECRET:0123456789ab@h/x\nPasswordAuthentication yes\n'
            'token_file=/etc/x/token\n')
    assert scan.scan_sections([sec(text, mode=mode)]) == []


def test_clean_run_output_has_no_hit():
    assert scan.scan_sections([sec('one\ntwo\n'), sec('', probe='t.root'),
                               sec('Linux\n', target='container:c1')]) == []


@pytest.mark.parametrize('line, rule', [
    (KEY, 'private-key'),
    ('url https://bob:' + 'PLANTED_9q' + '@db.example/x', 'url-credential'),
    ('Authorization: Basic ' + 'UExBTlRFRDpYWQ', 'authorization'),
    ('DB_PASSWORD=' + 'PLANTED_7z', 'assignment'),
    ('"api_token": "' + 'PLANTED_5k' + '"', 'assignment'),
    ('client_secret: ' + 'PLANTED_3m', 'assignment'),
    ('"Args":["--requirepass","' + 'PLANTED_4r' + '"]', 'argument'),
    ('"Cmd": ["--api-key", "' + 'PLANTED_6t' + '"]', 'argument'),
    ('"Cmd":["redis-server --requirepass ' + 'PLANTED_8w' + '"]', 'argument'),
    ('"Test":["CMD","mysql","-u","root","-p' + 'PLANTED_2c' + '"]', 'client-flag'),
    ('"Cmd":["redis-cli","-a","' + 'PLANTED_5d' + '"]', 'client-flag'),
    ('mongosh -u admin -p ' + 'PLANTED_9e' + ' --eval 1', 'client-flag'),
    (AWS, 'aws-key-id'),
    ('bearer ' + JWT, 'jwt'),
])
def test_own_patterns_hit(line, rule):
    assert (rule, 2) in {(r, n) for r, n in scan.pattern_hits(f'first\n{line}\n'.encode())}


PW = 'Planted' + 'Pw7q2x'
# Passwords fed on stdin, as a shell history holds them.
PIPED = [
    f'echo {PW} | passwd --stdin bob',
    f'echo {PW} | chpasswd',
    f'echo bob:{PW} | chpasswd',
    f'echo "{PW}" | docker login -u ci --password-stdin r.example.org',
    f'echo -n {PW} | podman login --password-stdin r.example.org',
    f"printf '%s\\n' {PW} | sudo -S true",
    f': 1700000000:0;echo {PW} | chpasswd',
]
# How a history line reaches the mask: bare after a `## file` header, behind a uniq count,
# and behind the per-line path prefix of grep -H (the form the mask cannot see).
VARIANTS = {'bare': '{}', 'header': '## file /home/ann/.bash_history\n{}',
            'count': '      5 {}', 'path': '/home/ann/.bash_history:{}'}


@pytest.mark.parametrize('variant', VARIANTS)
@pytest.mark.parametrize('line', PIPED)
def test_piped_stdin_secret_is_masked_or_flagged(line, variant):
    raw = VARIANTS[variant].format(line) + '\n'
    assert 'stdin-feed' in {r for r, _ in scan.pattern_hits(raw.encode())}
    masked = mask.run_mask(raw, salt='test-salt', mode='full')
    if variant == 'path' and PW in masked:  # the mask missed it; the second check must not
        assert 'stdin-feed' in {r for r, _ in scan.pattern_hits(masked.encode())}
    else:
        assert PW not in masked
        assert scan.pattern_hits(masked.encode()) == []


@pytest.mark.parametrize('line', [
    'echo hello | tr a-z A-Z', 'echo REDACTED | chpasswd', 'yes | passwd bob',
    'echo SECRET:0123456789ab | docker login --password-stdin r.example.org',
    "printf 'SECRET:0123456789ab' REDACTED | sudo -S true", 'passwd bob', 'echo done',
    'docker login --password-stdin r.example.org'])
def test_no_stdin_feed_hit_without_an_unmasked_fed_value(line):
    assert scan.pattern_hits(f'{line}\n'.encode()) == []


@pytest.mark.parametrize('line', [
    b'echo x | sudo ' + b'-n 5 ' * 200000 + b'true', b'echo x | ' + b'a/' * 500000 + b'b',
    b'echo ' + b'x ' * 500000 + b'| passwd', b'echo x | htpasswd ' + b'-b ' * 300000,
    b'| ' * 500000], ids=['sudo-options', 'folders', 'fed-words', 'htpasswd-options', 'pipes'])
def test_stdin_feed_stays_linear_on_a_1_mb_line(line):
    start = time.perf_counter()
    scan.pattern_hits(line)
    assert time.perf_counter() - start < 2.0


def test_stdin_consumers_stay_in_step_with_the_mask_table():
    rows = [r for r in mask.read_table(mask.PARAMS, mask.PARAM_COLUMNS)
            if r['kind'] == 'consumer']
    assert rows
    for row in rows:
        hits = {r for r, _ in scan.pattern_hits(row['sample'].encode() + b'\n')}
        assert 'stdin-feed' in hits, row['id']
        done = row['expect'].replace('§', 'SECRET:0123456789ab')
        assert 'stdin-feed' not in {r for r, _ in scan.pattern_hits(done.encode())}, row['id']


@pytest.mark.parametrize('value', ['],' + 'Planted9x', ',Planted9x', '}Planted9x',
                                   ' ]Planted9x', 'Planted9x'])
@pytest.mark.parametrize('quote', ['"', "'"])
def test_a_quoted_client_password_left_unmasked_is_flagged(value, quote):
    line = f'mysql -uroot -p{quote}{value}{quote} shop\n'.encode()
    assert 'client-quoted' in {r for r, _ in scan.pattern_hits(line)}


@pytest.mark.parametrize('line', [
    'mysql -uroot -p"SECRET:0123456789ab" shop', "mariadb -p'REDACTED' shop",
    '{"Test":["CMD","mysql","-p"]},"Cmd":["mysqld"]}', 'mysql -p"$MYSQL_PWD" shop',
    "mysql -p'${PW}' shop"])
def test_a_masked_or_bare_quoted_client_flag_gives_no_hit(line):
    assert scan.pattern_hits(f'{line}\n'.encode()) == []


def test_json_escaped_mysql_password_is_a_hit():
    line = rb'{"Cmd":["sh","-c","mysql -uroot -p\"made-up-pw\" shop"]}' + b'\n'
    assert 'client-quoted' in {r for r, _ in scan.pattern_hits(line)}
    for kept in (rb'-p\"SECRET:0123456789ab\"', rb'-p\"REDACTED\"', rb'-p\"$MYSQL_PWD\"'):
        safe = rb'{"Cmd":["sh","-c","mysql -uroot ' + kept + rb' shop"]}' + b'\n'
        assert scan.pattern_hits(safe) == [], kept


def test_short_values_and_paths_are_no_assignment():
    assert scan.pattern_hits(b'secret=abc\ntoken_file=/etc/x/token\npass: ~/k\n') == []


def test_a_hit_names_a_line_never_a_value():
    hits = scan.scan_sections([sec('ok\nDB_PASSWORD=' + 'PLANTED_7z' + '\n', probe='t.env',
                                   target='container:c1')])
    assert hits
    assert {(h.probe, h.target, h.line) for h in hits} == {('t.env', 'container:c1', 2)}
    assert scan.Hit._fields == ('probe', 'target', 'line', 'rule')
    assert all('PLANTED' not in repr(h) for h in hits)


def test_mask_check_finds_what_the_target_filter_missed():
    hits = scan.scan_sections([sec('a\nb\nmysql -uroot -p' + 'PLANTED_1x' + '\n')])
    assert ('mask', 3) in {(h.rule, h.line) for h in hits}


def test_random_token_rule_in_full_sections_only():
    token = 'Zq8' + 'vR2mX7pL4kN9tB6wC3yH5jD1'
    assert {h.rule for h in scan.scan_sections([sec(f'id {token}\n')])} >= {'random-token'}
    assert scan.scan_sections([sec(f'id {token}\n', mode='named')]) == []
    assert scan.scan_sections([sec('/usr/lib/x86_64-linux-gnu/libsystemd.so.0\n')]) == []


def test_sections_are_checked_apart():
    # Masks are stateful; a key block opened in one section must not run into the next.
    hits = scan.scan_sections([sec(KEY + '\n', probe='t.a'), sec('plain\n', probe='t.b')])
    assert {h.probe for h in hits} == {'t.a'}


def test_scan_patterns_are_independent(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError('the own patterns read the mask tables')
    monkeypatch.setattr(mask, 'read_table', refuse)
    monkeypatch.setattr(mask, 'rules_text', refuse)
    assert [r for r, _ in scan.pattern_hits(f'{AWS}\n'.encode())] == ['aws-key-id']
    tree = ast.parse((HERE / 'scan.py').read_text(encoding='utf-8'))
    names = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
             and isinstance(n.value, ast.Name) and n.value.id == 'mask'}
    assert names <= {'run_bytes'}
    source = (HERE / 'scan.py').read_text(encoding='utf-8')
    assert 'params.tsv' not in source and 'tokens.tsv' not in source


def test_external_scanner_prefers_gitleaks(monkeypatch):
    monkeypatch.undo()
    found = {'gitleaks': '/x/gitleaks', 'trufflehog': '/x/trufflehog'}
    monkeypatch.setattr(scan.shutil, 'which', found.get)
    assert scan.external_scanner() == 'gitleaks'
    del found['gitleaks']
    assert scan.external_scanner() == 'trufflehog'
    found.clear()
    assert scan.external_scanner() is None


class FakeRun:
    """Stands in for subprocess.run: records argv, writes a report, keeps the folder name."""

    def __init__(self, report):
        self.report, self.calls, self.folders = report, [], []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        folder = Path(argv[-1])
        self.folders.append(folder)
        files = sorted(p.name for p in folder.iterdir())
        out = self.report(argv, folder, files)

        class Done:
            returncode = 0
            stdout = out
            stderr = b''
        return Done()


def test_gitleaks_runs_redacted_on_a_removed_copy():
    def report(argv, folder, files):
        path = Path(argv[argv.index('--report-path') + 1])
        path.write_text(json.dumps([{'File': str(folder / files[1]), 'StartLine': 2,
                                     'RuleID': 'generic-api-key', 'Secret': 'REDACTED'}]))
        return b''
    run = FakeRun(report)
    sections = [sec('a\n', probe='t.a'), sec('b\nc\n', probe='t.b', target='container:c1')]
    hits = scan.external_hits('gitleaks', sections, run=run)
    assert hits == [scan.Hit('t.b', 'container:c1', 2, 'gitleaks:generic-api-key')]
    assert '--redact' in run.calls[0] and run.calls[0][:2] == ['gitleaks', 'dir']
    assert not run.folders[0].exists()


def test_trufflehog_never_verifies():
    def report(argv, folder, files):
        row = {'DetectorName': 'AWS', 'Raw': 'never kept',
               'SourceMetadata': {'Data': {'Filesystem': {'file': str(folder / files[0]),
                                                          'line': 1}}}}
        return (json.dumps(row) + '\n').encode()
    run = FakeRun(report)
    hits = scan.external_hits('trufflehog', [sec('a\n', probe='t.a')], run=run)
    assert hits == [scan.Hit('t.a', 'host', 1, 'trufflehog:AWS')]
    argv = run.calls[0]
    assert '--no-verification' in argv and '--no-update' in argv
    assert not run.folders[0].exists()


@pytest.mark.parametrize('error', [subprocess.TimeoutExpired(['trufflehog'], 600),
                                   FileNotFoundError('trufflehog'), PermissionError('x')])
def test_a_scanner_that_cannot_run_is_a_hit(error):
    def run(*args, **kwargs):
        raise error
    hits = scan.external_hits('trufflehog', [sec('a\n')], run=run)
    assert hits == [scan.Hit('-', '-', 0, 'trufflehog:failed')]


NONCE = '0123456789abcdef'


def _marker(*fields):
    return ' '.join(('@@IM1', NONCE) + fields).encode()


def _bundle(path, extra=b''):
    """A bundle with one section per target and `extra` lines after the host section."""
    streams = {'S0': [_marker('stream', 'S0', 'host'), _marker('begin', 't.ok', 'full'),
                      b'one', b'', _marker('end', 't.ok', 'ok', '0', '1', '-')]
               + ([extra] if extra else []) + [_marker('done', 'S0')],
               'S1': [_marker('stream', 'S1', 'container:c1'),
                      _marker('begin', 't.env', 'named'), b'a', b'b', b'',
                      _marker('end', 't.env', 'ok', '0', '1', '-'), _marker('done', 'S1')]}
    bundle.write_bundle(path, streams, NONCE)
    return path


TOKEN = 'projects_' + 'access_tokens_v4'  # a file-name shape, not a credential


def _gitlab_run(raw, line):
    """A trufflehog that reports one Gitlab finding of `raw` at `line`, right or not."""
    def report(argv, folder, files):
        row = {'DetectorName': 'Gitlab', 'Raw': raw,
               'SourceMetadata': {'Data': {'Filesystem': {'file': str(folder / files[0]),
                                                          'line': line}}}}
        return (json.dumps(row) + '\n').encode()
    return FakeRun(report)


def _paths_bundle(path):
    """A bundle whose filelist row and t.ok line both hold TOKEN."""
    row = f'f\trw-r--r--\t0644\t0\t0\t9\t1\t1\t\t\t\t\t/opt/gitlab/x/{TOKEN}.py\t'.encode()
    streams = {'S0': [_marker('stream', 'S0', 'host'),
                      _marker('begin', 'deep.filelist', 'named'), b'header', row,
                      _marker('end', 'deep.filelist', 'ok', '0', '1', '-'),
                      _marker('begin', 't.ok', 'named'), b'one', f'see {TOKEN}'.encode(),
                      _marker('end', 't.ok', 'ok', '0', '1', '-'), _marker('done', 'S0')]}
    bundle.write_bundle(path, streams, NONCE)
    return path


def test_trufflehog_hits_are_placed_where_the_match_is(tmp_path, monkeypatch):
    # trufflehog 3.90 gives chunk-relative lines on large files: line 1 here is the header.
    monkeypatch.setattr(scan, 'external_scanner', lambda: 'trufflehog')
    hits = scan.scan_bundle(_paths_bundle(tmp_path / 'b.txt.gz'), workdir=tmp_path,
                            run=_gitlab_run(TOKEN, 1))
    # The filelist row is a path the Gitlab detector is not applied to; t.ok's line 2 is.
    assert hits == [scan.Hit('t.ok', 'host', 2, 'trufflehog:Gitlab')]


def test_a_finding_not_found_in_the_text_keeps_its_line(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, 'external_scanner', lambda: 'trufflehog')
    hits = scan.scan_bundle(_paths_bundle(tmp_path / 'b.txt.gz'), workdir=tmp_path,
                            run=_gitlab_run('decoded-elsewhere', 9))
    assert hits == [scan.Hit('t.ok', 'host', 2, 'trufflehog:Gitlab')]


@pytest.mark.parametrize('line', range(0, 13))
def test_a_finding_placed_by_its_reported_line_always_stands(tmp_path, monkeypatch, line):
    # Reported lines are chunk-relative: one that lands on a filelist row must not be dropped.
    monkeypatch.setattr(scan, 'external_scanner', lambda: 'trufflehog')
    hits = scan.scan_bundle(_paths_bundle(tmp_path / 'b.txt.gz'), workdir=tmp_path,
                            run=_gitlab_run('decoded-elsewhere', line))
    assert [h.rule for h in hits] == ['trufflehog:Gitlab']


def test_section_scan_keeps_a_finding_not_found_in_its_text():
    sections = [sec(f'/opt/gitlab/{TOKEN}.py\n', probe='deep.filelist', mode='named')]

    def report(argv, folder, files):
        return (json.dumps({'DetectorName': 'Gitlab', 'Raw': 'decoded-elsewhere',
                            'SourceMetadata': {'Data': {'Filesystem': {
                                'file': str(folder / files[0]), 'line': 1}}}}) + '\n').encode()
    hits = scan.external_hits('trufflehog', sections, run=FakeRun(report))
    assert hits == [scan.Hit('deep.filelist', 'host', 1, 'trufflehog:Gitlab')]


def test_other_detectors_still_apply_to_filelist_rows(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, 'external_scanner', lambda: 'trufflehog')

    def report(argv, folder, files):
        row = {'DetectorName': 'AWS', 'Raw': TOKEN,
               'SourceMetadata': {'Data': {'Filesystem': {'file': str(folder / files[0]),
                                                          'line': 1}}}}
        return (json.dumps(row) + '\n').encode()
    hits = scan.scan_bundle(_paths_bundle(tmp_path / 'b.txt.gz'), workdir=tmp_path,
                            run=FakeRun(report))
    assert hits == [scan.Hit('deep.filelist', 'host', 2, 'trufflehog:AWS'),
                    scan.Hit('t.ok', 'host', 2, 'trufflehog:AWS')]


def test_section_scan_places_trufflehog_hits_by_the_match():
    sections = [sec('a\nb\n', probe='t.a'), sec(f'x\ny\nsee {TOKEN}\n', probe='t.b'),
                sec(f'/opt/gitlab/{TOKEN}.py\n', probe='deep.filelist', mode='named')]

    def report(argv, folder, files):
        return b''.join((json.dumps({
            'DetectorName': 'Gitlab', 'Raw': TOKEN,
            'SourceMetadata': {'Data': {'Filesystem': {'file': str(folder / f),
                                                       'line': 1}}}}) + '\n').encode()
            for f in files[1:])
    hits = scan.external_hits('trufflehog', sections, run=FakeRun(report))
    assert hits == [scan.Hit('t.b', 'host', 3, 'trufflehog:Gitlab')]


HASH_TAIL = '91a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4'  # last 40 hex of a sha256 row


def _github_hits(probe, version):
    """Hits of one trufflehog Github finding of HASH_TAIL, at `version`, in a `probe` row."""
    row = f'8b1e6d0c9a2f4b3c5d6e7f80{HASH_TAIL}  /var/www/site/vendor/github-api/a.php\n'
    sections = [sec('/var/www/site/img/highlight.png\n' + row, probe=probe, mode='named')]

    def report(argv, folder, files):
        return (json.dumps({
            'DetectorName': 'Github', 'Raw': HASH_TAIL, 'ExtraData': {'version': version},
            'SourceMetadata': {'Data': {'Filesystem': {'file': str(folder / files[0]),
                                                       'line': 1}}}}) + '\n').encode()
    return scan.external_hits('trufflehog', sections, run=FakeRun(report))


@pytest.mark.parametrize('probe', ['deep.web_hash', 'deep.filelist'])
def test_github_v1_is_not_applied_to_hash_and_path_rows(probe):
    assert _github_hits(probe, '1') == []


@pytest.mark.parametrize('probe', ['deep.web_hash', 'deep.filelist'])
def test_github_v2_tokens_still_count_in_hash_and_path_rows(probe):
    assert _github_hits(probe, '2') == [scan.Hit(probe, 'host', 2, 'trufflehog:Github')]


def test_github_v1_still_counts_in_other_probes():
    assert _github_hits('t.ok', '1') == [scan.Hit('t.ok', 'host', 2, 'trufflehog:Github')]


def test_scan_bundle_of_a_clean_bundle(tmp_path):
    assert scan.scan_bundle(_bundle(tmp_path / 'web.txt.gz')) == []


def test_scan_bundle_reads_lines_between_sections(tmp_path):
    path = _bundle(tmp_path / 'web.txt.gz', b'DB_PASSWORD=' + b'PLANTED_7z')
    hits = scan.scan_bundle(path)
    # Bundle line 1 is the IM1 header; the stray line follows t.ok's end at line 6.
    assert {(h.probe, h.target, h.line) for h in hits} == {('-', 'host', 7)}
    assert {h.rule for h in hits} >= {'assignment', 'mask'}


def test_scan_bundle_maps_section_lines(tmp_path):
    path = _bundle(tmp_path / 'web.txt.gz')
    leak = gzip.decompress(path.read_bytes()).replace(b'\nb\n', b'\nAKIA'
                                                     + b'PLANTEDXXQWERTY7\n')
    path.write_bytes(gzip.compress(leak))
    hits = scan.scan_bundle(path)
    assert {(h.probe, h.target, h.line) for h in hits} == {('t.env', 'container:c1', 2)}
    assert {h.rule for h in hits} == {'aws-key-id', 'mask'}


def test_scan_bundle_gives_the_scanner_the_whole_bundle(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, 'external_scanner', lambda: 'gitleaks')
    path = _bundle(tmp_path / 'web.txt.gz')
    seen = {}

    def report(argv, folder, files):
        seen['text'] = (folder / files[0]).read_bytes()
        seen['parent'] = folder.parent.parent
        rows = [{'File': str(folder / files[0]), 'StartLine': n, 'RuleID': 'r'}
                for n in (4, 10, 14)]
        Path(argv[argv.index('--report-path') + 1]).write_text(json.dumps(rows))
        return b''
    run = FakeRun(report)
    hits = scan.scan_bundle(path, workdir=tmp_path, run=run)
    assert seen['text'] == gzip.decompress(path.read_bytes())
    assert seen['parent'] == tmp_path and not run.folders[0].exists()
    # Line 4 is t.ok's first line, 10 is t.env's line 1, 14 is the S1 done marker.
    assert hits == [scan.Hit('t.ok', 'host', 1, 'gitleaks:r'),
                    scan.Hit('t.env', 'container:c1', 1, 'gitleaks:r'),
                    scan.Hit('-', 'container:c1', 14, 'gitleaks:r')]


MB = 1024 * 1024


def test_check_timeouts_scale_with_the_bundle():
    assert scan.mask_timeout(0) == scan.MASK_BASE_S
    assert scan.mask_timeout(100 * MB) == pytest.approx(
        scan.MASK_BASE_S + 100 * scan.MASK_S_PER_MB)
    assert scan.scanner_timeout(0) == scan.SCANNER_BASE_S
    assert scan.scanner_timeout(100 * MB) == pytest.approx(
        scan.SCANNER_BASE_S + 100 * scan.SCANNER_S_PER_MB)
    # The fixed limits they replace stay the floor; a 1 GB bundle gets far more.
    assert scan.mask_timeout(0) >= 120 and scan.scanner_timeout(0) >= 600
    assert scan.mask_timeout(1024 * MB) > 600


def test_the_mask_rerun_gets_the_scaled_timeout(monkeypatch):
    seen, real = {}, mask.run_bytes

    def spy(data, **kwargs):
        seen['timeout'], seen['size'] = kwargs.get('timeout'), len(data)
        return real(data, **kwargs)
    monkeypatch.setattr(mask, 'run_bytes', spy)
    assert scan.scan_sections([sec('one\n' * 1000)]) == []
    assert seen['timeout'] == scan.mask_timeout(seen['size'])


def test_the_scanner_gets_the_scaled_timeout():
    seen = {}

    class Done:
        returncode = 0
        stdout = b''
        stderr = b''

    def run(argv, **kwargs):
        seen['timeout'] = kwargs.get('timeout')
        return Done()
    text = 'one\n' * 1000
    assert scan.external_hits('trufflehog', [sec(text)], run=run) == []
    assert seen['timeout'] == scan.scanner_timeout(len(text))


def test_a_failing_scanner_is_a_hit():
    class Failed:
        returncode = 2
        stdout = b''
        stderr = b'boom'
    hits = scan.external_hits('trufflehog', [sec('a\n')], run=lambda *a, **k: Failed())
    assert hits == [scan.Hit('-', '-', 0, 'trufflehog:failed')]
