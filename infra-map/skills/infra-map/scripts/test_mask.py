"""Tests for the secret mask: the Perl filter and its two rule tables.

Every secret here is fake. Real token shapes carry one `~` that `unmark` removes before use.
"""
import concurrent.futures
import os
import re
import subprocess
import time

import pytest

import mask

SECRETS = mask.HERE / 'fixtures' / 'secrets'
SALT = 'test-salt-0001'
NONCE = '0123456789abcdef'
MARK = '§'
FP = re.compile(r'SECRET:[0-9a-f]{12}')
LONG_HEX = re.compile(r'(?<![0-9A-Za-z])[0-9a-f]{20,}(?![0-9A-Za-z])')


def unmark(text):
    """Remove the first `~` of each line: the marker that keeps token shapes inert."""
    return '\n'.join(line.replace('~', '', 1) for line in text.split('\n'))


def expected(row, kind):
    """The sample as the mask must leave it: `expect` with its `§` filled."""
    sample = row['sample']
    if kind in mask.STATE_KINDS:
        assert row['expect'] == sample, row['id']
        return sample
    pre, post = row['expect'].split(MARK)
    assert len(pre) + len(post) < len(sample), row['id']
    assert sample.startswith(pre) and sample.endswith(post), row['id']
    secret = sample[len(pre):len(sample) - len(post)]
    fill = 'REDACTED' if kind == 'blank' else 'SECRET:' + mask.fingerprint(SALT, secret)
    return pre + fill + post


def token_rows():
    rows = mask.read_table(mask.TOKENS, mask.TOKEN_COLUMNS)
    for row in rows:
        assert row['sample'].count('~') >= 1, row['id']
        row['sample'] = row['sample'].replace('~', '', 1)
    return rows


def param_rows():
    return mask.read_table(mask.PARAMS, mask.PARAM_COLUMNS)


def planted():
    return unmark((SECRETS / 'planted.txt').read_text(encoding='utf-8'))


def harmless():
    return (SECRETS / 'harmless.txt').read_text(encoding='utf-8')


def run(text, **kw):
    kw.setdefault('salt', SALT)
    kw.setdefault('nonce', NONCE)
    return mask.run_mask(text, **kw)


def pem(kind, body):
    """A fake PEM block, its armour built here so no file holds a key-shaped header."""
    head = '-----BEGIN ' + (kind + ' ' if kind else '') + 'PRIVATE' + ' KEY-----'
    return '\n'.join([head, *body, head.replace('BEGIN', 'END')])


def check_rows(rows, kind_of, params, tokens):
    failures = []
    for row in rows:
        if kind_of(row) in mask.STATE_KINDS + mask.STDIN_KINDS:
            continue  # these rows alone mask nothing; their own tests cover them
        rules = mask.rules_text(params=params(row), tokens=tokens(row))
        got = run(row['sample'] + '\n', mode='named', rules=rules)
        if got != expected(row, kind_of(row)) + '\n':
            failures.append(row['id'])
    assert not failures, failures
    rows = [row for row in rows if kind_of(row) not in mask.STATE_KINDS + mask.STDIN_KINDS]
    joined = ''.join(row['sample'] + '\n' for row in rows)
    want = [expected(row, kind_of(row)) for row in rows]
    got = run(joined, mode='named').split('\n')[:-1]
    assert [r['id'] for r, g, w in zip(rows, got, want) if g != w] == []


def test_every_params_row_masks_its_sample():
    rows = param_rows()
    assert len(rows) >= 60
    check_rows(rows, lambda r: r['kind'], lambda r: [r], lambda r: [])


def test_every_tokens_row_masks_its_sample():
    rows = token_rows()
    assert len(rows) >= 35
    check_rows(rows, lambda r: 'token', lambda r: [], lambda r: [r])


def test_blank_rows_give_redacted():
    rows = [r for r in param_rows() if r['kind'] == 'blank']
    assert len(rows) >= 3
    for row in rows:
        got = run(row['sample'] + '\n', mode='named')
        assert 'REDACTED' in got and 'SECRET:' not in got, row['id']


def test_fingerprint_is_salted():
    line = 'PGPASSWORD=PLANTED_salt\n'
    one = run(line, salt='salt-one')
    two = run(line, salt='salt-two')
    assert one != two
    assert run(line, salt='salt-one') == one
    assert one == 'PGPASSWORD=SECRET:' + mask.fingerprint('salt-one', 'PLANTED_salt') + '\n'
    assert len(mask.fingerprint('s', 'x')) == 12


def test_equal_secrets_share_a_fingerprint():
    got = run('mysql -uroot -pPLANTED_eq db\nPGPASSWORD=PLANTED_eq\n')
    fps = FP.findall(got)
    assert len(fps) == 2 and fps[0] == fps[1]
    assert fps[0] == 'SECRET:' + mask.fingerprint(SALT, 'PLANTED_eq')


@pytest.mark.parametrize('kind', ['RSA', 'OPENSSH', 'EC', 'ENCRYPTED'])
def test_key_blocks_collapse(kind):
    body = ['PLANTED_KEYLINE0001abcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJ',
            'PLANTED_KEYLINE0002abcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJ', 'PLANTED_==']
    text = 'before\n' + pem(kind, body) + '\nafter\n'
    fp = mask.fingerprint(SALT, '\n'.join(body))
    assert run(text, mode='named') == f'before\nSECRET:{fp}\nafter\n'


@pytest.mark.parametrize('tag', ['key', 'tls-auth', 'tls-crypt', 'auth-user-pass'])
def test_openvpn_blocks_collapse(tag):
    body = ['PLANTED_vpn_line_one', 'PLANTED_vpn_line_two']
    text = f'remote vpn.example 1194\n<{tag}>\n' + '\n'.join(body) + f'\n</{tag}>\nverb 3\n'
    fp = mask.fingerprint(SALT, '\n'.join(body))
    want = f'remote vpn.example 1194\n<{tag}>SECRET:{fp}</{tag}>\nverb 3\n'
    assert run(text, mode='named') == want


def test_other_key_forms_collapse():
    putty = 'Encryption: none\nPrivate-Lines: 2\nPLANTED_putty1\nPLANTED_putty2\nPrivate-MAC: 00\n'
    fp = mask.fingerprint(SALT, 'PLANTED_putty1\nPLANTED_putty2')
    assert run(putty, mode='named') == (
        f'Encryption: none\nPrivate-Lines: SECRET:{fp}\nPrivate-MAC: 00\n')
    inline = '{"type": "x", "private_key": "' + pem('', ['PLANTED_inline']).replace(
        '\n', '\\n') + '\\n", "id": 1}'
    got = run(inline + '\n', mode='named')
    assert 'PLANTED' not in got and got.startswith('{"type": "x", "private_key": "SECRET:')
    cut = 'x\n' + pem('RSA', ['PLANTED_cut']).rsplit('\n', 1)[0] + f'\n@@IM1 {NONCE} done S0\n'
    assert run(cut) == 'x\nSECRET:' + mask.fingerprint(SALT, 'PLANTED_cut') + (
        f'\n@@IM1 {NONCE} done S0\n')


def secret_fp(secret):
    return 'SECRET:' + mask.fingerprint(SALT, secret)


@pytest.mark.parametrize('line,secret,want', [
    ("sshpass -p 'PLANTED_a two words' ssh host", 'PLANTED_a two words',
     "sshpass -p '{}' ssh host"),
    ('mysqldump --password="PLANTED_b with space" db', 'PLANTED_b with space',
     'mysqldump --password="{}" db'),
    ('{"db_password": "PLANTED_c x y", "user": "app"}', 'PLANTED_c x y',
     '{{"db_password": "{}", "user": "app"}}'),
    ('mysqldump -u root \\\n  -pPLANTED_d db', 'PLANTED_d', 'mysqldump -u root \\\n  -p{} db'),
    ('sshpass \\\n  -p PLANTED_g ssh host', 'PLANTED_g', 'sshpass \\\n  -p {} ssh host'),
    ('PGPASSWORD=PLANTED_e\r', 'PLANTED_e', 'PGPASSWORD={}\r'),
    ('password = PLANTED_h two words', 'PLANTED_h two words', 'password = {}'),
    ("mysql -p'PLANTED_i' -e 'select 1'", 'PLANTED_i', "mysql -p'{}' -e 'select 1'"),
])
def test_awkward_forms_are_masked(line, secret, want):
    got = run(line + '\n', mode='named')
    assert got == want.format(secret_fp(secret)) + '\n'


def history_section(probe):
    """Two history files in one section, the first ending inside an open here-document."""
    return [f'@@IM1 {NONCE} begin {probe} full', '## file /root/.bash_history',
            'mysql -uroot shop <<EOF', 'select PLANTED_n;', '## file /home/ann/.bash_history',
            'ls /srv', f'@@IM1 {NONCE} end {probe} ok 0 5 -', 'after']


def test_an_open_here_document_hides_at_most_the_rest_of_its_history_file():
    got = run('\n'.join(history_section('base.histories')) + '\n').splitlines()
    assert 'PLANTED' not in '\n'.join(got)
    assert got[:3] == history_section('base.histories')[:3]
    assert got[3].startswith('SECRET:')
    assert got[4:] == history_section('base.histories')[4:]


def test_a_file_header_in_another_probe_keeps_the_here_document_open():
    lines = history_section('t.ok')
    got = run('\n'.join(lines) + '\n').splitlines()
    assert 'ls /srv' not in got and 'PLANTED' not in '\n'.join(got)
    assert got[-2:] == lines[-2:]  # a marker still ends it


@pytest.mark.parametrize('mode', ['full', 'named'])
@pytest.mark.parametrize('line', [
    '{"Healthcheck":{"Test":["CMD","mysql","-p"]},"Cmd":["mysqld"]}',
    '{"Test":["CMD","mysql","-u","root","-p"],"Interval":5000000000}',
    '{"Test":["CMD","mariadb","-p" ],"Cmd":["x"]}',
    '{"Test":["CMD","redis-cli","-a"],"Cmd":["redis-server"]}',
])
def test_a_bare_client_flag_ending_an_array_leaves_the_json_whole(line, mode):
    assert run(line + '\n', mode=mode) == line + '\n'


@pytest.mark.parametrize('mode', ['full', 'named'])
@pytest.mark.parametrize('value', ['],PLANTED_o', ',PLANTED_o', '}PLANTED_o', ' ]PLANTED_o'])
def test_a_shell_quoted_password_that_starts_like_json_is_masked(value, mode):
    line = f'mysql -uroot -p"{value}" shop'
    got = run(line + '\n', mode=mode)
    assert got == f'mysql -uroot -p"{secret_fp(value)}" shop\n'


@pytest.mark.parametrize('line, secret, want', [
    ('{"Test":["CMD","mysql","-p","PLANTED_j"],"Cmd":["x"]}', 'PLANTED_j',
     '{{"Test":["CMD","mysql","-p","{}"],"Cmd":["x"]}}'),
    ('{"Test":["CMD","mysql","-pPLANTED_k"],"Cmd":["x"]}', 'PLANTED_k',
     '{{"Test":["CMD","mysql","-p{}"],"Cmd":["x"]}}'),
    ('{"Cmd":["redis-cli","-a","PLANTED_l","ping"]}', 'PLANTED_l',
     '{{"Cmd":["redis-cli","-a","{}","ping"]}}'),
    ('mysql -h db -p"PLANTED_m" shop', 'PLANTED_m', 'mysql -h db -p"{}" shop'),
])
def test_json_client_flags_with_a_value_stay_masked(line, secret, want):
    got = run(line + '\n', mode='named')
    assert got == want.format(secret_fp(secret)) + '\n'


def test_secret_inside_a_long_line():
    line = 'x ' * 500000 + 'PGPASSWORD=PLANTED_f ' + 'y ' * 10
    got = run('head\n' + line + '\ntail\n', mode='full')
    assert 'PLANTED' not in got
    assert got.split('\n')[0] == 'head' and got.split('\n')[2] == 'tail'
    assert secret_fp('PLANTED_f') in got


# Budget: a 1 MB line masks in under 3 s (measured about 0.7 s for the worst shape below).
@pytest.mark.parametrize('line', ['x ' * 500000, 'curl ' * 200000 + ' -u a:b', 'a=b ' * 250000,
                                  '{"k": "v", ' * 90000])
def test_long_lines_stay_within_budget(line):
    start = time.monotonic()
    run(line + '\n', mode='full')
    assert time.monotonic() - start < 3.0


@pytest.mark.parametrize('mode', ['full', 'named'])
def test_planted_fixture_comes_out_clean(mode):
    text = planted()
    assert len(set(re.findall(r'PLANTED_?\d+', text))) >= 60
    got = run(text, mode=mode)
    leaks = [n for n, line in enumerate(got.split('\n'), 1) if 'PLANTED' in line.upper()]
    assert leaks == []
    hexes = set(LONG_HEX.findall(text)) - set(LONG_HEX.findall(harmless()))
    assert [h for h in hexes if h in got] == []


def test_harmless_text_is_untouched():
    text = harmless()
    assert len(text.split('\n')) >= 200
    got = run(text, mode='named')
    diff = [n for n, (a, b) in enumerate(zip(text.split('\n'), got.split('\n')), 1) if a != b]
    assert diff == [] and got == text


def test_full_mode_blanks_long_random_tokens():
    hex40 = 'c0ffee' * 6 + '1234'
    b64 = 'PLANTED_xq7Rk2Vz9mWb4Hs8Jc3Fy6Gu0'
    text = f'id {hex40} end\nvalue {b64} end\n'
    got = run(text, mode='full')
    assert got == f'id {secret_fp(hex40)} end\nvalue {secret_fp(b64)} end\n'
    assert run(text, mode='named') == text


def test_random_rule_spares_paths_but_not_their_tokens():
    path = '/usr/lib/x86_64-linux-gnu/libsystemd-shared-255.so'
    url = 'https://api.example/v1/hooks/PLANTED_q7Rk2Vz9mWb4Hs8Jc3Fy6Gu0xL'
    got = run(f'{path}\n{url}\n', mode='full')
    assert got.split('\n')[0] == path
    assert 'PLANTED' not in got and got.startswith(path + '\nhttps://api.example/v1/hooks/')


def test_named_mode_keeps_digests():
    digest = 'sha256:' + '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'
    text = f'image {digest}\n'
    assert run(text, mode='named') == text
    assert run(text, mode='full') != text


@pytest.mark.parametrize('mode', ['full', 'named'])
def test_mask_is_idempotent(mode):
    text = planted() + harmless()
    once = run(text, mode=mode)
    assert run(once, mode=mode) == once


def test_markers_pass_and_switch_mode():
    hex40 = 'ab' * 20
    lines = [f'@@IM1 {NONCE} stream S0 host', f'@@IM1 {NONCE} begin t.a named', hex40,
             f'@@IM1 {NONCE} end t.a ok 0 12 -', f'@@IM1 {NONCE} begin t.b full', hex40,
             f'@@IM1 {NONCE} end t.b ok 0 3 -', f'@@IM1 ffffffffffffffff begin t.c named',
             hex40, f'@@IM1 {NONCE} done S0']
    got = run('\n'.join(lines) + '\n', mode='full').split('\n')
    masked = secret_fp(hex40)
    assert got[:-1] == lines[:5] + [masked] + lines[6:8] + [masked, lines[9]]


def test_wire_format():
    long_line = 'w' * 9000
    text = f'one\n{long_line}\n\nPGPASSWORD=PLANTED_w\nlast\n'
    plain = run(text)
    wire = run(text, tag='S2')
    records = wire.split('\n')
    assert records[-1] == ''
    rebuilt, piece = [], ''
    for record in records[:-1]:
        assert len(record.encode()) + 1 <= 4000
        assert record[:4] in ('S2.\t', 'S2+\t')
        piece += record[4:]
        if record[2] == '.':
            rebuilt.append(piece + '\n')
            piece = ''
    assert piece == '' and ''.join(rebuilt) == plain
    assert sum(r.startswith('S2+') for r in records) == 2


def test_binary_bytes_do_not_break_the_filter():
    data = b'\x00\x01\xff\xfe bin\nPGPASSWORD=PLANTED_bin\xff\n\x80\x81 tail \x00\n'
    got = mask.run_bytes(data, salt=SALT, mode='full')
    assert b'PLANTED' not in got
    assert got.startswith(b'\x00\x01\xff\xfe bin\n') and got.endswith(b'\x80\x81 tail \x00\n')


def test_tables_fit_the_size_limits():
    assert len(mask.rules_text().encode()) <= 100000
    assert len(mask.mask_source().encode()) <= 100000


def test_sha256sum_fallback():
    text = planted() + 'PGPASSWORD=PLANTED_fallback\n'
    assert run(text, env={'IM_NO_DIGEST': '1'}) == run(text)


def test_rule_with_a_stray_group_is_refused():
    bad = {'id': 'bad', 'kind': 'flag', 'regex': r'(x)(?<s>y)', 'sample': '', 'expect': ''}
    with pytest.raises(ValueError):
        mask.rules_text(params=[bad], tokens=[])
    with pytest.raises(ValueError):
        mask.rules_text(params=[dict(bad, regex='x', kind='flag')], tokens=[])
    with pytest.raises(ValueError):
        mask.rules_text(params=[dict(bad, regex='(?<s>x)', kind='odd')], tokens=[])


def _filter(env, pass_fds=()):
    full = {'PATH': '/usr/bin:/bin', 'IM_RULES': mask.rules_text(), **env}
    return subprocess.run(['perl', '-e', mask.mask_source()], input=b'PGPASSWORD=PLANTED_x\n',
                          env=full, capture_output=True, timeout=60, pass_fds=pass_fds,
                          check=False)


def test_salt_comes_only_on_its_fd():
    assert _filter({'IM_SALT': SALT}).returncode != 0
    assert _filter({}).returncode != 0
    assert _filter({'IM_SALT_FD': '4'}).returncode != 0
    assert _filter({'IM_SALT_FD': 'x'}).returncode != 0
    read, write = os.pipe()
    os.write(write, SALT.encode())
    os.close(write)
    try:
        refused = _filter({'IM_SALT_FD': str(read), 'IM_SALT': SALT}, (read,))
    finally:
        os.close(read)
    assert refused.returncode != 0 and refused.stdout == b''
    read, write = os.pipe()
    os.write(write, SALT.encode())
    os.close(write)
    try:
        good = _filter({'IM_SALT_FD': str(read)}, (read,))
    finally:
        os.close(read)
    assert good.returncode == 0
    fp = mask.fingerprint(SALT, 'PLANTED_x')
    assert good.stdout == f'PGPASSWORD=SECRET:{fp}\n'.encode()


def test_filter_fails_closed():
    with pytest.raises(RuntimeError):
        run('x\n', salt='')
    with pytest.raises(RuntimeError):
        run('x\n', rules='flag\tbroken\t(?<s>[\n')


def test_filter_touches_no_file():
    src = mask.mask_source()
    assert not re.search(r'\b(?:open|sysopen|mkdir|unlink|rename|truncate)\s*\(', src)
    assert not re.search(r'\bopen\s+[A-Za-z$]', src)


def test_row_ids_are_unique():
    ids = [r['id'] for r in param_rows()] + [r['id'] for r in token_rows()]
    assert len(ids) == len(set(ids))


# Fix round 1: the forms the review found leaking, each with its exact output.
@pytest.mark.parametrize('line,secret', [
    ('echo PLANTED_a1 | sudo -S apt-get update', 'PLANTED_a1'),
    ("printf 'PLANTED_a2\\n' | sudo -S systemctl restart nginx", 'PLANTED_a2\\n'),
    ('sudo -S ls /root <<< PLANTED_a3', 'PLANTED_a3'),
    ('echo PLANTED_a4 | docker login -u ci --password-stdin r.example', 'PLANTED_a4'),
    ("mysqladmin -uroot password 'PLANTED_a5'", 'PLANTED_a5'),
    ("ssh-keygen -N 'PLANTED_a6' -f k", 'PLANTED_a6'),
    ('redis-cli -h h AUTH PLANTED_a7', 'PLANTED_a7'),
    ('mkpasswd -m sha-512 PLANTED_a8', 'PLANTED_a8'),
    ('openssl passwd -6 PLANTED_a9', 'PLANTED_a9'),
    ('proxy_set_header Authorization "Basic PLANTED_b1";', 'Basic PLANTED_b1'),
    ('    proxy_set_header X-Api-Key PLANTED_b2;', 'PLANTED_b2'),
    ('add_header Set-Cookie "sid=PLANTED_b3";', 'sid=PLANTED_b3'),
    ('RequestHeader set Authorization "Basic PLANTED_b4"', 'Basic PLANTED_b4'),
    (': PSK "PLANTED_b5"', 'PLANTED_b5'),
    ('[smtp.example]:587 relay:PLANTED_b6', 'PLANTED_b6'),
    ('*.mail.example:relay:PLANTED_b7', 'PLANTED_b7'),
    ('vpnuser * PLANTED_b8 *', 'PLANTED_b8'),
    ('user default on >PLANTED_b9 ~* +@all', 'PLANTED_b9'),
    ('"app" "PLANTED_c1"', 'PLANTED_c1'),
    ('poll mx.example user "bob" password "PLANTED_c2"', 'PLANTED_c2'),
    ("CREATE\\040USER\\040'a'@'%'\\040IDENTIFIED\\040BY\\040'PLANTED_c3';", 'PLANTED_c3'),
    ('{"name": "DB_PASSWORD", "value": "PLANTED_c4"}', 'PLANTED_c4'),
    ('<name>fs.s3a.secret.key</name><value>PLANTED_c5</value>', 'PLANTED_c5'),
    ('svc:!$6$PLANTED_c6$abc:19700:0:99999:7:::', '!$6$PLANTED_c6$abc'),
    ('bob@mail.example:$apr1$PLANTED_c7$abc', '$apr1$PLANTED_c7$abc'),
    ('DB_KEY=PLANTED_c8', 'PLANTED_c8'),
    ('cd /x && ACCESS_KEY=PLANTED_c9 ./run', 'PLANTED_c9'),
    ('db_pw: PLANTED_d1', 'PLANTED_d1'),
    ('DB_PASSWORD=xREDACTEDy', 'xREDACTEDy'),
])
def test_review_forms_are_masked(line, secret):
    want = line.replace(secret, secret_fp(secret), 1) + '\n'
    for mode in ('named', 'full'):
        assert run(line + '\n', mode=mode) == want


def test_command_substitution_is_one_value():
    got = run('useradd -p $(openssl passwd -6 PLANTED_d2) bob\n', mode='named')
    assert 'PLANTED' not in got and got.endswith(' bob\n')


def test_repeated_flags_of_one_command():
    got = run('ssh-keygen -p -P PLANTED_d3 -N PLANTED_d4 -f k\n', mode='named')
    assert got == f"ssh-keygen -p -P {secret_fp('PLANTED_d3')} -N {secret_fp('PLANTED_d4')} -f k\n"
    assert run('sshpass -p PLANTED_d5 ssh -p 23 h\n').endswith(' ssh -p 23 h\n')


def test_yaml_block_scalars():
    text = 'db:\n  password: |\n    PLANTED_y1 one\n\n    PLANTED_y1 two\n  user: app\n'
    fp = mask.fingerprint(SALT, '    PLANTED_y1 one\n\n    PLANTED_y1 two')
    assert run(text, mode='named') == f'db:\n  password: |\n    SECRET:{fp}\n  user: app\n'
    vault = 'pw_x: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  3331\nnext: 1\n'
    got = run(vault, mode='named')
    assert '3331' not in got and got.endswith('\nnext: 1\n')
    cut = f'secret_key: >-\n  PLANTED_y2\n@@IM1 {NONCE} done S0\n  indented after\n'
    assert run(cut, mode='named') == (
        f'secret_key: >-\n  {secret_fp("  PLANTED_y2")}\n@@IM1 {NONCE} done S0\n'
        '  indented after\n')


@pytest.mark.parametrize('text', [
    '{\n  "name": "DB_PASSWORD",\n  "value": "PLANTED_p1"\n}\n',
    '- name: API_TOKEN\n  value: PLANTED_p1\n',
    '<property>\n  <name>x.secret.key</name>\n  <description>d</description>\n'
    '  <value>PLANTED_p1</value>\n</property>\n',
])
def test_name_value_pairs_across_lines(text):
    got = run(text, mode='named')
    assert got == text.replace('PLANTED_p1', secret_fp('PLANTED_p1'))


def test_value_rows_need_a_credential_name():
    text = '- name: LOG_LEVEL\n  value: debug\n- name: DB_PASSWORD\n  a: 1\n  b: 2\n  c: 3\n'
    text += '  value: late\n'
    assert run(text, mode='named') == text


def test_orphan_key_material():
    body = ['PLANTEDb64line' + 'A' * 50, 'PLANTEDb64line' + 'B' * 50, 'PLANTEDend==']
    end = pem('RSA', ['x']).split('\n')[-1]
    split = (f'@@IM1 {NONCE} end t.a ok 0 1 cut\n@@IM1 {NONCE} begin t.b named\n'
             + '\n'.join(body) + '\n' + end + '\nafter\n')
    got = run(split, mode='named')
    fp = mask.fingerprint(SALT, '\n'.join(body))
    assert got.endswith(f'begin t.b named\nSECRET:{fp}\nafter\n')
    tail = 'PLANTEDtail==\n' + end + '\n'
    assert run(tail, mode='named') == secret_fp('PLANTEDtail==') + '\n'
    run2 = '\n'.join(body[:2]) + '\nnext\n'
    assert run(run2, mode='named') == secret_fp('\n'.join(body[:2])) + '\nnext\n'


def test_public_armor_and_digests_stay():
    line = 'MIIB' + 'Q' * 60
    cert = ('-----BEGIN CERTIFICATE-----\n' + line + '\n' + line + '\nMIIB==\n'
            '-----END CERTIFICATE-----\n')
    ids = ''.join(('%064x' % (n * 7919)) + '\n' for n in range(1, 4))
    assert run(cert + ids, mode='named') == cert + ids


def test_anchored_rules_after_a_continuation():
    got = run('x = C:\\\ndb:5432:*:app:PLANTED_m1\n', mode='named')
    assert got == f'x = C:\\\ndb:5432:*:app:{secret_fp("PLANTED_m1")}\n'


@pytest.mark.parametrize('line', ['mysql:8.0.40', 'nginx:1.25-alpine', 'nginx:latest',
                                  'sha256:' + 'ab' * 32, '127.0.0.1:3306', 'root:root',
                                  'SSH_KEY_PATH=/root/.ssh/id_ed25519', 'tls_key: ./certs/a.pem'])
def test_named_mode_keeps_image_refs_and_paths(line):
    assert run(line + '\n', mode='named') == line + '\n'


# Fix round 2.
@pytest.mark.parametrize('line,secret', [
    ('{"Key": "DB_PASSWORD", "Value": "PLANTED_e1"}', 'PLANTED_e1'),
    ('{"key": "app/db/password", "flags": 0, "value": "PLANTED_e2"}', 'PLANTED_e2'),
    ('{"name": "DB_PASSWORD", "slotSetting": false, "value": "PLANTED_e3"}', 'PLANTED_e3'),
    ('{"value": "PLANTED_e4", "slotSetting": true, "name": "API_TOKEN"}', 'PLANTED_e4'),
    ('{"name": "DB_PASSWORD", "value": ["PLANTED_e5"]}', 'PLANTED_e5'),
    ('yes PLANTED_e6 | passwd bob', 'PLANTED_e6'),
    ('echo PLANTED_e7 | openssl passwd -6 -stdin', 'PLANTED_e7'),
    ('echo PLANTED_e8 | htpasswd -i /etc/nginx/.htpasswd admin', 'PLANTED_e8'),
    ('echo PLANTED_e9 | mkpasswd -s -m sha-512', 'PLANTED_e9'),
    ('echo PLANTED_f1 | sshpass ssh host uptime', 'PLANTED_f1'),
    ('vpnuser pptpd PLANTED_f2 *', 'PLANTED_f2'),
    ('mx1:relay:PLANTED_f3', 'PLANTED_f3'),
    ('127.0.0.1:6379> AUTH PLANTED_f4', 'PLANTED_f4'),
    ('AUTH PLANTED_f5', 'PLANTED_f5'),
    ('<key>SMTPPassword</key><string>PLANTED_f6</string>', 'PLANTED_f6'),
])
def test_round_two_forms_are_masked(line, secret):
    want = line.replace(secret, secret_fp(secret), 1) + '\n'
    for mode in ('named', 'full'):
        assert run(line + '\n', mode=mode) == want


@pytest.mark.parametrize('line', ['{"Key": "Name", "Value": "web-1"}',
                                  '"Tags": [{"Key": "Owner", "Value": "ops"}],',
                                  '<key>CFBundleIdentifier</key><string>org.example.app</string>',
                                  'Thread(s) per core:              2',
                                  'RequestHeader set X-Request-Id "abc"'])
def test_pair_labels_are_not_credentials(line):
    assert run(line + '\n', mode='named') == line + '\n'


@pytest.mark.parametrize('line', [
    'alice:1000:1000:/home/alice:/bin/bash',
    'root:0:0:/root:/bin/sh',
    'nobody:65534:65534:/nonexistent:/usr/sbin/nologin',
    'svc-backup:998:998::/bin/false',
    'libkeyutils1:amd64\t1.6.3-2\tkeyutils\t1.6.3-2\tii ',
    'libpam-pwquality:arm64\t1:1.4.5-1\tlibpwquality\t1:1.4.5-1\tii ',
    'libsecret-1-0:i386\t0.20.5-3\tlibsecret\t0.20.5-3\tii ',
])
def test_passwd_lines_and_dpkg_rows_are_not_credentials(line):
    for mode in ('named', 'full'):
        assert run(line + '\n', mode=mode) == line + '\n'


@pytest.mark.parametrize('line,secret', [
    ('localhost:5432:appdb:appuser:PLANTED_p1', 'PLANTED_p1'),
    ('*:*:*:postgres:PLANTED_p2', 'PLANTED_p2'),
    ('db.example.org:5432:shop:shop_rw:PLANTED_p3\\:x', 'PLANTED_p3\\:x'),
    ('192.0.2.7:6432:*:report:/PLANTED_p4', '/PLANTED_p4'),
    ('api_key:PLANTED_k1', 'PLANTED_k1'),
    ('secret:i386', 'i386'),
    ('password:\tPLANTED_k2', 'PLANTED_k2'),
    ('auth_token:PLANTED_k3\tsecond', 'PLANTED_k3\tsecond'),
])
def test_pgpass_lines_and_bare_colon_secrets_still_mask(line, secret):
    want = line.replace(secret, secret_fp(secret), 1) + '\n'
    for mode in ('named', 'full'):
        assert run(line + '\n', mode=mode) == want


@pytest.mark.parametrize('line', [
    '-\t-\t0\t-',
    '-\t-\t3\t-',
    'app-env\t/var/www/x/.env\t1\t192.0.2.10:3306',
    'socket\t-\t0\t/run/mysqld/mysqld.sock',
])
def test_db_sidecar_login_rows_are_not_chap_secrets(line):
    for mode in ('named', 'full'):
        assert run(line + '\n', mode=mode) == line + '\n'


@pytest.mark.parametrize('line,secret', [
    ('vpnuser pptpd PLANTED_c1 *', 'PLANTED_c1'),
    ('vpnuser * PLANTED_c2 *', 'PLANTED_c2'),
    ('"bob" * "PLANTED_c3" 192.0.2.5', 'PLANTED_c3'),
    ('alice\tl2tpd\tPLANTED_c4\t-', 'PLANTED_c4'),
    ('carol l2tpd PLANTED_c5 198.51.100.0/24', 'PLANTED_c5'),
])
def test_chap_secrets_lines_still_mask(line, secret):
    want = line.replace(secret, secret_fp(secret), 1) + '\n'
    for mode in ('named', 'full'):
        assert run(line + '\n', mode=mode) == want


@pytest.mark.parametrize('head,body,term', [
    ('sudo -S apt update <<EOF', ['PLANTED_h1'], 'EOF'),
    ("cat <<'EOF' | passwd --stdin bob", ['PLANTED_h2'], 'EOF'),
    ('mysql -uroot <<-SQL', ["\tALTER USER a IDENTIFIED BY 'PLANTED_h3';"], '\tSQL'),
    ('sshpass ssh host <<"END"', ['PLANTED_h4', 'second'], 'END'),
])
def test_here_documents_are_masked(head, body, term):
    text = f'{head}\n' + '\n'.join(body) + f'\n{term}\nafter\n'
    got = run(text, mode='named')
    assert got == f'{head}\n{secret_fp(chr(10).join(body))}\n{term}\nafter\n'


def test_here_document_state_resets_at_a_marker():
    text = f'sudo -S ls <<EOF\nPLANTED_h5\n@@IM1 {NONCE} done S0\nvisible\n'
    assert run(text, mode='named') == (
        f'sudo -S ls <<EOF\n{secret_fp("PLANTED_h5")}\n@@IM1 {NONCE} done S0\nvisible\n')
    plain = 'cat <<EOF > /etc/motd\nWelcome\nEOF\n'
    assert run(plain, mode='named') == plain


def test_armor_does_not_hide_a_key_tail():
    longs = ['PLANTEDarmor' + c * 52 for c in 'AB']
    end = pem('RSA', ['x']).split('\n')[-1]
    text = ('-----BEGIN CERTIFICATE-----\nMIIBcut\n' + '\n'.join(longs)
            + '\nPLANTEDtail==\n' + end + '\n')
    got = run(text, mode='named')
    assert 'PLANTED' not in got and got.startswith('-----BEGIN CERTIFICATE-----\nMIIBcut\n')


def _budget_lines(sample):
    """Two 1 MB lines: the sample's first word repeated, and the sample repeated."""
    word = (sample.split() or [sample])[0]
    return [((unit + ' ') * (1000000 // (len(unit) + 1) + 1))[:1000000]
            for unit in (word, sample)]


def test_every_row_is_linear_on_a_1_mb_line():
    """Budget: 5 s per 1 MB line for every row of both tables (measured worst in the report)."""
    jobs = [(r['id'], line) for r in param_rows() + token_rows()
            for line in _budget_lines(r['sample'])]
    shapes = ['poll user ', 'poll pass ', 'echo a ', "more_set_headers -s 'X-Api-Key: ",
              '$(', '- name: DB_PASSWORD value: x ', 'user ', '(echo a; ',
              'echo a | ', 'echo a | passwd ', '| sudo ', 'sudo -S x <<a ', "'a | b' ", '"',
              '$(a | b ', 'echo "$(a | b)" | ', 'ssh h ', '| ssh h x ', 'x | sudo -u ', '{ ',
              "echo 'a | ", '`a | b` | passwd ', 'passwd <<< a | ', '<<a | passwd ', 'x <<a ',
              "'a|b'", '<(a) | passwd ', 'if x | passwd; then ', 'echo a | ssh h "sudo -S x"; ']
    jobs += [('shape ' + unit, (unit * (1000000 // len(unit) + 1))[:1000000]) for unit in shapes]

    def timed(job):
        start = time.monotonic()
        run(job[1] + '\n', mode='full')
        return time.monotonic() - start, job[0]

    workers = max(1, (os.cpu_count() or 2) // 2)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(timed, jobs))
    assert [(rid, round(t, 1)) for t, rid in results if t >= 5.0] == []


# Fix round 3.
@pytest.mark.parametrize('head,term', [
    ('sudo -S ls <<\\EOF', 'EOF'),
    ("passwd bob <<'END-PW'", 'END-PW'),
    ('sudo -S tee /x <<E"O"F', 'EOF'),
    ('passwd bob <<END.PW', 'END.PW'),
    ('passwd bob << "two"', 'two'),
    ('passwd bob <<-EOF', '\t\tEOF'),
])
def test_every_here_document_terminator_form(head, term):
    text = f'{head}\nPLANTED_t1\n{term}\nafter\n'
    assert run(text, mode='named') == f'{head}\n{secret_fp("PLANTED_t1")}\n{term}\nafter\n'


def test_two_here_documents_on_one_line():
    text = 'sudo -S ls <<A 3<<B\nPLANTED_t2\nA\nPLANTED_t3\nB\nafter\n'
    want = (f'sudo -S ls <<A 3<<B\n{secret_fp("PLANTED_t2")}\nA\n{secret_fp("PLANTED_t3")}'
            '\nB\nafter\n')
    assert run(text, mode='named') == want


def test_here_document_after_a_continuation():
    text = 'sudo -S apt \\\n  update <<EOF\nPLANTED_t4\nEOF\n'
    assert run(text, mode='named') == (
        f'sudo -S apt \\\n  update <<EOF\n{secret_fp("PLANTED_t4")}\nEOF\n')


def test_long_here_document_is_masked_to_its_terminator():
    """Only the terminator or a marker ends a body; it leaves as one line per 200 lines."""
    body = [f'line {n}' for n in range(250)] + ['PLANTED_t5 at line 251']
    text = 'sudo -S ls <<EOF\n' + '\n'.join(body) + '\nEOF\nafter\n'
    cut = 'sudo -S ls <<EOF\n' + '\n'.join(body) + f'\n@@IM1 {NONCE} done S0\nafter\n'
    chunks = [secret_fp('\n'.join(body[:200])), secret_fp('\n'.join(body[200:]))]
    for mode in ('named', 'full'):
        assert run(text, mode=mode).split('\n') == ['sudo -S ls <<EOF', *chunks, 'EOF', 'after', '']
        assert run(cut, mode=mode).split('\n')[1:] == [*chunks, f'@@IM1 {NONCE} done S0',
                                                       'after', '']
        once = run(text, mode=mode)
        assert run(once, mode=mode) == once


@pytest.mark.parametrize('text', [
    'mysql> SELECT 1 <<2;\n| 1 << 2 |\nvisible\n',
    "awk 'BEGIN { print 1 << 2 }' | mysql -N\nvisible\n",
    'cat > /etc/mysql/conf.d/x.cnf <<EOF\n[mysqld]\nEOF\n',
])
def test_no_false_here_document(text):
    assert run(text, mode='named') == text


def test_pair_with_a_nested_object_between():
    line = '{"name": "DB_PASSWORD", "meta": {"a": {"b": 2}}, "value": "PLANTED_t6"}\n'
    assert run(line, mode='named') == line.replace('PLANTED_t6', secret_fp('PLANTED_t6'))


def test_stdin_consumer_at_the_end_of_a_pipeline():
    line = 'yes PLANTED_t7 | head -n 2 | passwd bob\n'
    assert run(line, mode='named') == line.replace('PLANTED_t7', secret_fp('PLANTED_t7'))


@pytest.mark.parametrize('text,masked', [
    ('- name: KEYCLOAK_URL\n  value: https://sso.example/auth\n', False),
    ('- name: AUTHOR\n  value: ops-team\n', False),
    ('{"name": "MONKEY_COUNT", "value": "3"}\n', False),
    ('- name: SMTPPassword\n  value: PLANTED_t8\n', True),
    ('{"name": "clientSecret", "value": "PLANTED_t8"}\n', True),
    ('{"name": "fs.s3a.secret.key", "value": "PLANTED_t8"}\n', True),
    ('- name: API_KEY\n  value: PLANTED_t8\n', True),
])
def test_pair_labels_use_whole_words(text, masked):
    want = text.replace('PLANTED_t8', secret_fp('PLANTED_t8')) if masked else text
    assert run(text, mode='named') == want


# Fix round 4: one stdin rule for consumer pipelines.
def test_every_stdin_row_masks_its_sample():
    """Each row masks its sample with the other kinds loaded, and nothing masks without it."""
    rows = [r for r in param_rows() if r['kind'] in mask.STDIN_KINDS]
    assert {r['kind'] for r in rows} == set(mask.STDIN_KINDS)
    for row in rows:
        others = [r for r in rows if r['kind'] != row['kind']]
        sample = row['sample'] + '\n'
        with_row = mask.rules_text(params=others + [row], tokens=[])
        assert run(sample, mode='named', rules=with_row) == expected(row, 'pos') + '\n', row['id']
        without = mask.rules_text(params=others, tokens=[])
        assert run(sample, mode='named', rules=without) == sample, row['id']


@pytest.mark.parametrize('line,secrets', [
    ("printf '%s\\n%s\\n' PLANTED_r1 PLANTED_r1 | passwd bob", ['%s\\n%s\\n', 'PLANTED_r1']),
    ('printf "%s\\n" PLANTED_r2 PLANTED_r2 | passwd bob', ['%s\\n', 'PLANTED_r2']),
    ("printf 'pw=%s\\n' PLANTED_r3 | passwd --stdin bob", ['pw=%s\\n', 'PLANTED_r3']),
    ("printf 'PLANTED_r4\\n' | tr -d '\\r' | /usr/sbin/chpasswd", ['PLANTED_r4\\n']),
    ('yes PLANTED_r5 | head -2 | passwd', ['PLANTED_r5']),
    ('echo PLANTED_r6 | /usr/bin/sudo -S ls', ['PLANTED_r6']),
    ('echo PLANTED_r7 | "sudo" -S ls', ['PLANTED_r7']),
    ('echo PLANTED_r8 | env LC_ALL=C sudo -S ls', ['PLANTED_r8']),
    ('echo PLANTED_r9 | command sudo -S ls', ['PLANTED_r9']),
    ('echo PLANTED_s1 | nice -n 5 nohup passwd bob', ['PLANTED_s1']),
    ('echo PLANTED_s2 | sudo -u root passwd bob', ['PLANTED_s2']),
    ('echo PLANTED_s3 | ssh host sudo -S ls', ['PLANTED_s3']),
    ("echo PLANTED_s4 | ssh host 'sudo -S ls'", ['PLANTED_s4']),
    ("bash -c 'echo PLANTED_s5 | sudo -S ls'", ['PLANTED_s5']),
    ('RUN echo PLANTED_s6 | chpasswd', ['PLANTED_s6']),
    ('0 3 * * * root echo PLANTED_s7 | sudo -S ls', ['PLANTED_s7']),
    ('{ echo PLANTED_s8; echo PLANTED_s8; } | passwd bob', ['PLANTED_s8']),
    ('(sleep 1; echo PLANTED_s9) | smbpasswd -s -a bk', ['PLANTED_s9']),
    ('echo PLANTED_u1 | vault login -', ['PLANTED_u1']),
    ('echo PLANTED_u2 | gpg --batch --passphrase-fd 0 -c dump.sql', ['PLANTED_u2']),
    ('cat <<< PLANTED_u3 | passwd --stdin bob', ['PLANTED_u3']),
    ('/usr/bin/sudo -S ls <<< PLANTED_u4', ['PLANTED_u4']),
    ('$ sudo -S ls <<< PLANTED_u5', ['PLANTED_u5']),
    ('x=$(echo PLANTED_u6 | openssl passwd -6 -stdin)', ['PLANTED_u6']),
    ('echo PLANTED_u7 | sshpass -v ssh -l root host uptime', ['PLANTED_u7']),
    ('echo "deploy:PLANTED_u8" | chpasswd', ['deploy:PLANTED_u8']),
    ("chpasswd <<< 'deploy:PLANTED_u9'", ['deploy:PLANTED_u9']),
    ('echo PLANTED_w1 |& sudo -S ls', ['PLANTED_w1']),
    ('if echo PLANTED_w2 | sudo -S true; then date; fi', ['PLANTED_w2']),
    ('echo PLANTED_w3 | sudo sh -c "passwd --stdin bob"', ['PLANTED_w3']),
    ('echo PLANTED_w4 | (cd /srv && sudo -S ls)', ['PLANTED_w4']),
    ('sudo -S ls < <(echo PLANTED_w5)', ['PLANTED_w5']),
    ('echo PLANTED_w6 | while read p; do sudo -S ls; done', ['PLANTED_w6']),
    ('sudo -p "Password: " -S ls <<< PLANTED_w7', ['PLANTED_w7']),
    ('echo PLANTED_w8 | tee >(sudo -S ls)', ['PLANTED_w8']),
    ('ssh host "echo \\"PLANTED_w9\\" | sudo -S ls"', ['\\"PLANTED_w9\\"']),
    ('[root@web01 ~]# echo PLANTED_y1 | \\sudo -S ls', ['PLANTED_y1']),
])
def test_stdin_rule_masks_feeders(line, secrets):
    want = line
    for secret in secrets:
        want = want.replace(secret, secret_fp(secret))
    for mode in ('named', 'full'):
        assert run(line + '\n', mode=mode) == want + '\n'


@pytest.mark.parametrize('head', [
    '/usr/bin/sudo -S true <<EOF', '/usr/bin/passwd bob <<EOF', '/usr/bin/mysql -u root <<EOF',
    "cat <<'EOF' | tee /dev/null | 'passwd' --stdin bob", '"sudo" -S ls <<EOF',
    'cat <<EOF | tee /dev/null | sudo -S ls', 'sudo -S ls < /dev/null <<EOF',
    'cat <<EOF | ssh host sudo -S ls', '<<EOF sudo -S ls', 'x=$(sudo -S cat <<EOF',
    'RUN passwd bob <<EOF', 'cat <<EOF > /tmp/x; passwd --stdin bob < /tmp/x',
])
def test_here_documents_open_for_any_consumer(head):
    text = f'{head}\nPLANTED_v1\nEOF\nafter\n'
    for mode in ('named', 'full'):
        assert run(text, mode=mode) == f'{head}\n{secret_fp("PLANTED_v1")}\nEOF\nafter\n'


@pytest.mark.parametrize('text', [
    'echo hello | grep h\n',
    "printf '%s\\n' a b | sort\n",
    'cat <<EOF | grep x\nplain body\nEOF\n',
    'echo passwd | grep sudo\n',
    "echo \"$PATH\" | tr ':' '\\n' | grep 'mysql'\n",
    'echo web01 | sudo tee /etc/hostname\n',
    'ps aux | grep mysql | wc -l\n',
    'grep -c passwd /etc/group | cat\n',
    'echo done; passwd bob\n',
    'echo 3 > /proc/sys/vm/drop_caches && sudo -S true\n',
])
def test_stdin_rule_leaves_other_pipelines(text):
    assert run(text, mode='named') == text


def test_stdin_rule_is_idempotent_and_keeps_masks():
    line = "printf '%s\\n' PLANTED_x1 | ssh host 'sudo -S ls <<< PLANTED_x2'\n"
    once = run(line, mode='named')
    assert 'PLANTED' not in once and run(once, mode='named') == once
