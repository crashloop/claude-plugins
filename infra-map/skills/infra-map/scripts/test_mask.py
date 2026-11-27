"""Tests for the secret mask: the Perl filter and its two rule tables.

Every secret here is fake. Real token shapes carry one `~` that `unmark` removes before use.
"""
import re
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
        rules = mask.rules_text(params=params(row), tokens=tokens(row))
        got = run(row['sample'] + '\n', mode='named', rules=rules)
        if got != expected(row, kind_of(row)) + '\n':
            failures.append(row['id'])
    assert not failures, failures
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
