"""Tests for the access parsers: accounts, sudo, SSH keys and daemon, logins, histories."""
from facts import fact_id
from conftest import fixture_text, parse_sections, section

FP_ONE = 'SHA256:aB3+dE5/fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC'
FP_RSA = 'SHA256:Zz9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gF9eD8cB7aA6b'
FP_THREE = 'SHA256:Mm1nN2oO3pP4qQ5rR6sS7tT8uU9vV0wW1xX2yY3zZ4a'
DEPLOY_KEYS ='/home/deploy/.ssh/authorized_keys'


def _facts(probe, name=None, identity=None, **kw):
    return parse_sections([section(probe, fixture_text(name or probe), **kw)],
                          identity=identity)


def _notes(fs, probe, scope='web'):
    return fs.get(f'coverage:{scope}/{probe}')['data']['notes']


def test_accounts():
    fs = _facts('base.accounts')
    users = {fid: f['data'] for fid, f in fs.of_type('user')}
    assert users['user:web/deploy'] == {
        'uid': 1000, 'gid': 1000, 'home': '/home/deploy', 'shell': '/bin/bash',
        'can_login': True, 'groups': ['sudo', 'docker']}
    assert users['user:web/alice']['groups'] == ['sudo', 'docker']
    assert users['user:web/root']['groups'] == []
    login = {fid.split('/', 1)[1]: d['can_login'] for fid, d in users.items()}
    assert login == {'root': True, 'daemon': False, 'sync': False, 'www-data': False,
                     'backup': False, 'deploy': True, 'alice': True, 'guest': True}
    assert fs.get('user:web/deploy')['src']['probes'] == ['base.accounts']


def test_accounts_and_empty_pw_merge_into_one_user():
    fs = parse_sections([section('base.accounts', fixture_text('base.accounts')),
                         section('base.empty_pw', fixture_text('base.empty_pw'))])
    guest = fs.get('user:web/guest')
    assert guest['data']['empty_password'] is True
    assert guest['data']['uid'] == 1002
    assert guest['src']['probes'] == ['base.accounts', 'base.empty_pw']
    assert 'empty_password' not in fs.get('user:web/deploy')['data']


def test_masked_shell_is_unknown():
    fs = _facts('base.accounts', 'base.accounts.masked')
    assert fs.get('user:web/deploy')['data'] == {
        'uid': 1000, 'gid': 1000, 'home': '/home/deploy', 'shell': None,
        'can_login': None, 'groups': ['sudo']}
    assert fs.get('user:web/www-data')['data']['can_login'] is False
    assert _notes(fs, 'base.accounts') == ['passwd: masked shells: 2']


def test_nis_compat_lines_are_skipped():
    text = ('## passwd\nroot:0:0:/root:/bin/bash\n+::::\n-guest::::\n'
            '## groups\nroot:x:0:\n+:::\n')
    fs = parse_sections([section('base.accounts', text)])
    assert [fid for fid, _ in fs.of_type('user')] == ['user:web/root']


def test_sudoers():
    fs = _facts('base.sudoers')
    data = fs.get('sudoers:web')['data']
    assert data['rules'] == [
        {'file': '/etc/sudoers', 'line': 'Defaults\tenv_reset'},
        {'file': '/etc/sudoers',
         'line': 'Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"'},
        {'file': '/etc/sudoers', 'line': 'root\tALL=(ALL:ALL) ALL'},
        {'file': '/etc/sudoers', 'line': '%sudo\tALL=(ALL:ALL) ALL'},
        {'file': '/etc/sudoers', 'line': '@includedir /etc/sudoers.d'},
        {'file': '/etc/sudoers.d/deploy',
         'line': 'deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app'},
        {'file': '/etc/sudoers.d/legacy', 'line': '#include /etc/sudoers.local'}]
    assert data['changed']['/etc/sudoers'] == '2025-06-01T12:00:00'
    assert data['changed']['/etc/sudoers.d/deploy'] == '2026-11-02T14:30:05'
    assert len(data['changed']) == 8
    assert data['modes']['/etc/shadow'] == {'uid': 0, 'gid': 42, 'mode': '640'}


def test_ssh_keys():
    fs = parse_sections([section('base.accounts', fixture_text('base.accounts')),
                         section('base.ssh_keys', fixture_text('base.ssh_keys'))])
    keys = {fid: f['data'] for fid, f in fs.of_type('key')}
    rsa = keys[fact_id('key', 'web', FP_RSA, f'{DEPLOY_KEYS}#1')]
    assert rsa == {
        'file': DEPLOY_KEYS, 'line': 1, 'owner_uid': 1000, 'user': 'deploy', 'type': 'ssh-rsa',
        'bits': 3072, 'fingerprint': FP_RSA, 'options': 'from="192.0.2.0/24",no-pty'}
    root = keys[fact_id('key', 'web', FP_ONE, '/root/.ssh/authorized_keys#1')]
    assert (root['user'], root['owner_uid'], root['options']) == ('root', 0, None)
    twin = keys[fact_id('key', 'web', FP_ONE, '/home/deploy/.ssh/authorized_keys2#1')]
    assert twin['fingerprint'] == root['fingerprint'] == FP_ONE
    unknown = keys[fact_id('key', 'web', '-', f'{DEPLOY_KEYS}#4')]
    assert (unknown['type'], unknown['fingerprint'], unknown['bits']) == (None, None, None)
    assert 'unknown key line' in _notes(fs, 'base.ssh_keys')
    assert len(keys) == 5


def test_key_without_fingerprints_uses_file_and_line():
    text = fixture_text('base.ssh_keys').split('## fingerprints')[0]
    fs = parse_sections([section('base.ssh_keys', text, target='container:app')])
    fid = fact_id('key', 'web/app', '-', f'{DEPLOY_KEYS}#1')
    assert fid == f'key:web/app/-/{DEPLOY_KEYS}#1'
    data = fs.get(fid)['data']
    assert (data['fingerprint'], data['bits'], data['type']) == (None, None, 'ssh-rsa')
    assert data['user'] is None
    assert data['owner_uid'] == 1000


def test_key_options_holding_a_hash_number_stay_options():
    options = 'command="/usr/bin/run #1 --mode x",no-pty'
    text = f'## keys\nkey {DEPLOY_KEYS}#2 ssh-ed25519 {options}\n'
    fs = parse_sections([section('base.ssh_keys', text)])
    data = fs.get(fact_id('key', 'web', '-', f'{DEPLOY_KEYS}#2'))['data']
    assert (data['file'], data['type'], data['options']) == (DEPLOY_KEYS, 'ssh-ed25519',
                                                             options)


def test_sshd():
    fs = _facts('base.sshd')
    data = fs.get('sshd:web')['data']
    assert data['running'] is True
    assert data['installed'] is True
    settings = data['settings']
    assert settings['port'] == '22'
    assert settings['permitrootlogin'] == 'without-password'
    assert settings['listenaddress'] == ['0.0.0.0:22', '[::]:22']
    assert settings['acceptenv'] == ['LANG', 'LC_*']
    assert settings['subsystem'] == 'sftp /usr/lib/openssh/sftp-server'
    assert len(settings) == 9


def test_sshd_not_installed_and_no_pgrep():
    text = '## sshd -T\nnot installed\n## running unsupported: no pgrep\n'
    data = parse_sections([section('base.sshd', text)]).get('sshd:web')['data']
    assert data == {'installed': False, 'running': None, 'settings': {}}
    stopped = ('## sshd -T\nMissing privilege separation directory: /run/sshd\nport 22\n'
               'sshd: no hostkeys available\n## running\nnot running\n')
    fs = parse_sections([section('base.sshd', stopped)])
    data = fs.get('sshd:web')['data']
    assert data['running'] is False
    assert data['settings'] == {'port': '22'}
    assert 'unread sshd -T line' in _notes(fs, 'base.sshd')


def test_auth_log():
    fs = _facts('base.auth_log', identity='base.identity')
    logins = {fid: f['data'] for fid, f in fs.of_type('login')}
    assert logins['login:web/deploy/publickey/192.0.2.10'] == {
        'user': 'deploy', 'method': 'publickey', 'source': '192.0.2.10', 'count': 14}
    assert logins['login:web/alice/password/203.0.113.5']['count'] == 1
    assert len(logins) == 3
    data = fs.get('log_summary:web//var/log/auth.log')['data']
    assert data == {
        'kind': 'auth', 'files': None, 'bytes': None, 'first': '2026-11-01T00:00:01',
        'last': '2026-11-27T09:59:58', 'first_format': 'syslog', 'last_format': 'syslog',
        'lines': 48211, 'traffic': {},
        'counts': {'failed': {'Failed password': 310, 'Invalid -': 42, 'Failed publickey': 3},
                   'sources': 27,
                   'top_sources': [{'source': '203.0.113.66', 'count': 120},
                                   {'source': '198.51.100.200', 'count': 80}],
                   'top_users': [{'user': 'root', 'count': 200},
                                 {'user': 'admin', 'count': 31}]}}


def test_syslog_year_rolls_back_across_new_year():
    fs = _facts('base.auth_log', 'base.auth_log.newyear', identity='base.identity.newyear')
    data = fs.get('log_summary:web//var/log/auth.log')['data']
    assert data['first'] == '2025-12-30T06:25:13'
    assert data['last'] == '2026-01-02T09:59:58'
    assert data['counts']['failed'] == {}
    assert data['counts']['top_sources'] == []


def test_rfc3339_auth_log_stamps_are_kept_raw():
    fs = _facts('base.auth_log', 'base.auth_log.rfc3339', identity='base.identity')
    data = fs.get('log_summary:web//var/log/auth.log')['data']
    assert data['first'] == '2026-11-01T00:00:01.123456+01:00 web1 sshd[812]:'
    assert (data['first_format'], data['last_format']) == ('raw', 'raw')
    assert data['lines'] == 300
    assert fs.errors == []


def test_busybox_auth_log_gives_no_facts():
    text = '## unsupported: zcat -f refuses plain text (busybox)\n'
    fs = parse_sections([section('base.auth_log', text)])
    assert fs.of_type('log_summary') == []
    assert fs.of_type('login') == []


def test_sessions():
    fs = _facts('base.sessions')
    data = fs.get('sessions:web')['data']
    assert data['files'] == [
        {'path': '/var/log/wtmp', 'bytes': 40320, 'modified': '2026-11-27T09:12:03'},
        {'path': '/var/log/wtmp.1', 'bytes': 11520, 'modified': '2026-11-01T00:00:01'}]
    logins = data['logins']
    assert logins[0] == {'user': 'deploy', 'tty': 'pts/0', 'source': '192.0.2.10',
                         'start': '2026-10-31T08:00:00', 'end': '2026-10-31T09:30:12',
                         'end_state': None}
    assert logins[1]['end'] is None
    assert logins[1]['end_state'] == 'still logged in'
    assert logins[3]['end_state'] == 'crash'
    assert (logins[4]['user'], logins[4]['tty']) == ('reboot', 'system boot')
    assert logins[4]['start'] == '2026-11-02T06:00:00'
    assert len(logins) == 5
    assert data['current'] == [{'user': 'deploy', 'tty': 'pts/0', 'start': '2026-11-27T09:12',
                                'idle': '.', 'pid': 4321, 'source': '192.0.2.10'}]


def test_last_lines_across_new_year():
    text = ('## last\nalice    pts/1        192.0.2.10       Wed Dec 31 23:50:00 2025 - '
            'Thu Jan  1 00:10:00 2026  (00:20)\n## who\n')
    data = parse_sections([section('base.sessions', text)]).get('sessions:web')['data']
    login = data['logins'][0]
    assert (login['start'], login['end']) == ('2025-12-31T23:50:00', '2026-01-01T00:10:00')
    assert data['files'] == []
    assert data['current'] == []


def test_unread_last_lines_become_a_note():
    text = '## last\nlast: cannot open /var/log/wtmp.2\n## who\nwho: unexpected form\n'
    fs = parse_sections([section('base.sessions', text)])
    assert fs.get('sessions:web')['data']['logins'] == []
    assert fs.get('sessions:web')['data']['current'] == []
    assert {'unread last line', 'unread who line'} <= set(_notes(fs, 'base.sessions'))


def test_histories():
    fs = _facts('base.histories')
    hist = {fid: f['data'] for fid, f in fs.of_type('history')}
    assert hist['history:web//root/.bash_history'] == {
        'owner_uid': 0, 'bytes': 2048, 'modified': '2026-11-27T09:00:00',
        'lines': ['ls', 'cd /var/www', 'mysql -u app -pSECRET:0123456789ab',
                  'export API_TOKEN=REDACTED']}
    assert hist['history:web//home/deploy/.zsh_history']['lines'] == [': 1795000000:0;ls']
    assert hist['history:web//home/deploy/.python_history']['lines'] == []
    assert len(hist) == 3


def test_history_file_header_without_a_path_is_skipped():
    text = '## files\n## file\nls\n## file \npwd\n## file /root/.bash_history\nid\n'
    fs = parse_sections([section('base.histories', text)])
    assert {fid: f['data']['lines'] for fid, f in fs.of_type('history')} == {
        'history:web//root/.bash_history': ['id']}
    assert fs.get('history:web//root/.bash_history')['data']['owner_uid'] is None
    assert fs.errors == []


def test_masked_values_pass_through_unchanged():
    secret, redacted = 'SECRET:0123456789ab', 'REDACTED'
    fs = parse_sections([
        section('base.ssh_keys', fixture_text('base.ssh_keys')),
        section('base.histories', fixture_text('base.histories')),
        section('base.sudoers', f'## sudoers\n/etc/sudoers.d/app:Defaults env_keep={redacted}\n'
                '## changed\n'),
    ])
    key = fs.get(fact_id('key', 'web', FP_THREE, f'{DEPLOY_KEYS}#3'))
    assert key['data']['options'] == f'command="/usr/local/bin/pull {secret}"'
    lines = fs.get('history:web//root/.bash_history')['data']['lines']
    assert f'mysql -u app -p{secret}' in lines
    assert f'export API_TOKEN={redacted}' in lines
    rule = fs.get('sudoers:web')['data']['rules'][0]
    assert rule['line'] == f'Defaults env_keep={redacted}'
