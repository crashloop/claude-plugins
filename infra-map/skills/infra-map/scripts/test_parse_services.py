"""Tests for the service parsers (`parsers/services.py`) and the nginx reader."""
import hashlib

import pytest

import facts
from conftest import fixture_text, parse_sections, section
from parsers import nginxconf


def _sec(probe, variant=None, **kw):
    name = probe if variant is None else f'{probe}.{variant}'
    return section(probe, fixture_text(name), **kw)


def _vid(file, line, scope='web'):
    digest = hashlib.sha256(f'{file}:{line}'.encode()).hexdigest()[:12]
    return f'vhost:{scope}/{digest}'


def _data(fs, fid):
    fact = fs.get(fid)
    assert fact is not None, fid
    return fact['data']


SHOP = '/etc/nginx/sites-available/shop'
LEGACY = '/etc/nginx/snippets/legacy.conf'
DEFAULT = '/etc/nginx/conf.d/default.conf'


def test_nginx_version_configure_and_files():
    fs = parse_sections([_sec('svc.nginx')])
    data = _data(fs, 'nginx:web')
    assert data['version'] == '1.24.0'
    assert data['product'] == 'nginx'
    assert data['configure'] == [
        '--prefix=/usr/share/nginx', '--conf-path=/etc/nginx/nginx.conf',
        '--with-cc-opt=-g -O2 -fPIC', '--with-http_ssl_module']
    assert data['files'] == ['/etc/nginx/nginx.conf', DEFAULT, SHOP, LEGACY,
                             '/etc/nginx/fastcgi_params']


def test_nginx_server_blocks_from_included_files():
    fs = parse_sections([_sec('svc.nginx')])
    assert sorted(fid for fid, _ in fs.of_type('vhost')) == sorted(
        [_vid(SHOP, 1), _vid(LEGACY, 1), _vid(DEFAULT, 1)])
    shop = _data(fs, _vid(SHOP, 1))
    assert shop == {
        'file': SHOP, 'line': 1,
        'listen': ['443 ssl default_server', '[::]:443 ssl'],
        'names': ['shop.example.org', 'www.example.org'], 'root': '/var/www/shop',
        'ssl': True, 'ssl_certificate': '/etc/ssl/shop/fullchain.pem',
        'ssl_certificate_key': '/etc/ssl/shop/privkey.pem',
        'proxy_pass': ['http://127.0.0.1:8080'],
        'fastcgi_pass': ['unix:/run/php/php8.2-fpm.sock'],
        'locations': ['/api/', '~ \\.php$'],
        'includes': ['snippets/legacy.conf', 'fastcgi_params']}
    legacy = _data(fs, _vid(LEGACY, 1))
    assert legacy['names'] == ['old.example.org']
    assert legacy['listen'] == ['8443 ssl']
    assert legacy['ssl_certificate'] == 'certs/old.pem'
    assert legacy['proxy_pass'] == ['http://192.0.2.10:9000']
    default = _data(fs, _vid(DEFAULT, 1))
    assert default['ssl'] is False
    assert default['root'] is None
    assert default['ssl_certificate'] is None
    assert fs.get(_vid(SHOP, 1))['src']['probes'] == ['svc.nginx']


def test_nginxconf_handles_quotes_braces_in_strings_and_comments():
    text = '\n'.join([
        'http {  # a comment with { and ;',
        '  log_format main \'$remote_addr "{x}" ; #not a comment\';',
        '  server {',
        '    return 200 "a } b { c; d";',
        '    set $u ${host}#frag;',
        '    add_header X-Esc "say \\"hi\\"";',
        '  }',
        '}'])
    blocks = nginxconf.parse(text, '/etc/nginx/x.conf')
    assert len(blocks) == 1
    http = blocks[0]
    assert (http.name, http.args, http.file, http.line) == ('http', [], '/etc/nginx/x.conf', 1)
    log, server = http.children
    assert log.name == 'log_format'
    assert log.args == ['main', '$remote_addr "{x}" ; #not a comment']
    assert log.line == 2
    assert server.name == 'server' and server.line == 3
    ret, setv, hdr = server.children
    assert ret.args == ['200', 'a } b { c; d']
    assert setv.args == ['$u', '${host}#frag']
    assert hdr.args == ['X-Esc', 'say "hi"']
    assert (ret.line, setv.line, hdr.line) == (4, 5, 6)
    assert ret.children == []


@pytest.mark.parametrize('text', ['server {\n listen 80;\n', 'listen 80;\n}\n', 'listen 80\n'])
def test_nginxconf_unbalanced_raises_parse_error(text):
    with pytest.raises(facts.ParseError) as err:
        nginxconf.parse(text, '/etc/nginx/x.conf')
    assert err.value.what.startswith('nginx config:')
    assert err.value.line is not None


def test_nginx_bad_file_keeps_other_vhosts_and_names_section_line():
    text = '\n'.join([
        '## nginx -V', 'nginx version: nginx/1.24.0',
        '## level 0 /etc/nginx/nginx.conf',
        '/etc/nginx/a.conf:server {', '/etc/nginx/a.conf:  listen 80;', '/etc/nginx/a.conf:}',
        '/etc/nginx/b.conf:server {', '/etc/nginx/b.conf:  listen 81;', ''])
    fs = facts.parse_host('web', [section('svc.nginx', text)])
    assert [fid for fid, _ in fs.of_type('vhost')] == [_vid('/etc/nginx/a.conf', 1)]
    assert fs.errors == [{'host': 'web', 'target': 'host', 'probe': 'svc.nginx', 'line': 7,
                          'error': 'nginx config: block not closed'}]
    assert _data(fs, 'coverage:web/svc.nginx')['parsed'] == 'error'


def test_tls_files_certificates_and_keys():
    fs = parse_sections([_sec('svc.tls_files'), _sec('svc.nginx')])
    shop = _data(fs, 'certificate:web//etc/ssl/shop/fullchain.pem')
    assert shop == {
        'subject': 'CN = shop.example.org',
        'issuer': 'C = US, O = Example CA, CN = Example Issuing CA',
        'not_before': '2026-11-01T00:00:00Z', 'not_after': '2027-01-30T23:59:59Z',
        'names': [], 'sha256': 'abcdef0123456789' * 4,
        'link': '/etc/ssl/archive/shop/fullchain1.pem',
        'key_file': '/etc/ssl/shop/privkey.pem', 'key_mode': '0600', 'key_owner': 0,
        'key_group': 0, 'key_state': 'listed'}
    old = _data(fs, 'certificate:web//etc/nginx/certs/old.pem')
    assert (old['key_file'], old['key_mode'], old['key_group']) == (
        '/etc/nginx/certs/old.key', '0644', 33)
    stray = _data(fs, 'certificate:web//etc/ssl/stray/stray.key')
    assert stray == {'key_only': True, 'key_file': '/etc/ssl/stray/stray.key',
                     'key_mode': '0640', 'key_owner': 0, 'key_group': 0,
                     'key_state': 'listed'}
    gone = _data(fs, 'certificate:web//etc/ssl/gone.key')
    assert (gone['key_state'], gone['key_mode'], gone['key_owner']) == ('absent', None, None)
    assert fs.get('certificate:web//srv/tls/other.pem') is None


def test_tls_files_and_openvpn_merge_one_path():
    tls = '\n'.join([
        '## certificate /etc/openvpn/server/ca.crt', 'subject=CN = Example VPN CA',
        'issuer=CN = Example VPN CA', 'notBefore=Jan  1 00:00:00 2025 GMT',
        'notAfter=Dec 31 23:59:59 2034 GMT', 'sha256 Fingerprint=0A:0B', ''])
    fs = parse_sections([_sec('svc.openvpn'), section('svc.tls_files', tls)])
    fact = fs.get('certificate:web//etc/openvpn/server/ca.crt')
    assert fact['src']['probes'] == ['svc.openvpn', 'svc.tls_files']
    assert fact['data']['sha256'] == '0a0b'
    assert fact['data']['not_after'] == '2034-12-31T23:59:59Z'
    assert fact['data']['key_mode'] is None


def test_openvpn_unreadable_certificate_leaves_tls_files_values():
    path = '/etc/openvpn/server/ca.crt'
    vpn = '\n'.join([f'## certificate {path}', 'Could not read certificate from <stdin>', ''])
    tls = '\n'.join([
        f'## certificate {path}', 'subject=CN = Example VPN CA',
        'issuer=CN = Example VPN CA', 'notBefore=Jan  1 00:00:00 2025 GMT',
        'notAfter=Dec 31 23:59:59 2034 GMT', ''])
    fs = parse_sections([section('svc.openvpn', vpn), section('svc.tls_files', tls)])
    fact = fs.get(f'certificate:web/{path}')
    assert fact['src']['probes'] == ['svc.tls_files']
    assert fact['data']['subject'] == 'CN = Example VPN CA'
    assert fact['data']['not_after'] == '2034-12-31T23:59:59Z'


def test_weblogs_repeated_log_path_first_wins_and_is_noted():
    text = '\n'.join([
        '## log /var/log/nginx/access.log', '1764230400 500 /var/log/nginx/access.log',
        '## log /var/log/nginx/access.log', '1764230400 900 /var/log/nginx/access.log', ''])
    fs = parse_sections([section('svc.weblogs', text)])
    assert _data(fs, 'log_summary:web//var/log/nginx/access.log')['bytes'] == 500
    assert 'repeated log path' in _data(fs, 'coverage:web/svc.weblogs')['notes']


def test_weblogs_summary():
    fs = parse_sections([_sec('svc.weblogs')], identity='base.identity')
    access = _data(fs, 'log_summary:web//var/log/nginx/access.log')
    assert access == {
        'kind': 'web', 'bytes': 6000, 'lines': None, 'counts': {}, 'traffic': {},
        'files': [
            {'path': '/var/log/nginx/access.log.2.gz', 'bytes': 4000,
             'modified': '2026-11-25T11:00:00'},
            {'path': '/var/log/nginx/access.log.1', 'bytes': 1500,
             'modified': '2026-11-26T11:00:00'},
            {'path': '/var/log/nginx/access.log', 'bytes': 500,
             'modified': '2026-11-27T09:00:00'}],
        'first': '2026-11-25T00:00:05', 'last': '2026-11-27T09:59:58'}
    error = _data(fs, 'log_summary:web//var/log/nginx/error.log')
    assert (error['first'], error['last'], error['bytes']) == ('2026-11-26T08:15:00', None, 120)
    empty = _data(fs, 'log_summary:web//var/log/nginx/empty.log')
    assert (empty['files'], empty['bytes'], empty['first']) == ([], 0, None)
    assert fs.get('log_summary:web//srv/logs/app.log') is None


def test_weblogs_skips_tool_messages_with_one_note():
    fs = parse_sections([_sec('svc.weblogs', 'sigpipe')], identity='base.identity')
    access = _data(fs, 'log_summary:web//var/log/nginx/access.log')
    assert [f['path'] for f in access['files']] == [
        '/var/log/nginx/access.log.1.gz', '/var/log/nginx/access.log']
    assert (access['bytes'], access['first'], access['last']) == (
        5500, '2026-11-25T00:00:05', '2026-11-27T09:59:58')
    error = _data(fs, 'log_summary:web//var/log/nginx/error.log')
    assert (error['bytes'], error['last']) == (90, '2026-11-27T09:00:00')
    notes = _data(fs, 'coverage:web/svc.weblogs')['notes']
    assert notes.count('weblogs: tool message skipped') == 1


def test_weblogs_other_unexpected_lines_still_raise():
    text = '## log /var/log/nginx/access.log\nZcat: not a tool message\n'
    with pytest.raises(facts.ParseError, match='weblogs: unexpected line'):
        parse_sections([section('svc.weblogs', text)])


def test_weblogs_without_clock_gives_utc_times_and_a_note():
    fs = parse_sections([_sec('svc.weblogs')])
    access = _data(fs, 'log_summary:web//var/log/nginx/access.log')
    assert access['files'][2]['modified'] == '2026-11-27T08:00:00'
    assert 'no host clock: file times in UTC' in _data(fs, 'coverage:web/svc.weblogs')['notes']


def test_php_version_modules_settings_pools():
    fs = parse_sections([_sec('svc.php')])
    data = _data(fs, 'php:web')
    assert data['version'] == '8.2.7'
    assert data['modules'] == ['Core', 'curl', 'mysqli', 'Zend OPcache']
    assert data['cli_ini'] == '/etc/php/8.2/cli/php.ini'
    assert data['settings'] == {
        'cli': {'cgi.fix_pathinfo': '1', 'opcache.enable': 'On',
                'session.save_handler': 'files'},
        '/etc/php/8.2/fpm/php.ini': {'cgi.fix_pathinfo': '0', 'session.save_handler': 'files'},
        '/etc/php/8.2/fpm/conf.d/10-opcache.ini': {'opcache.enable': '1'}}
    ini = '/etc/php/8.2/fpm/php.ini'
    assert data['pools'] == [
        {'name': 'www', 'listen': '/run/php/php8.2-fpm.sock', 'user': 'www-data', 'ini': ini,
         'file': '/etc/php/8.2/fpm/pool.d/www.conf'},
        {'name': 'shop', 'listen': '127.0.0.1:9001', 'user': 'shop', 'ini': ini,
         'file': '/etc/php/8.2/fpm/pool.d/shop.conf'}]


def test_php_startup_warnings_skip_version_and_modules():
    warn = 'PHP Warning:  Module "mysqli" is already loaded in Unknown on line 0'
    text = '\n'.join([
        '## version', warn, 'PHP 8.2.7 (cli) (built: Jun  9 2026 10:00:00) (NTS)',
        '## modules', warn, 'PHP Notice:  Something odd in Unknown on line 0',
        'Warning: Module "curl" is already loaded in Unknown on line 0',
        '[PHP Modules]', 'Core', 'mysqli', ''])
    data = _data(parse_sections([section('svc.php', text)]), 'php:web')
    assert data['version'] == '8.2.7'
    assert data['modules'] == ['Core', 'mysqli']


def test_php_pool_ini_of_docker_and_rpm_layouts():
    text = '\n'.join([
        '## pool files', '/usr/local/etc/php-fpm.d/www.conf:[www]',
        '/usr/local/etc/php-fpm.d/www.conf:listen = 9000',
        '/etc/php-fpm.d/www.conf:[global]', '/etc/php-fpm.d/www.conf:[app]', ''])
    pools = _data(parse_sections([section('svc.php', text)]), 'php:web')['pools']
    assert [(p['name'], p['ini'], p['user']) for p in pools] == [
        ('www', '/usr/local/etc/php/php.ini', None), ('app', '/etc/php.ini', None)]


def test_mysql_sizes_engines_accounts():
    fs = parse_sections([_sec('svc.mysql')])
    data = _data(fs, 'mysql:web')
    assert data['version'] == '8.0.35-0ubuntu0.22.04.1'
    assert data['schemas'] == {'information_schema': 0, 'mysql': 2654208,
                               'shop': 104857600, 'views_only': 0}
    assert data['total_bytes'] == 2654208 + 104857600
    assert data['engines'] == {'InnoDB': 50, 'CSV': 2, 'MyISAM': 1}
    assert data['largest'][0] == {'schema': 'shop', 'table': 'orders', 'engine': 'InnoDB',
                                  'rows': 120000, 'data_bytes': 73400320,
                                  'index_bytes': 10485760}
    assert len(data['largest']) == 2
    assert data['remote_accounts'] == [{'user': 'backup', 'host': '192.0.2.20'},
                                       {'user': 'app', 'host': '%'}]
    assert data['counters'] == {'Aborted_connects': 4, 'Connections': 1200,
                                'Questions': 98000, 'Uptime': 86400}
    assert data['settings'] == {'bind_address': '127.0.0.1', 'max_connections': '300'}
    assert data['credentials_needed'] is False
    assert data['credential_files']['/etc/mysql/debian.cnf'] == 'exists'


def test_mysql_credentials_needed():
    fs = parse_sections([_sec('svc.mysql', 'credentials')])
    data = _data(fs, 'mysql:web')
    assert data['credentials_needed'] is True
    assert data['version'] is None
    assert data['schemas'] is None and data['total_bytes'] is None
    assert data['credential_files'] == {
        '/root/.my.cnf': 'exists', '/root/.mylogin.cnf': 'absent',
        '/etc/mysql/debian.cnf': 'excluded', '/etc/my.cnf': 'absent',
        '/etc/mysql/my.cnf': 'absent'}


def test_mysql_failed_query_is_a_note():
    text = '## version\nversion\t8.0.35\n## remote accounts\nERROR 1142 (42000): denied\n'
    fs = parse_sections([section('svc.mysql', text)])
    assert _data(fs, 'mysql:web')['remote_accounts'] == []
    assert 'mysql: remote accounts query failed' in _data(
        fs, 'coverage:web/svc.mysql')['notes']


MYSQL_NEW = ('tables_no_pk', 'myisam', 'accounts', 'replica', 'digests', 'endpoint',
             'identity', 'credential', 'failed_logins', 'not_queried')


def test_mysql_fallback_has_the_sidecar_fields_null():
    fs = parse_sections([_sec('svc.mysql')])
    data = _data(fs, 'mysql:web')
    assert {k: data[k] for k in MYSQL_NEW} == dict.fromkeys(MYSQL_NEW)
    assert 'mysql: no perl, passwordless queries' in _data(
        fs, 'coverage:web/svc.mysql')['notes']


def test_mysql_sidecar_local_server():
    fs = parse_sections([_sec('svc.mysql', 'sidecar')])
    data = _data(fs, 'mysql:web')
    assert data['version'] == '8.0.36-0ubuntu0.22.04.1'
    assert data['identity'] == '3e11fa47-71ca-11e1-9e33-c80aa9429562'
    assert data['endpoint'] == '/run/mysqld/mysqld.sock'
    assert data['credential'] == {'kind': 'debian-cnf', 'file': '/etc/mysql/debian.cnf'}
    assert data['failed_logins'] == 1
    assert data['not_queried'] is None and data['credentials_needed'] is False
    assert data['credential_files']['/etc/mysql/debian.cnf'] == 'exists'
    assert data['schemas'] == {'information_schema': 0, 'mysql': 2654208,
                               'shop': 104857600, 'views_only': 0}
    assert data['total_bytes'] == 2654208 + 104857600
    assert data['engines'] == {'InnoDB': 50, 'CSV': 2, 'MyISAM': 1}
    assert data['largest'] == [
        {'schema': 'shop', 'table': 'orders', 'engine': 'InnoDB', 'rows': 120000,
         'data_bytes': 73400320, 'index_bytes': 10485760, 'free_bytes': 4194304,
         'collation': 'utf8mb4_0900_ai_ci', 'created': '2025-03-01T10:00:00',
         'updated': '2026-11-27T09:15:02'},
        {'schema': 'shop', 'table': 'audit\tlog', 'engine': 'MyISAM', 'rows': 5000,
         'data_bytes': 16777216, 'index_bytes': 1048576, 'free_bytes': 0,
         'collation': 'latin1_swedish_ci', 'created': '2024-01-05T08:00:00',
         'updated': None}]
    assert data['tables_no_pk'] == [{'schema': 'shop', 'table': 'audit\tlog',
                                     'engine': 'MyISAM'}]
    assert data['myisam'] == [{'schema': 'shop', 'table': 'audit\tlog'}]
    assert data['counters'] == {'Aborted_connects': 4, 'Connections': 1200,
                                'Questions': 98000, 'Uptime': 86400}
    assert data['settings'] == {'bind_address': '127.0.0.1', 'log_bin': 'ON',
                                'max_connections': '300',
                                'sql_mode': 'ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES'}
    assert data['digests'] == [
        {'schema': 'shop', 'text': 'SELECT * FROM `orders` WHERE `id` = ?', 'calls': 5400,
         'total_ms': 12500.0, 'mean_ms': 2.315},
        {'schema': None, 'text': 'SHOW GLOBAL STATUS', 'calls': 12, 'total_ms': 3.0,
         'mean_ms': 0.25}]
    assert data['accounts'][0] == {
        'user': 'root', 'host': 'localhost', 'plugin': 'auth_socket', 'locked': False,
        'password_expired': False, 'empty_password': True, 'super': True, 'grant': True,
        'file': True}
    assert data['accounts'][2]['locked'] is True and data['accounts'][2]['file'] is True
    assert data['remote_accounts'] == [{'user': 'app', 'host': '%'},
                                       {'user': 'backup', 'host': '192.0.2.20'}]
    assert data['replica'] == [{'source_host': '192.0.2.30', 'source_port': 3306,
                                'io_running': 'Yes', 'sql_running': 'Yes', 'last_errno': 0,
                                'seconds_behind': 5}]


def test_mysql_sidecar_remote_server_is_db_remote():
    fs = parse_sections([_sec('svc.mysql', 'sidecar')])
    data = _data(fs, 'db_remote:web/mysql/db:3306')  # the host the config wrote
    assert data['endpoint'] == '172.18.0.3:3306'
    assert data['not_queried'] == 'login failed' and data['credentials_needed'] is True
    assert data['credential'] is None and data['failed_logins'] == 3
    assert data['version'] is None and data['schemas'] is None
    assert data['total_bytes'] is None and data['accounts'] is None
    assert 'credential_files' not in data


def mysql_server(*lines, address='127.0.0.1:3306'):
    """A sidecar section of one server, its parts given as lines."""
    return '\n'.join(['## credential files', f'## endpoint mysql {address}', '## login',
                      'app-env\t/srv/a/.env\t0\t' + address, *lines, ''])


def test_mysql_sidecar_replica_states():
    head = ['## version', '10.4.32-MariaDB']
    fs = parse_sections([section('svc.mysql', mysql_server(*head, '## replica'))])
    data = _data(fs, 'mysql:web')
    assert data['replica'] == [] and data['identity'] is None
    denied = mysql_server(*head, '## replica', 'ERROR 1227 (42000) at line 9: denied')
    fs = parse_sections([section('svc.mysql', denied)])
    assert _data(fs, 'mysql:web')['replica'] is None
    assert 'mysql: replica not read' in _data(fs, 'coverage:web/svc.mysql')['notes']


def test_mysql_sidecar_without_a_local_server():
    text = mysql_server('## mysql not queried: no credential', address='172.18.0.9:3306')
    fs = parse_sections([section('svc.mysql', text)])
    data = _data(fs, 'mysql:web')
    assert data['endpoint'] is None and data['not_queried'] is None
    assert data['total_bytes'] is None and data['credentials_needed'] is False
    assert _data(fs, 'db_remote:web/mysql/172.18.0.9:3306')['credentials_needed'] is True


def test_mysql_sidecar_timeout_leaves_unread_parts_null():
    text = mysql_server('## version', '8.0.36', '## sizes', 'shop\t10',
                        '## rest not read: timeout')
    fs = parse_sections([section('svc.mysql', text)])
    data = _data(fs, 'mysql:web')
    assert data['total_bytes'] == 10 and data['accounts'] is None
    assert data['remote_accounts'] is None
    assert 'mysql: rest not read: timeout' in _data(fs, 'coverage:web/svc.mysql')['notes']


def test_mysql_sidecar_second_local_server_is_kept():
    text = mysql_server('## version', '8.0.36') + mysql_server(
        '## version', '8.4.0', address='/run/mysqld/mysqld.sock')[len('## credential files\n'):]
    fs = parse_sections([section('svc.mysql', text)])
    assert _data(fs, 'mysql:web')['version'] == '8.0.36'
    assert _data(fs, 'db_remote:web/mysql//run/mysqld/mysqld.sock')['version'] == '8.4.0'


def test_mysql_sidecar_malformed_row_raises():
    text = mysql_server('## version', '8.0.36', '## accounts', 'root\tlocalhost')
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('svc.mysql', text)])
    assert err.value.line == 8


def test_mysql_malformed_row_raises():
    text = '## version\nversion\t8.0.35\n## size per schema\nshop\n'
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('svc.mysql', text)])
    assert err.value.line == 4


RABBIT_UNREAD = {'version': None, 'vhosts': None, 'users': None, 'user_list': None,
                 'queues': None, 'queues_total': None, 'nodes': None, 'connections': None,
                 'identity': None, 'credential': None}


def test_rabbitmq_local_server_through_the_management_api():
    fs = parse_sections([_sec('svc.rabbitmq')])
    assert _data(fs, 'rabbitmq:web') == {
        'queried': True, 'reason': None, 'version': '3.12.1', 'vhosts': ['/', 'shop'],
        'users': 3,
        'user_list': [{'name': 'guest', 'tags': ['administrator']},
                      {'name': 'shop', 'tags': []},
                      {'name': 'watch', 'tags': ['monitoring', 'management']}],
        'queues': [{'name': 'orders', 'vhost': 'shop', 'messages': 4, 'consumers': 1,
                    'durable': True, 'state': 'running', 'memory': 55000},
                   {'name': 'mail', 'vhost': '/', 'messages': 0, 'consumers': 0,
                    'durable': False, 'state': 'idle', 'memory': 14000}],
        'queues_total': 2,
        'nodes': [{'name': 'rabbit@mq', 'running': True, 'mem_used': 104857600,
                   'mem_limit': 1073741824, 'mem_alarm': False, 'fd_used': 45,
                   'fd_total': 1048576, 'disk_free': 21474836480,
                   'disk_free_limit': 50000000, 'disk_free_alarm': False,
                   'uptime': 86400000}],
        'connections': 2, 'endpoint': '127.0.0.1:15672',
        'identity': {'cluster_name': 'rabbit@mq.example.org', 'node': 'rabbit@mq'},
        'credential': {'kind': 'guest', 'file': None}, 'failed_logins': 0}


def test_rabbitmq_docker_network_server_is_db_remote():
    fs = parse_sections([_sec('svc.rabbitmq')])
    data = _data(fs, 'db_remote:web/rabbitmq/mq:15672')
    assert data == {
        'queried': True, 'reason': None, 'version': '3.8.9', 'vhosts': ['/'],
        'users': None, 'user_list': None,
        'queues': [{'name': 'jobs', 'vhost': '/', 'messages': 0, 'consumers': 2,
                    'durable': False, 'state': 'running', 'memory': 12000}],
        'queues_total': 1, 'nodes': None, 'connections': 0, 'endpoint': '172.18.0.9:15672',
        'identity': {'cluster_name': 'rabbit@mq2.example.org', 'node': 'rabbit@mq2'},
        'credential': {'kind': 'app-env', 'file': '/srv/shop/.env'}, 'failed_logins': 1}
    notes = _data(fs, 'coverage:web/svc.rabbitmq')['notes']
    assert notes == ['users not read: http 403', 'nodes not read: http 403']


def test_rabbitmq_tls_only_is_not_queried():
    fs = parse_sections([_sec('svc.rabbitmq', 'not_queried')])
    assert _data(fs, 'rabbitmq:web') == {
        **RABBIT_UNREAD, 'queried': False, 'reason': 'management API on TLS only',
        'endpoint': None, 'failed_logins': None}
    notes = _data(fs, 'coverage:web/svc.rabbitmq')['notes']
    assert notes == ['rabbitmq not queried: management API on TLS only']


def test_rabbitmq_login_failed_keeps_the_count():
    fs = parse_sections([_sec('svc.rabbitmq', 'login_failed')])
    assert _data(fs, 'rabbitmq:web') == {
        **RABBIT_UNREAD, 'queried': False, 'reason': 'login failed',
        'endpoint': '127.0.0.1:15672', 'failed_logins': 2}


def test_rabbitmq_absent_adds_no_fact():
    fs = parse_sections([_sec('svc.rabbitmq', 'absent')])
    assert fs.of_type('rabbitmq') == [] and fs.of_type('db_remote') == []


def test_rabbitmq_unreadable_reply_is_a_note():
    text = ('## endpoint rabbitmq 127.0.0.1:15672\n## login\nguest\t-\t0\t127.0.0.1:15672\n'
            '## version\n{"rabbitmq_version":"3.12.1"}\n## vhosts\n[{"name":"/"},{"na\n')
    fs = parse_sections([section('svc.rabbitmq', text)])
    data = _data(fs, 'rabbitmq:web')
    assert data['version'] == '3.12.1' and data['vhosts'] is None
    assert _data(fs, 'coverage:web/svc.rabbitmq')['notes'] == [
        'rabbitmq: vhosts reply unreadable']


def test_rabbitmq_bad_login_row_raises():
    text = '## endpoint rabbitmq 127.0.0.1:15672\n## login\nguest\t-\tmany\n'
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('svc.rabbitmq', text)])
    assert err.value.line == 3


def test_openvpn_isolation_options_and_hooks():
    fs = parse_sections([_sec('svc.openvpn')])
    data = _data(fs, 'vpn:web//etc/openvpn/server/server.conf')
    assert data['options'] == {'client-to-client': True, 'duplicate-cn': True,
                               'topology': 'subnet'}
    assert data['hooks'] == {'client-connect': '/etc/openvpn/hooks/connect.sh',
                             'learn-address': '/etc/openvpn/hooks/learn.sh',
                             'auth-user-pass-verify': '/etc/openvpn/hooks/verify.sh'}
    client = _data(fs, 'vpn:web//etc/openvpn/client/office.ovpn')
    assert client['options'] == {} and client['hooks'] == {}


def test_openvpn_server_status_certificates_running():
    fs = parse_sections([_sec('svc.openvpn')])
    data = _data(fs, 'vpn:web//etc/openvpn/server/server.conf')
    assert (data['proto'], data['port'], data['dev']) == ('udp', 1194, 'tun')
    assert data['server'] == '10.8.0.0 255.255.255.0'
    assert data['status'] == '/run/openvpn/status.log'
    assert (data['clients'], data['bytes_received'], data['bytes_sent']) == (
        2, 123456, 654321)
    assert data['running'] is True
    assert data['certificates'] == ['/etc/openvpn/server/ca.crt',
                                    '/etc/openvpn/server/server.crt']
    client = _data(fs, 'vpn:web//etc/openvpn/client/office.ovpn')
    assert (client['proto'], client['port'], client['running']) == ('tcp', None, False)
    assert (client['status'], client['clients']) == (None, None)
    cert = _data(fs, 'certificate:web//etc/openvpn/server/server.crt')
    assert cert == {'subject': 'CN = vpn.example.org', 'issuer': 'CN = Example VPN CA',
                    'not_before': '2025-01-01T00:00:00Z',
                    'not_after': '2028-01-01T00:00:00Z', 'names': []}


def test_openvpn_running_unknown_without_pgrep():
    text = '## processes unsupported: no pgrep\n## configs\n/etc/openvpn/a.conf: dev tun\n'
    data = _data(parse_sections([section('svc.openvpn', text)]), 'vpn:web//etc/openvpn/a.conf')
    assert data['running'] is None


def test_rsync_modules_with_auth_and_hosts_allow():
    fs = parse_sections([_sec('svc.rsyncd')])
    data = _data(fs, 'rsyncd:web')
    assert data['log_file'] == '/var/log/rsyncd.log'
    assert data['modules'] == [
        {'name': 'backup', 'path': '/srv/backup', 'read_only': False,
         'auth': ['bob:rw', 'alice'], 'hosts_allow': ['192.0.2.0/24', '198.51.100.7'],
         'secrets_file': '/etc/rsyncd.secrets', 'file': '/etc/rsyncd.conf'},
        {'name': 'public', 'path': '/srv/public', 'read_only': True, 'auth': [],
         'hosts_allow': [], 'secrets_file': None, 'file': '/etc/rsyncd.conf'},
        {'name': 'media', 'path': '/srv/media', 'read_only': True, 'auth': [],
         'hosts_allow': ['203.0.113.5', '203.0.113.6'], 'secrets_file': None,
         'file': '/etc/rsyncd.d/media.conf'}]
    assert data['secrets'] == [
        {'path': '/etc/rsyncd.secrets', 'mode': '0644', 'state': 'listed'},
        {'path': '/etc/rsyncd.other.secrets', 'mode': None, 'state': 'absent'}]


@pytest.mark.parametrize('address, name, key', [
    ('172.18.0.3:3306', 'db', 'db:3306'), ('172.18.0.3:3306', None, '172.18.0.3:3306'),
    ('[fd00::5]:6379', None, '[fd00::5]:6379'), ('[fd00::5]:5432', 'fd00::5', '[fd00::5]:5432'),
    ('/run/mysqld/mysqld.sock', None, '/run/mysqld/mysqld.sock')])
def test_db_remote_key_is_the_written_host_else_the_address(address, name, key):
    from parsers import services
    assert services._db_remote_key(address, name) == key


@pytest.mark.parametrize('engine', ['mysql', 'postgres', 'redis', 'rabbitmq'])
def test_one_written_name_at_two_addresses_is_one_db_remote(engine):
    port = {'mysql': 3306, 'postgres': 5432, 'redis': 6379, 'rabbitmq': 15672}[engine]
    rows = ''.join(f'{engine}\t{a}:{port}\tapp-env\tdb\n' for a in ('172.18.0.3', '172.18.0.4'))
    blocks = ''.join(f'## endpoint {engine} {a}:{port}\n## login\n-\t-\t0\t-\n'
                     f'## {engine} not queried: no credential\n'
                     for a in ('172.18.0.3', '172.18.0.4'))
    fs = parse_sections([section(f'svc.{engine}', f'## endpoints\n{rows}{blocks}')])
    assert [fid for fid, _ in fs.of_type('db_remote')] == [f'db_remote:web/{engine}/db:{port}']
    assert f'{engine}: one server name at two addresses' in \
        _data(fs, f'coverage:web/svc.{engine}')['notes']


PG_SOCKET = '/var/run/postgresql/.s.PGSQL.5432'


def test_postgres_local_server_inventory():
    fs = parse_sections([_sec('svc.postgres')])
    data = _data(fs, 'postgres:web')
    assert {k: data[k] for k in ('endpoint', 'identity', 'credential', 'failed_logins',
                                 'queried', 'reason', 'partial', 'version', 'not_tried',
                                 'other_endpoints', 'notes', 'scrubbed')} == {
        'endpoint': PG_SOCKET, 'identity': '7300000000000000001',
        'credential': {'kind': 'peer', 'file': None}, 'failed_logins': 0, 'queried': True,
        'reason': None, 'partial': False, 'version': '16.4', 'not_tried': [],
        'other_endpoints': [], 'notes': [], 'scrubbed': 0}
    assert data['databases'][:2] == [
        {'name': 'postgres', 'bytes': 7631663, 'allow_connections': True, 'template': False},
        {'name': 'shop', 'bytes': 91234567, 'allow_connections': True, 'template': False}]
    assert data['databases'][3]['template'] is True
    assert data['total_bytes'] == 7631663 + 91234567 + 20480000 + 7471104 + 7553027
    assert data['roles'][:2] == [
        {'name': 'postgres', 'superuser': True, 'login': True, 'replication': True,
         'password_set': False},
        {'name': 'shop', 'superuser': False, 'login': True, 'replication': False,
         'password_set': True}]
    assert data['hba'][0] == {'line': 89, 'type': 'local', 'databases': ['all'],
                              'users': ['postgres'], 'address': None, 'netmask': None,
                              'method': 'peer', 'error': None}
    assert data['hba'][2]['method'] == 'md5'
    assert data['settings']['shared_buffers'] == {'setting': '16384', 'unit': '8kB'}
    assert data['settings']['ssl'] == {'setting': 'on', 'unit': None}
    assert data['activity'] == {'none': 5, 'active': 1, 'idle': 7, 'idle in transaction': 1}
    assert data['replication_slots'] == [
        {'name': 'standby1', 'type': 'physical', 'active': True, 'database': None}]
    assert data['statements'][0] == {'calls': 120, 'total_ms': 5321.25, 'mean_ms': 44.344,
                                     'query': 'SELECT * FROM orders WHERE customer_id = $1'}
    assert data['schemas'][1] == {'database': 'shop', 'schema': 'public', 'tables': 12,
                                  'bytes': 88000000}
    assert [t['table'] for t in data['largest']] == ['orders', 'order_items', 'posts',
                                                     'scratch']
    assert data['largest'][0] == {
        'database': 'shop', 'schema': 'public', 'table': 'orders', 'bytes': 52428800,
        'live_rows': 180000, 'dead_rows': 2400, 'seq_scan': 3, 'idx_scan': 9100,
        'last_autovacuum': '2026-11-26T03:10:00Z', 'last_analyze': '2026-11-26T03:10:01Z'}
    assert data['largest'][1]['last_autovacuum'] is None
    assert data['largest'][1]['last_analyze'] == '2026-11-25T21:00:00Z'
    assert data['largest'][2]['last_autovacuum'] == '2026-11-19T22:30:00Z'
    assert data['tables_no_pk'] == [{'database': 'shop', 'schema': 'audit', 'table': 'events'},
                                    {'database': 'blog', 'schema': 'public',
                                     'table': 'legacy_hits'}]
    assert data['databases_not_read'] == [{'name': 'blog_archive', 'reason': 'not opened'}]


def test_postgres_docker_network_server_is_db_remote_keyed_by_written_name():
    fs = parse_sections([_sec('svc.postgres')])
    data = _data(fs, 'db_remote:web/postgres/pgdb:5432')
    assert data['engine'] == 'postgres' and data['name'] == 'pgdb'
    assert data['endpoint'] == '198.51.100.7:5432'
    assert data['credential'] == {'kind': 'app-env', 'file': '/srv/api/.env'}
    assert data['failed_logins'] == 1 and data['version'] == '15.8'
    assert data['notes'] == ['role passwords not read', 'pg_hba not read',
                             'statements not read']
    assert data['hba'] is None and data['statements'] is None
    assert [r['password_set'] for r in data['roles']] == [None]
    assert data['databases'][2] == {'name': 'closed', 'bytes': None,
                                    'allow_connections': True, 'template': False}
    assert data['total_bytes'] == 10500000
    assert data['settings'] == {'ssl': {'setting': 'off', 'unit': None}}
    assert data['replication_slots'] == [] and data['tables_no_pk'] == []


def test_postgres_servers_not_queried():
    fs = parse_sections([_sec('svc.postgres', 'not_queried')])
    data = _data(fs, 'postgres:web')
    assert {k: data[k] for k in ('endpoint', 'queried', 'reason', 'credential',
                                 'failed_logins', 'not_tried', 'other_endpoints',
                                 'databases', 'total_bytes')} == {
        'endpoint': PG_SOCKET, 'queried': False, 'reason': 'no credential',
        'credential': None, 'failed_logins': 0,
        'not_tried': [{'kind': 'peer', 'file': None, 'reason': 'needs root'}],
        'other_endpoints': [{'endpoint': '127.0.0.1:5432', 'queried': False,
                             'reason': 'login failed', 'failed_logins': 3}],
        'databases': None, 'total_bytes': None}
    remote = _data(fs, 'db_remote:web/postgres/%5B2001:db8::5%5D:5432')
    assert remote['partial'] is True and remote['queried'] is True
    assert remote['databases'] == [{'name': 'postgres', 'bytes': 7500000,
                                    'allow_connections': True, 'template': False}]
    assert remote['roles'] is None
    assert remote['notes'] == ['databases: client error']


def test_postgres_without_perl_and_in_a_container():
    fs = parse_sections([section('svc.postgres', '## postgres not queried: no perl\n',
                                 target='container:db')])
    data = _data(fs, 'postgres:web/db')
    assert data['queried'] is False and data['reason'] == 'no perl'
    assert data['endpoint'] is None and data['databases'] is None


REDIS_RUN_ID = '0123456789abcdef0123456789abcdef01234567'
REDIS_LOGIN_FAILED = ('## endpoints\nredis\t127.0.0.1:6379\tlisten\t-\n## sources\n'
                      'none\t-\tno\t-\n## notes\n## endpoint redis 127.0.0.1:6379\n'
                      '## login\n-\t-\t{failed}\t-\n## redis not queried: {reason}\n')


def test_redis_local_server_inventory():
    fs = parse_sections([_sec('svc.redis')], identity='base.identity')
    data = _data(fs, 'redis:web')
    assert data == {
        'endpoint': '127.0.0.1:6379', 'name': 'localhost', 'queried': True, 'reason': None,
        'identity': REDIS_RUN_ID, 'credential': {'kind': 'app-env', 'file': '/srv/shop/.env'},
        'failed_logins': 1, 'requirepass_set': True, 'version': '7.0.15',
        'run_id': REDIS_RUN_ID, 'mode': 'standalone', 'role': 'master', 'uptime_s': 172800,
        'config_file': '/etc/redis/redis.conf', 'connected_clients': 7,
        'used_memory': 3145728, 'used_memory_peak': 4194304, 'maxmemory': 268435456,
        'maxmemory_policy': 'allkeys-lru',
        'persistence': {'save': '', 'appendonly': 'yes', 'aof_enabled': True,
                        'rdb_last_save': '2025-11-27T11:00:00', 'rdb_last_bgsave_status': 'ok',
                        'rdb_changes_since_last_save': 42, 'aof_last_write_status': 'ok'},
        'keyspace': {'db0': {'keys': 120, 'expires': 30}, 'db2': {'keys': 4, 'expires': 0}},
        'stats': {'blocked_clients': 0, 'connected_slaves': 0, 'evicted_keys': 5,
                  'expired_keys': 300, 'keyspace_hits': 9000, 'keyspace_misses': 1000,
                  'rejected_connections': 0, 'total_connections_received': 1500},
        'slowlog_len': 2,
        'config': {'bind': '127.0.0.1 -::1', 'protected-mode': 'yes',
                   'maxmemory': '268435456', 'maxmemory-policy': 'allkeys-lru', 'save': '',
                   'appendonly': 'yes', 'port': '6379', 'tls-port': '0'},
        'not_tried': [], 'scrubbed': 0}


def test_redis_docker_network_server_without_config():
    fs = parse_sections([_sec('svc.redis')])
    data = _data(fs, 'db_remote:web/redis/cache:6379')
    assert (data['engine'], data['endpoint'], data['name']) == ('redis', '172.18.0.5:6379',
                                                               'cache')
    assert data['credential'] == {'kind': 'none', 'file': None}
    assert (data['failed_logins'], data['requirepass_set']) == (0, False)
    assert data['config'] is None and data['keyspace'] == {} and data['slowlog_len'] == 0
    assert data['persistence']['rdb_last_save'] is None
    assert data['persistence']['save'] is None and data['persistence']['aof_enabled'] is False
    assert (data['version'], data['identity']) == ('6.2.14', 'fedcba9876543210' * 2 + 'fedcba98')
    notes = _data(fs, 'coverage:web/svc.redis')['notes']
    assert 'config not read: CONFIG unavailable' in notes


@pytest.mark.parametrize('failed, reason, required', [
    (3, 'login failed', True), (0, 'INFO refused', None), (0, 'connection failed', None),
    (1, 'timeout', None)])
def test_redis_not_queried(failed, reason, required):
    text = REDIS_LOGIN_FAILED.format(failed=failed, reason=reason)
    data = _data(parse_sections([section('svc.redis', text)]), 'redis:web')
    assert (data['queried'], data['reason'], data['failed_logins']) == (False, reason, failed)
    assert (data['credential'], data['identity'], data['version']) == (None, None, None)
    assert data['requirepass_set'] is required
    assert data['config'] is None and data['keyspace'] is None


def test_redis_second_local_server_is_a_db_remote():
    one = fixture_text('svc.redis').split('## endpoint redis 172.18.0.5:6379\n')[0]
    two = one.split('## endpoint redis 127.0.0.1:6379\n')[1]
    fs = parse_sections([section('svc.redis', one + '## endpoint redis 127.0.0.1:6380\n' + two)])
    assert _data(fs, 'redis:web')['endpoint'] == '127.0.0.1:6379'
    other = _data(fs, 'db_remote:web/redis/127.0.0.1:6380')
    assert other['local'] is True and other['endpoint'] == '127.0.0.1:6380'


def test_redis_without_servers_gives_no_fact():
    text = '## endpoints\n## sources\nnone\t-\tno\t-\n## notes\n'
    fs = parse_sections([section('svc.redis', text)])
    assert fs.of_type('redis') == [] and fs.of_type('db_remote') == []


def test_redis_bad_login_row_raises():
    text = '## endpoint redis 127.0.0.1:6379\n## login\nnone\t-\n## scrubbed\n0\n'
    with pytest.raises(facts.ParseError):
        parse_sections([section('svc.redis', text)])


def test_service_facts_in_container_scope():
    fs = parse_sections([_sec('svc.php', target='container:app')])
    assert fs.get('php:web/app')['src'] == {'host': 'web', 'target': 'container:app',
                                            'probes': ['svc.php']}
