"""Tests for the database sidecar `probes/svc/db.pl`: discovery of endpoints and sources.

Every tree is made up under a temp root that `IM_DB_ROOT` points the sidecar at.
"""
import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import probes

HERE = Path(__file__).parent
DB_PL = HERE / 'probes' / 'svc' / 'db.pl'
EXCLUDE = '/nowhere\n/home/keep-out'
CORE_MODULES = {'strict', 'warnings', 'POSIX', 'Fcntl', 'Socket', 'IO::Socket::INET',
                'IO::Socket::UNIX', 'JSON::PP', 'MIME::Base64'}


def le_hex4(address):
    """An IPv4 address as `/proc/net` prints it: hex of the little-endian word."""
    return ipaddress.IPv4Address(address).packed[::-1].hex().upper()


def le_hex6(address):
    """An IPv6 address as `/proc/net/tcp6` prints it: four little-endian words."""
    raw = ipaddress.IPv6Address(address).packed
    return ''.join(raw[i:i + 4][::-1].hex().upper() for i in range(0, 16, 4))


def fake_proc(root, *, tcp=(), tcp6=(), unix=(), routes=(), inet6=(), routes6=(),
              devices=None):
    """Writes the `/proc/net` files the sidecar reads, and `/sys/class/net/<dev>/type`.

    tcp and tcp6 take (address, port, state hex); unix takes (path, listening);
    routes take (destination, mask, gateway[, device]); inet6 (address, prefix length);
    routes6 (destination, prefix length, next hop); devices {name: ARPHRD type}, eth0 = 1.
    """
    net = root / 'proc' / 'net'
    net.mkdir(parents=True, exist_ok=True)
    for dev, kind in (devices or {'eth0': 1}).items():
        put(root, f'/sys/class/net/{dev}/type', f'{kind}\n')
    routes = [r if len(r) == 4 else (*r, 'eth0') for r in routes]
    head = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n'
    rows = [f'   {n}: {le_hex4(a)}:{p:04X} 00000000:0000 {s} 00000000:00000000 00:00000000 '
            '00000000     0        0 1 1 0\n' for n, (a, p, s) in enumerate(tcp)]
    (net / 'tcp').write_text(head + ''.join(rows), encoding='utf-8')
    rows = [f'   {n}: {le_hex6(a)}:{p:04X} {"0" * 32}:0000 {s} 00000000:00000000 00:00000000 '
            '00000000     0        0 1 1 0\n' for n, (a, p, s) in enumerate(tcp6)]
    (net / 'tcp6').write_text(head + ''.join(rows), encoding='utf-8')
    rows = [f'0000000000000000: 00000002 00000000 {"00010000" if listening else "00000000"} '
            f'0001 01 {n + 100} {path}\n' for n, (path, listening) in enumerate(unix)]
    (net / 'unix').write_text('Num       RefCount Protocol Flags    Type St Inode Path\n'
                              + ''.join(rows), encoding='utf-8')
    rows = ['{}\t{}\t{}\t{:04X}\t0\t0\t0\t{}\t0\t0\t0\n'.format(
        dev, le_hex4(d), le_hex4(g), 3 if g != '0.0.0.0' else 1, le_hex4(m))
        for d, m, g, dev in routes]
    (net / 'route').write_text('Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\t'
                               'Mask\t\tMTU\tWindow\tIRTT\n' + ''.join(rows), encoding='utf-8')
    rows = [f'{ipaddress.IPv6Address(a).exploded.replace(":", "")} 02 {plen:02x} 00 80 eth0\n'
            for a, plen in inet6]
    (net / 'if_inet6').write_text(''.join(rows), encoding='utf-8')
    rows = [f'{ipaddress.IPv6Address(d).exploded.replace(":", "")} {plen:02x} {"0" * 32} 00 '
            f'{ipaddress.IPv6Address(h).exploded.replace(":", "")} 00000100 00000001 00000000 '
            f'{"00000003" if h != "::" else "00000001"}     eth0\n' for d, plen, h in routes6]
    (net / 'ipv6_route').write_text(''.join(rows), encoding='utf-8')


def put(root, rel, text, mode=None):
    """Writes a made-up file under the root; returns its path."""
    path = root / rel.lstrip('/')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')
    if mode is not None:
        path.chmod(mode)
    return path


def run_db(root, engine, mode='discover', exclude=EXCLUDE, trace=None):
    """Runs the sidecar on a fake root; returns (exit code, stdout, stderr)."""
    cmd = ['perl', str(DB_PL), engine, exclude, mode]
    if trace:
        cmd = ['strace', '-f', '-qq', '-o', str(trace), '-e', 'trace=file,network'] + cmd
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C',
           'IM_DB_ROOT': str(root)}
    proc = subprocess.run(cmd, capture_output=True, timeout=60, check=False, env=env)
    return proc.returncode, proc.stdout.decode(), proc.stderr.decode()


def parts(out):
    """The output's `## ` parts: {title: [line, ...]}."""
    got, title = {}, None
    for line in out.splitlines():
        if line.startswith('## '):
            title = line[3:]
            got[title] = []
        else:
            got.setdefault(title, []).append(line)
    return got


def discover(root, engine, *, secrets=(), **kw):
    """Runs discovery, asserts success and that no planted secret is printed."""
    code, out, err = run_db(root, engine, **kw)
    assert code == 0, err
    for secret in secrets:
        assert secret not in out and secret not in err, secret
    return parts(out)


def rows(lines):
    return [tuple(line.split('\t')) for line in lines]


# The usual network: a docker bridge on-link, a default route through it, one ULA prefix.
NET = {'routes': [('0.0.0.0', '0.0.0.0', '172.18.0.1'), ('172.18.0.0', '255.255.0.0', '0.0.0.0')],
       'inet6': [('fd00:0:0:1::2', 64)], 'routes6': [('::', 0, 'fd00:0:0:1::1')]}


def test_listeners_become_loopback_and_socket_endpoints(tmp_path):
    fake_proc(tmp_path, tcp=[('0.0.0.0', 3306, '0A'), ('0.0.0.0', 5432, '0A'),
                             ('127.0.0.1', 3307, '01')],
              tcp6=[('::', 3306, '0A')],
              unix=[('/run/mysqld/mysqld.sock', True), ('/tmp/mysql.sock', False),
                    ('/var/run/postgresql/.s.PGSQL.5432', True)], **NET)
    got = discover(tmp_path, 'mysql')
    assert rows(got['endpoints']) == [('mysql', '/run/mysqld/mysqld.sock', 'listen', '-'),
                                      ('mysql', '127.0.0.1:3306', 'listen', '-')]
    assert rows(got['sources']) == [('socket', '-', 'no', '/run/mysqld/mysqld.sock')]
    got = discover(tmp_path, 'postgres')
    assert rows(got['endpoints']) == [
        ('postgres', '/var/run/postgresql/.s.PGSQL.5432', 'listen', '-'),
        ('postgres', '127.0.0.1:5432', 'listen', '-')]
    assert rows(got['sources']) == [('peer', '-', 'no', '/var/run/postgresql/.s.PGSQL.5432')]


def test_ipv6_only_listener_and_specific_addresses(tmp_path):
    fake_proc(tmp_path, tcp=[('172.18.0.2', 6379, '0A'), ('203.0.113.5', 6379, '0A')],
              tcp6=[('::1', 6379, '0A')], **NET)
    got = discover(tmp_path, 'redis')
    assert rows(got['endpoints']) == [('redis', '[::1]:6379', 'listen', '-'),
                                      ('redis', '172.18.0.2:6379', 'listen', '-')]
    assert rows(got['sources']) == [('none', '-', 'no', '-')]
    assert rows(got['notes']) == [('outside reach', 'listen')]


def test_reach_rule_keeps_loopback_and_on_link_private_only(tmp_path):
    fake_proc(tmp_path, **NET)
    hosts = {'a': '127.0.0.1', 'b': '172.18.0.3', 'c': '203.0.113.7', 'd': '10.9.0.4',
             'e': 'fd00:0:0:1::5', 'f': 'localhost', 'g': '2001:db8::5'}
    for name, host in hosts.items():
        put(tmp_path, f'/srv/{name}/.env', f'DB_HOST={host}\nDB_USERNAME=PLANTED_user\n'
            'DB_PASSWORD=PLANTED_pw\n')
    got = discover(tmp_path, 'mysql', secrets=['PLANTED'])
    assert rows(got['endpoints']) == [
        ('mysql', '127.0.0.1:3306', 'app-env', '127.0.0.1'),
        ('mysql', '172.18.0.3:3306', 'app-env', '172.18.0.3'),
        ('mysql', '[fd00:0:0:1::5]:3306', 'app-env', 'fd00:0:0:1::5')]
    assert rows(got['notes']) == [('outside reach', f'/srv/{n}/.env') for n in 'cdg']
    assert rows(got['sources']) == [
        ('app-env', f'/srv/{n}/.env', 'yes', a) for n, a in
        [('a', '127.0.0.1:3306'), ('b', '172.18.0.3:3306'), ('c', '-'), ('d', '-'),
         ('e', '[fd00:0:0:1::5]:3306'), ('f', '127.0.0.1:3306'), ('g', '-')]]


def test_env_file_shapes_and_engine_choice(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/var/www/shop/.env',
        '# made up\nexport DB_HOST="172.18.0.3"\nDB_PORT=3307\nDB_USER=\'PLANTED_u1\'\n'
        'DB_PASSWORD="PLANTED pw # not a comment"\nAPP_KEY=PLANTED_key\n'
        'REDIS_HOST=172.18.0.4\nREDIS_PASSWORD=PLANTED_r1 # comment\n'
        'AMQP_URL=amqp://PLANTED_u2:PLANTED_p2@172.18.0.9:5672/vh\n')
    put(tmp_path, '/opt/api/.env', 'DB_CONNECTION=pgsql\nDB_HOST=localhost\n'
        'DB_USERNAME=PLANTED_u3\nDB_PASSWORD=PLANTED_p3\n')
    put(tmp_path, '/home/dev/site/.env',
        'DATABASE_URL=postgresql://PLANTED_u4:PLANTED_p4@[fd00:0:0:1::7]:5433/PLANTED_db\n'
        'REDIS_URL=redis://:PLANTED_p5@localhost:6380/0\n')
    secrets = ['PLANTED']
    got = discover(tmp_path, 'mysql', secrets=secrets)
    assert rows(got['sources']) == [('app-env', '/var/www/shop/.env', 'yes', '172.18.0.3:3307')]
    got = discover(tmp_path, 'postgres', secrets=secrets)
    assert rows(got['sources']) == [
        ('app-env', '/home/dev/site/.env', 'yes', '[fd00:0:0:1::7]:5433'),
        ('app-env', '/opt/api/.env', 'yes', '127.0.0.1:5432')]
    got = discover(tmp_path, 'redis', secrets=secrets)
    assert rows(got['endpoints']) == [
        ('redis', '127.0.0.1:6380', 'app-env', 'localhost'),
        ('redis', '172.18.0.4:6379', 'app-env', '172.18.0.4')]
    assert rows(got['sources']) == [('none', '-', 'no', '-'),
                                    ('app-env', '/home/dev/site/.env', 'no', '127.0.0.1:6380'),
                                    ('app-env', '/var/www/shop/.env', 'no', '172.18.0.4:6379')]
    got = discover(tmp_path, 'rabbitmq', secrets=secrets)
    assert rows(got['endpoints']) == [('rabbitmq', '172.18.0.9:15672', 'app-env', '172.18.0.9')]
    assert rows(got['sources']) == [('app-env', '/var/www/shop/.env', 'yes', '172.18.0.9:15672')]


WP = """<?php
define( 'DB_NAME', 'PLANTED_db' );
define('DB_USER', "PLANTED_user");
define( 'DB_PASSWORD', 'PLANTED_pw' );
define( 'DB_HOST', '172.18.0.3:3308' );
"""
DRUPAL = """<?php
$databases['default']['default'] = [
  'database' => 'PLANTED_db',
  'username' => 'PLANTED_user',
  'password' => 'PLANTED_pw',
  'host' => 'localhost',
  'port' => '5432',
  'driver' => 'pgsql',
];
"""
JOOMLA = """<?php
class JConfig {
\tpublic $dbtype = 'mysqli';
\tpublic $host = '172.18.0.3';
\tpublic $user = 'PLANTED_user';
\tpublic $password = 'PLANTED_pw';
\tpublic $db = 'PLANTED_db';
}
"""
PMA = """<?php
$i = 0;
$i++;
$cfg['Servers'][$i]['auth_type'] = 'config';
$cfg['Servers'][$i]['host'] = 'localhost';
$cfg['Servers'][$i]['user'] = 'PLANTED_user';
$cfg['Servers'][$i]['password'] = 'PLANTED_pw';
"""
MYCNF = '[mysqld]\npassword = PLANTED_other\n[client]\nhost     = localhost\n' \
        'user     = PLANTED_user\npassword = "PLANTED_pw"\nsocket   = /run/mysqld/mysqld.sock\n'
RABBIT = '# made up\nloopback_users.guest = true\ndefault_user = PLANTED_user\n' \
         'default_pass = PLANTED_pw\n'
ENVIRON = '\0'.join(['PATH=/usr/bin', 'MYSQL_ROOT_PASSWORD=PLANTED_root', 'MYSQL_USER=PLANTED_u',
                     'MYSQL_PASSWORD=PLANTED_pw', 'POSTGRES_PASSWORD=PLANTED_pg',
                     'RABBITMQ_DEFAULT_USER=PLANTED_ru', 'RABBITMQ_DEFAULT_PASS=PLANTED_rp',
                     'REDIS_PASSWORD=PLANTED_rd', '']).replace('\0', '\x00')


@pytest.mark.parametrize('engine,rel,text,want', [
    ('mysql', '/var/www/blog/wp-config.php', WP, ('wp-config', 'yes', '172.18.0.3:3308')),
    ('postgres', '/var/www/cms/sites/default/settings.php', DRUPAL,
     ('drupal', 'yes', '127.0.0.1:5432')),
    ('mysql', '/srv/portal/configuration.php', JOOMLA, ('joomla', 'yes', '172.18.0.3:3306')),
    ('mysql', '/opt/pma/config.inc.php', PMA, ('phpmyadmin', 'yes', '127.0.0.1:3306')),
    ('mysql', '/etc/mysql/debian.cnf', MYCNF, ('debian-cnf', 'yes', '-')),
    ('mysql', '/root/.my.cnf', MYCNF, ('root-my-cnf', 'yes', '-')),
    ('rabbitmq', '/etc/rabbitmq/rabbitmq.conf', RABBIT, ('rabbitmq-conf', 'yes', '-')),
])
def test_each_config_shape_gives_one_source(tmp_path, engine, rel, text, want):
    fake_proc(tmp_path, **NET)
    put(tmp_path, rel, text)
    got = discover(tmp_path, engine, secrets=['PLANTED'])
    assert rows(got['sources']) == [(want[0], rel, *want[1:])]


DRUPAL_SAMPLE = """<?php
/**
 * Database settings: a sample, as default.settings.php ships it.
 *
 * @code
 * $databases['default']['default'] = [
 *   'database' => 'databasename',
 *   'username' => 'sqlusername',
 *   'password' => 'sqlpassword',
 *   'host' => 'localhost',
 *   'driver' => 'mysql',
 * ];
 * @endcode
 */
// $databases['old']['default'] = ['username' => 'olduser', 'driver' => 'mysql'];
# $databases['older'] = ['username' => 'older', 'driver' => 'mysql'];
$databases['default']['default'] = [
  'username' => 'PLANTED_user',
  'password' => 'PLANTED_pw',
  'host' => '172.18.0.3',
  'driver' => 'pgsql',
];
"""


def test_drupal_sample_comments_are_skipped(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/var/www/cms/sites/default/settings.php', DRUPAL_SAMPLE)
    got = discover(tmp_path, 'postgres', secrets=['PLANTED', 'sqlpassword'])
    assert rows(got['sources']) == [
        ('drupal', '/var/www/cms/sites/default/settings.php', 'yes', '172.18.0.3:5432')]
    assert discover(tmp_path, 'mysql')['sources'] == []


def test_env_null_and_empty_values_are_no_secret(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', 'REDIS_HOST=127.0.0.1\nREDIS_PASSWORD=null\n'
        'DB_USERNAME=PLANTED_u\nDB_PASSWORD=null\nRABBITMQ_USER=\nRABBITMQ_PASSWORD=\n')
    put(tmp_path, '/srv/b/.env', 'REDIS_PASSWORD="null"\n')
    assert rows(discover(tmp_path, 'redis')['sources']) == [
        ('none', '-', 'no', '-'), ('app-env', '/srv/b/.env', 'no', '-')]
    assert rows(discover(tmp_path, 'mysql', secrets=['PLANTED'])['sources']) == [
        ('app-env', '/srv/a/.env', 'yes', '-')]
    assert discover(tmp_path, 'rabbitmq')['sources'] == []


def test_tunnel_routes_are_not_on_link(tmp_path):
    fake_proc(tmp_path, routes=[('10.0.0.0', '255.0.0.0', '0.0.0.0', 'wg0'),
                                ('172.17.0.0', '255.255.0.0', '0.0.0.0', 'docker0'),
                                ('192.168.9.0', '255.255.255.0', '0.0.0.0', 'tun9')],
              inet6=[('fd00:0:0:1::2', 64)], devices={'wg0': 65534, 'docker0': 1})
    (tmp_path / 'proc' / 'net' / 'if_inet6').write_text(
        'fd000000000000010000000000000002 05 40 00 80 wg0\n', encoding='utf-8')
    for name, host in (('a', '10.1.2.3'), ('b', '172.17.0.5'), ('c', '192.168.9.4'),
                       ('d', 'fd00:0:0:1::5')):
        put(tmp_path, f'/srv/{name}/.env', f'DB_HOST={host}\nDB_PASSWORD=PLANTED_pw\n')
    got = discover(tmp_path, 'mysql', secrets=['PLANTED'])
    assert rows(got['endpoints']) == [('mysql', '172.17.0.5:3306', 'app-env', '172.17.0.5')]
    assert rows(got['notes']) == [('outside reach', f'/srv/{n}/.env') for n in 'acd']


def hosts_name():
    """A non-loopback-special name the workstation's /etc/hosts resolves, or None."""
    try:
        text = Path('/etc/hosts').read_text(encoding='utf-8')
    except OSError:
        return None
    for line in text.splitlines():
        words = line.split('#', 1)[0].split()
        if words and words[0] in ('127.0.0.1', '::1'):
            for name in words[1:]:
                if name != 'localhost' and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', name):
                    return name
    return None


@pytest.mark.skipif(shutil.which('strace') is None or hosts_name() is None,
                    reason='needs strace and a loopback name in /etc/hosts')
def test_each_name_is_resolved_once(tmp_path):
    fake_proc(tmp_path, **NET)
    name = hosts_name()
    for sub in ('a', 'b', 'c'):
        put(tmp_path, f'/srv/{sub}/.env', f'DB_HOST={name}\nDB_PASSWORD=PLANTED_{sub}\n')
    trace = tmp_path.parent / f'{tmp_path.name}.trace'
    try:
        code, out, err = run_db(tmp_path, 'mysql', trace=trace)
        if code != 0 and 'ptrace' in err:
            pytest.skip('ptrace is not allowed here')
        assert code == 0, err
        calls = trace.read_text(encoding='utf-8', errors='replace').splitlines()
    finally:
        trace.unlink(missing_ok=True)
    assert len([c for c in calls if '"/etc/hosts"' in c and 'open' in c]) == 1
    assert [r[0] for r in rows(parts(out)['sources'])] == ['app-env'] * 3


def test_config_files_of_other_apps_are_ignored(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/x/settings.php', "<?php\n$settings = ['password' => 'PLANTED_pw'];\n")
    put(tmp_path, '/srv/x/configuration.php', "<?php\npublic $password = 'PLANTED_pw';\n")
    put(tmp_path, '/srv/x/config.inc.php', "<?php\n$cfg['blowfish_secret'] = 'PLANTED_pw';\n")
    put(tmp_path, '/srv/y/.env', 'APP_NAME=shop\n')
    got = discover(tmp_path, 'mysql', secrets=['PLANTED'])
    assert got['sources'] == []


def test_container_environment_and_working_folder(tmp_path):
    fake_proc(tmp_path, tcp=[('0.0.0.0', 15672, '0A')], **NET)
    put(tmp_path, '/proc/1/environ', ENVIRON + 'DB_HOST=172.18.0.3\x00DB_PASSWORD=PLANTED_e\x00')
    (tmp_path / 'app' / 'conf').mkdir(parents=True)
    os.symlink('/app', tmp_path / 'proc' / '1' / 'cwd')
    put(tmp_path, '/app/conf/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_cwd\n')
    secrets = ['PLANTED']
    got = discover(tmp_path, 'mysql', secrets=secrets)
    assert rows(got['sources']) == [
        ('app-env', '/app/conf/.env', 'no', '127.0.0.1:3306'),
        ('proc-environ', '/proc/1/environ', 'yes', '-'),
        ('proc-environ', '/proc/1/environ', 'yes', '-'),
        ('proc-environ', '/proc/1/environ', 'no', '172.18.0.3:3306')]
    got = discover(tmp_path, 'postgres', secrets=secrets)
    assert rows(got['sources']) == [('proc-environ', '/proc/1/environ', 'yes', '-')]
    got = discover(tmp_path, 'rabbitmq', secrets=secrets)
    assert rows(got['sources']) == [('guest', '-', 'yes', '127.0.0.1:15672'),
                                    ('proc-environ', '/proc/1/environ', 'yes', '-')]
    got = discover(tmp_path, 'redis', secrets=secrets)
    assert rows(got['sources']) == [('none', '-', 'no', '-'),
                                    ('proc-environ', '/proc/1/environ', 'no', '-')]


def test_sources_follow_the_decided_order_and_drop_duplicates(tmp_path):
    fake_proc(tmp_path, unix=[('/run/mysqld/mysqld.sock', True)], **NET)
    put(tmp_path, '/proc/1/environ',
        'MYSQL_ROOT_PASSWORD=PLANTED_a\x00DB_USERNAME=root\x00DB_PASSWORD=PLANTED_a\x00')
    put(tmp_path, '/var/www/b/wp-config.php', WP)
    put(tmp_path, '/var/www/a/.env', 'DB_PASSWORD=PLANTED_b\n')
    put(tmp_path, '/root/.my.cnf', MYCNF)
    put(tmp_path, '/etc/mysql/debian.cnf', MYCNF)
    got = discover(tmp_path, 'mysql', secrets=['PLANTED'])
    assert [r[0] for r in rows(got['sources'])] == [
        'socket', 'debian-cnf', 'root-my-cnf', 'app-env', 'wp-config', 'proc-environ']


def test_search_limits_depth_size_and_links(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/1/2/3/.env', 'DB_PASSWORD=PLANTED_kept\n')
    put(tmp_path, '/srv/1/2/3/4/.env', 'DB_PASSWORD=PLANTED_deep\n')
    put(tmp_path, '/srv/big/.env', 'DB_PASSWORD=PLANTED_big\n' + '#' * 262144)
    put(tmp_path, '/srv/real/.env', 'DB_PASSWORD=PLANTED_link\n')
    os.symlink('real', tmp_path / 'srv' / 'folder-link')
    (tmp_path / 'srv' / 'other').mkdir()
    os.symlink('../real/.env', tmp_path / 'srv' / 'other' / '.env')
    os.mkfifo(tmp_path / 'srv' / 'real' / 'wp-config.php')
    got = discover(tmp_path, 'mysql', secrets=['PLANTED'])
    assert [r[1] for r in rows(got['sources'])] == ['/srv/1/2/3/.env', '/srv/real/.env']


@pytest.mark.skipif(os.geteuid() == 0, reason='root reads a mode 000 file')
def test_unreadable_source_is_noted(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/app/.env', 'DB_PASSWORD=PLANTED_pw\n', mode=0)
    put(tmp_path, '/etc/mysql/debian.cnf', MYCNF, mode=0)
    got = discover(tmp_path, 'mysql', secrets=['PLANTED'])
    assert got['sources'] == []
    assert rows(got['notes']) == [('unreadable source', '/etc/mysql/debian.cnf'),
                                  ('unreadable source', '/srv/app/.env')]


def excluded_tree(root):
    """A tree with secrets under an excluded home, a look-alike home and links into it."""
    fake_proc(root, **NET)
    put(root, '/home/keep-out/app/.env', 'DB_PASSWORD=PLANTED_hidden\n')
    put(root, '/home/keep-out/wp-config.php', WP.replace('PLANTED', 'PLANTED_hidden'))
    put(root, '/home/keep-outer/app/.env', 'DB_PASSWORD=PLANTED_seen\n')
    (root / 'var' / 'www').mkdir(parents=True)
    os.symlink('/home/keep-out/app', root / 'var' / 'www' / 'site')
    os.symlink('/home/keep-out', root / 'srv')
    (root / 'proc' / '1').mkdir(parents=True)
    os.symlink('/home/keep-out/app', root / 'proc' / '1' / 'cwd')


def test_excluded_paths_are_never_listed(tmp_path):
    excluded_tree(tmp_path)
    for engine in ('mysql', 'postgres', 'redis', 'rabbitmq'):
        code, out, err = run_db(tmp_path, engine)
        assert code == 0, err
        assert 'keep-out/' not in out and 'hidden' not in out and err == ''
    got = parts(run_db(tmp_path, 'mysql')[1])
    assert rows(got['sources']) == [('app-env', '/home/keep-outer/app/.env', 'no', '-')]


@pytest.mark.skipif(shutil.which('strace') is None, reason='needs strace')
def test_excluded_paths_are_never_touched_and_nothing_connects(tmp_path):
    excluded_tree(tmp_path)
    trace = tmp_path.parent / f'{tmp_path.name}.trace'
    try:
        code, _, err = run_db(tmp_path, 'mysql', trace=trace)
        if code != 0 and 'ptrace' in err:
            pytest.skip('ptrace is not allowed here')
        assert code == 0, err
        calls = trace.read_text(encoding='utf-8', errors='replace').splitlines()
    finally:
        trace.unlink(missing_ok=True)
    keep_out = re.compile(re.escape(str(tmp_path)) + r'/home/keep-out(/|")')
    assert [c for c in calls if keep_out.search(c)] == []
    assert [c for c in calls if re.search(r'\b(connect|sendto|sendmsg)\(', c)] == []
    assert any('keep-outer' in c for c in calls)


@pytest.mark.parametrize('args', [('oracle', EXCLUDE, 'discover'), ('mysql', EXCLUDE, 'query'),
                                  ('mysql',)])
def test_bad_arguments_exit_2(tmp_path, args):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'IM_DB_ROOT': str(tmp_path)}
    proc = subprocess.run(['perl', str(DB_PL), *args], capture_output=True, timeout=30,
                          check=False, env=env)
    assert proc.returncode == 2 and proc.stdout == b''
    assert proc.stderr.decode().startswith('usage: ')


def test_missing_proc_files_give_empty_parts(tmp_path):
    got = discover(tmp_path, 'mysql')
    assert got == {'endpoints': [], 'sources': [], 'notes': []}


def test_sidecar_is_listed_with_its_hash():
    hashes = probes.read_sidecars(probes.DEFAULT_SIDECARS)
    assert probes.sidecar_error(DB_PL, hashes) is None


def test_sidecar_uses_core_perl_only():
    text = DB_PL.read_text(encoding='utf-8')
    used = set(re.findall(r'^use ([A-Za-z:]+)', text, re.MULTILINE))
    assert used and used <= CORE_MODULES
