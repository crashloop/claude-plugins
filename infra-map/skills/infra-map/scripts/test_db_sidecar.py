"""Tests for the database sidecar `probes/svc/db.pl`: discovery, login and query mode.

Every tree is made up under a temp root that `IM_DB_ROOT` points the sidecar at. Clients
are fakes first on `PATH`; servers are fakes bound to 127.0.0.1 on an ephemeral port.
"""
import base64
import contextlib
import http.server
import ipaddress
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import facts
import probecmds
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

    tcp and tcp6 take (address, port, state hex[, inode]); unix takes (path, listening),
    inode 100 + row number; routes take (destination, mask, gateway[, device]); inet6
    (address, prefix length); routes6 (destination, prefix length, next hop); devices
    {name: ARPHRD type}, eth0 = 1.
    """
    net = root / 'proc' / 'net'
    net.mkdir(parents=True, exist_ok=True)
    for dev, kind in (devices or {'eth0': 1}).items():
        put(root, f'/sys/class/net/{dev}/type', f'{kind}\n')
    routes = [r if len(r) == 4 else (*r, 'eth0') for r in routes]
    tcp, tcp6 = ([r if len(r) == 4 else (*r, 1) for r in rs] for rs in (tcp, tcp6))
    head = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n'
    rows = [f'   {n}: {le_hex4(a)}:{p:04X} 00000000:0000 {s} 00000000:00000000 00:00000000 '
            f'00000000     0        0 {i} 1 0\n' for n, (a, p, s, i) in enumerate(tcp)]
    (net / 'tcp').write_text(head + ''.join(rows), encoding='utf-8')
    rows = [f'   {n}: {le_hex6(a)}:{p:04X} {"0" * 32}:0000 {s} 00000000:00000000 00:00000000 '
            f'00000000     0        0 {i} 1 0\n' for n, (a, p, s, i) in enumerate(tcp6)]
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


def run_db(root, engine, mode='discover', exclude=EXCLUDE, trace=None, files='', labels=''):
    """Runs the sidecar on a fake root; returns (exit code, stdout, stderr).

    `files` is the FILES argument (target.json entries); `labels` the compose label lines
    a host-side probe body pipes in.
    """
    cmd = ['perl', str(DB_PL), engine, exclude, files, mode]
    if trace:
        cmd = ['strace', '-f', '-qq', '-o', str(trace), '-e', 'trace=file,network'] + cmd
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C',
           'IM_DB_ROOT': str(root)}
    proc = subprocess.run(cmd, capture_output=True, timeout=60, check=False, env=env,
                          input=labels.encode())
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


@pytest.mark.parametrize('args', [('oracle', EXCLUDE, '', 'discover'),
                                  ('mysql', EXCLUDE, '', 'query'),
                                  ('mysql',), ('mysql', EXCLUDE, '', 'query', 'nonesuch'),
                                  ('redis', EXCLUDE, '', 'discover', 'version'),
                                  ('redis', EXCLUDE, '', 'scan', 'version'),
                                  ('mysql', EXCLUDE, 'discover'),
                                  ('mysql', EXCLUDE, 'mysql\tini\t/x.conf', 'discover'),
                                  ('mysql', EXCLUDE, 'mysql\tmy-cnf\trel/x.cnf', 'discover')])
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
    used = set(re.findall(r'^use ([A-Za-z0-9:]+)', text, re.MULTILINE))
    assert used and used <= CORE_MODULES


# Query mode: logging in. The fake client stands for both mysql and psql.

FAKE_CLIENT = '''#!{python}
import json, os, re, sys, time
LOG, CONF = {log!r}, {conf!r}
defaults = None
for arg in sys.argv[1:]:
    if arg.startswith('--defaults-file=/dev/fd/'):
        with open(arg.split('=', 1)[1], 'rb') as f:
            defaults = f.read().decode('latin-1')
with open(CONF, encoding='utf-8') as f:
    conf = json.load(f)
def log(stdin):
    with open(LOG, 'a', encoding='utf-8') as f:
        f.write(json.dumps({{'argv': sys.argv, 'env': dict(os.environ), 'defaults': defaults,
                            'stdin': stdin}}) + '\\n')
if conf.get('hang'):
    log('')
    time.sleep(30)
if os.path.basename(sys.argv[0]) == 'psql':
    password = os.environ.get('PGPASSWORD')
else:
    found = re.search(r'^password="(.*)"$', defaults or '', re.M)
    password = found and found.group(1)
if password not in conf['accept']:
    log('')  # a refused client quits at once, reading no statement
    print('ERROR 1045 (28000): Access denied, password ' + str(password), file=sys.stderr)
    sys.exit(1)
# Like the real clients: one statement per line, each answered (and flushed) as it comes.
stdin = ''
while True:
    line = sys.stdin.readline()
    if not line:
        break
    stdin += line
    stmt = line.strip().rstrip(';')
    marker = re.fullmatch(r"SELECT '(## [a-z_]+)'", stmt)
    if marker:
        print(marker.group(1), flush=True)
    elif stmt in conf['answers']:
        print(conf['answers'][stmt].replace('ECHO', str(password)), flush=True)
    elif stmt == 'SET SESSION TRANSACTION READ ONLY' and not conf.get('refuse_ro'):
        pass
    elif stmt:
        print('ERROR 1193 (HY000): refused ' + stmt[:20], file=sys.stderr, flush=True)
log(stdin)
'''
MYSQL_VERSION = 'SELECT VERSION()'
MYSQL_IDENTITY = "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('server_uuid', 'server_uid')"
MYSQL_IDENTITY_ROW = 'server_uuid\t3e11fa47-71ca-11e1-9e33-c80aa9429562'
PG_VERSION = 'SELECT version(), system_identifier FROM pg_control_system()'
ANSWERS = {MYSQL_VERSION: '8.0.36', MYSQL_IDENTITY: MYSQL_IDENTITY_ROW,
           PG_VERSION: 'PostgreSQL 16.4\t7300000000000000001'}
MYSQL_VERSION_ROWS = [ANSWERS[MYSQL_VERSION], MYSQL_IDENTITY_ROW]


class FakeClients:
    """A bin folder holding fake `mysql` and `psql`; `calls()` reads what each run saw."""

    def __init__(self, root, accept=(), answers=None, hang=False, refuse_ro=False):
        self.bin = root.parent / f'{root.name}.bin'
        self.bin.mkdir()
        self.log = self.bin / 'calls.jsonl'
        conf = self.bin / 'conf.json'
        conf.write_text(json.dumps({'accept': list(accept), 'hang': hang, 'refuse_ro': refuse_ro,
                                    'answers': {**ANSWERS, **(answers or {})}}),
                        encoding='utf-8')
        text = FAKE_CLIENT.format(python=sys.executable, log=str(self.log), conf=str(conf))
        for name in ('mysql', 'psql'):
            (self.bin / name).write_text(text, encoding='utf-8')
            (self.bin / name).chmod(0o755)

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding='utf-8').splitlines()]

    def remove(self):
        shutil.rmtree(self.bin)


@contextlib.contextmanager
def fake_clients(root, **kw):
    clients = FakeClients(root, **kw)
    try:
        yield clients
    finally:
        clients.remove()


def run_query(root, engine, *names, path=None, files='', labels=''):
    """Runs `query` mode with only `path` on PATH; returns (exit code, stdout, stderr)."""
    env = {'PATH': str(path) if path else '/nonexistent', 'LC_ALL': 'C',
           'IM_DB_ROOT': str(root)}
    proc = subprocess.run([shutil.which('perl'), str(DB_PL), engine, EXCLUDE, files, 'query',
                           *(names or ('version',))],
                          capture_output=True, timeout=60, check=False, env=env,
                          input=labels.encode())
    return proc.returncode, proc.stdout.decode(), proc.stderr.decode()


def servers(out):
    """The per-server blocks of query output: [[(part title, [line, ...]), ...], ...]."""
    got, block = [], None
    for line in out.splitlines():
        if line.startswith('## endpoint '):
            block = [(line[3:], [])]
            got.append(block)
        elif block is not None and line.startswith('## '):
            block.append((line[3:], []))
        elif block is not None:
            block[-1][1].append(line)
    return got


def no_secret(secret, code, out, err, calls):
    """Asserts the secret is in no output and no argv, and that the sidecar exited 0."""
    assert code == 0, err
    assert secret not in out and secret not in err
    for call in calls:
        assert not [a for a in call['argv'] if secret in a]


def test_mysql_login_passes_the_secret_on_an_inherited_pipe(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=172.18.0.3\nDB_USERNAME=app\n'
        'DB_PASSWORD=PLANTED_my1\n')
    with fake_clients(tmp_path, accept=['PLANTED_my1']) as fake:
        code, out, err = run_query(tmp_path, 'mysql', 'version', path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED_my1', code, out, err, calls)
    assert len(calls) == 1
    call = calls[0]
    assert re.fullmatch(r'--defaults-file=/dev/fd/\d+', call['argv'][1])
    assert call['argv'][2:] == ['--no-auto-rehash', '-N', '-B', '-n', '--force',
                                '--connect-timeout=5']
    assert call['defaults'] == ('[client]\nuser="app"\npassword="PLANTED_my1"\n'
                                'host=172.18.0.3\nport=3306\n')
    assert not [v for v in call['env'].values() if 'PLANTED' in v]
    # READ ONLY alone first; the rest is sent only once the preamble marker came back clean.
    assert call['stdin'] == ('SET SESSION TRANSACTION READ ONLY;\n'
                             "SELECT '## preamble';\n"
                             'SET SESSION max_execution_time=5000;\n'
                             'SET SESSION max_statement_time=5;\n'
                             f"SELECT '## version';\n{MYSQL_VERSION};\n{MYSQL_IDENTITY};\n")
    assert servers(out) == [[
        ('endpoint mysql 172.18.0.3:3306', []),
        ('login', ['app-env\t/srv/a/.env\t0\t172.18.0.3:3306']),
        ('version', MYSQL_VERSION_ROWS), ('scrubbed', ['0'])]]
    # The discovery parts come first, as discover prints them.
    assert out.startswith('## endpoints\nmysql\t172.18.0.3:3306\tapp-env\t172.18.0.3\n')


def test_postgres_secret_is_only_in_pgpassword(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/opt/api/.env', 'DB_CONNECTION=pgsql\nDB_HOST=localhost\n'
        'DB_USERNAME=app\nDB_PASSWORD=PLANTED_pg1\n')
    with fake_clients(tmp_path, accept=['PLANTED_pg1']) as fake:
        code, out, err = run_query(tmp_path, 'postgres', path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED_pg1', code, out, err, calls)
    env = calls[0]['env']
    assert [k for k, v in env.items() if 'PLANTED' in v] == ['PGPASSWORD']
    assert {k: v for k, v in env.items() if k != 'PGPASSWORD'} == {
        'PATH': str(fake.bin), 'LC_ALL': 'C', 'HOME': '/nonexistent', 'PGHOST': '127.0.0.1',
        'PGPORT': '5432', 'PGUSER': 'app', 'PGDATABASE': 'postgres', 'PGCONNECT_TIMEOUT': '5',
        'PGOPTIONS': '-c default_transaction_read_only=on -c statement_timeout=5s'}
    # -w: never prompt, so stdin is never read as a password.
    assert calls[0]['argv'][1:] == ['-X', '-q', '-w', '-A', '-t', '-F', '\t']
    assert calls[0]['defaults'] is None
    assert calls[0]['stdin'] == f"SELECT '## version';\n{PG_VERSION};\n"
    assert servers(out) == [[
        ('endpoint postgres 127.0.0.1:5432', []),
        ('login', ['app-env\t/opt/api/.env\t0\t127.0.0.1:5432']),
        ('version', [ANSWERS[PG_VERSION]]), ('scrubbed', ['0'])]]


def four_sources(root, engine):
    """Four made-up app sources for one local server, each with its own wrong secret."""
    extra = 'DB_CONNECTION=pgsql\n' if engine == 'postgres' else ''
    for n in range(4):
        put(root, f'/srv/{n}/.env', f'{extra}DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_w{n}\n')


@pytest.mark.parametrize('engine', ['mysql', 'postgres'])
def test_a_fourth_source_is_never_tried(tmp_path, engine):
    fake_proc(tmp_path, **NET)
    four_sources(tmp_path, engine)
    with fake_clients(tmp_path, accept=['PLANTED_w3']) as fake:
        code, out, err = run_query(tmp_path, engine, path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert len(calls) == 3
    tried = [c['env'].get('PGPASSWORD') or c['defaults'] for c in calls]
    assert [n for n in range(4) if any(f'PLANTED_w{n}' in t for t in tried)] == [0, 1, 2]
    port = 3306 if engine == 'mysql' else 5432
    assert servers(out) == [[(f'endpoint {engine} 127.0.0.1:{port}', []),
                             ('login', ['-\t-\t3\t-']),
                             (f'{engine} not queried: login failed', [])]]


def test_the_first_working_source_stops_the_attempts(tmp_path):
    fake_proc(tmp_path, **NET)
    four_sources(tmp_path, 'mysql')
    with fake_clients(tmp_path, accept=['PLANTED_w1']) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert len(calls) == 2
    assert servers(out)[0][1] == ('login', ['app-env\t/srv/1/.env\t1\t127.0.0.1:3306'])


def test_echoed_secret_is_redacted(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD="PLANTED\tx1"\n')
    answers = {MYSQL_VERSION: '8.0.36 ECHO and again ECHO'}
    with fake_clients(tmp_path, accept=['PLANTED\\tx1'], answers=answers) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
        calls = fake.calls()
    assert 'PLANTED' not in out and code == 0, err
    assert calls[0]['defaults'].splitlines()[1] == 'password="PLANTED\\tx1"'
    assert servers(out)[0][2:] == [
        ('version', ['8.0.36 SECRET:redacted and again SECRET:redacted', MYSQL_IDENTITY_ROW]),
        ('scrubbed', ['2'])]


def test_a_line_that_looks_like_a_part_is_escaped(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_p\n')
    answers = {MYSQL_VERSION: '## endpoint mysql 1.2.3.4:1'}
    with fake_clients(tmp_path, accept=['PLANTED_p'], answers=answers) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
    assert code == 0, err
    assert servers(out)[0][2] == ('version', ['\\## endpoint mysql 1.2.3.4:1',
                                              MYSQL_IDENTITY_ROW])


def test_a_hanging_client_is_killed_after_10_s(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_p\n')
    put(tmp_path, '/srv/b/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_q\n')
    with fake_clients(tmp_path, accept=['PLANTED_p'], hang=True) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert len(calls) == 1
    assert servers(out) == [[('endpoint mysql 127.0.0.1:3306', []),
                             ('login', ['-\t-\t1\t-']),
                             ('mysql not queried: timeout', [])]]


def test_missing_client_and_no_credential(tmp_path):
    fake_proc(tmp_path, tcp=[('127.0.0.1', 5432, '0A')], **NET)
    code, out, err = run_query(tmp_path, 'postgres')
    assert code == 0, err
    assert servers(out) == [[('endpoint postgres 127.0.0.1:5432', []),
                             ('postgres not queried: no client', [])]]
    with fake_clients(tmp_path) as fake:
        code, out, err = run_query(tmp_path, 'postgres', path=fake.bin)
        assert fake.calls() == []
    assert servers(out) == [[('endpoint postgres 127.0.0.1:5432', []),
                             ('login', ['-\t-\t0\t-']),
                             ('postgres not queried: no credential', [])]]


@pytest.mark.skipif(os.geteuid() == 0, reason='root may use socket and peer auth')
def test_socket_and_peer_need_root_and_join_one_server(tmp_path):
    fake_proc(tmp_path, tcp=[('0.0.0.0', 3306, '0A', 555)],
              unix=[('/run/mysqld/mysqld.sock', True)], **NET)
    for fd, inode in (('3', 100), ('4', 555)):
        (tmp_path / 'proc' / '77' / 'fd').mkdir(parents=True, exist_ok=True)
        os.symlink(f'socket:[{inode}]', tmp_path / 'proc' / '77' / 'fd' / fd)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_p\n')
    with fake_clients(tmp_path, accept=['PLANTED_p']) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert len(calls) == 1
    assert '\nsame server\t127.0.0.1:3306\n' in out
    assert servers(out) == [[
        ('endpoint mysql /run/mysqld/mysqld.sock', []),
        ('login', ['app-env\t/srv/a/.env\t0\t127.0.0.1:3306']),
        ('not tried', ['socket\t-\tneeds root']),
        ('version', MYSQL_VERSION_ROWS), ('scrubbed', ['0'])]]
    # Without the process evidence the two stay apart, and the socket has no credential.
    shutil.rmtree(tmp_path / 'proc' / '77')
    with fake_clients(tmp_path, accept=['PLANTED_p']) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
    assert [b[0][0] for b in servers(out)] == ['endpoint mysql /run/mysqld/mysqld.sock',
                                               'endpoint mysql 127.0.0.1:3306']
    assert servers(out)[0][1:] == [('login', ['-\t-\t0\t-']),
                                   ('not tried', ['socket\t-\tneeds root']),
                                   ('mysql not queried: no credential', [])]


def test_unaddressed_source_uses_the_socket_and_var_run_matches_run(tmp_path):
    fake_proc(tmp_path, unix=[('/run/mysqld/mysqld.sock', True)], **NET)
    put(tmp_path, '/etc/mysql/debian.cnf', '[client]\nuser = maint\npassword = PLANTED_d\n'
        'socket = /var/run/mysqld/mysqld.sock\n')
    with fake_clients(tmp_path, accept=['PLANTED_d']) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    # Paths the sidecar hands out lie under IM_DB_ROOT, as every path it reads.
    assert calls[0]['defaults'] == ('[client]\nuser="maint"\npassword="PLANTED_d"\n'
                                    f'socket={tmp_path}/run/mysqld/mysqld.sock\n')
    assert servers(out)[0][1] == (
        'login', ['debian-cnf\t/etc/mysql/debian.cnf\t0\t/run/mysqld/mysqld.sock'])


def test_a_source_naming_an_unreached_host_is_never_sent(tmp_path):
    fake_proc(tmp_path, tcp=[('127.0.0.1', 3306, '0A')], **NET)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=203.0.113.7\nDB_PASSWORD=PLANTED_far\n')
    with fake_clients(tmp_path, accept=['PLANTED_far']) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
        assert fake.calls() == []
    assert code == 0 and 'PLANTED' not in out, err
    assert servers(out)[0][-1] == ('mysql not queried: no credential', [])


# Fake Redis and RabbitMQ servers, bound to loopback only.

# The made-up `INFO all` and `CONFIG GET` answers of the fake Redis; no `tls-port` (Redis 5).
REDIS_INFO = ('# Server\nredis_version:7.2.4\nredis_mode:standalone\nrun_id:' + 'b' * 40
              + '\nuptime_in_seconds:86400\n\n# Clients\nconnected_clients:3\n\n# Memory\n'
              'used_memory:1048576\nused_memory_peak:2097152\nmaxmemory:0\n'
              'maxmemory_policy:noeviction\n\n# Persistence\nrdb_last_save_time:1764237600\n'
              'rdb_last_bgsave_status:ok\naof_enabled:0\n\n# Replication\nrole:master\n\n'
              '# Keyspace\ndb0:keys=12,expires=2,avg_ttl=0\n')
REDIS_CONFIG = {'bind': '127.0.0.1 -::1', 'protected-mode': 'yes', 'maxmemory': '0',
                'maxmemory-policy': 'noeviction', 'save': '3600 1 300 100', 'appendonly': 'no',
                'port': '6379'}

class FakeRedis(socketserver.ThreadingTCPServer):
    """Speaks just enough RESP: INFO, AUTH; records every command it receives."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, password=None, user=None, refuse=None, config=True):
        super().__init__(('127.0.0.1', 0), RedisHandler)
        self.password, self.user, self.commands, self.connections = password, user, [], 0
        self.refuse = refuse  # an error line every command gets, such as `-NOPERM`
        self.config = config  # False: CONFIG is renamed away, as `rename-command` does


class RedisHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.server.connections += 1
        authed = self.server.password is None
        while True:
            head = self.rfile.readline()
            if not head.startswith(b'*'):
                return
            args = []
            for _ in range(int(head[1:])):
                size = int(self.rfile.readline()[1:])
                args.append(self.rfile.read(size + 2)[:-2].decode())
            self.server.commands.append(args)
            if self.server.refuse:
                self.wfile.write(self.server.refuse.encode() + b'\r\n')
            elif args[0] == 'AUTH':
                want = [self.server.password] if self.server.user is None else [
                    self.server.user, self.server.password]
                authed = args[1:] == want
                self.wfile.write(b'+OK\r\n' if authed else b'-WRONGPASS invalid password\r\n')
            elif not authed:
                self.wfile.write(b'-NOAUTH Authentication required.\r\n')
            elif args == ['INFO', 'server']:
                body = (f'# Server\r\nredis_version:7.2.4\r\nrun_id:{"a" * 40}\r\n'
                        f'echo:{self.server.password}\r\n').encode()
                self.wfile.write(b'$%d\r\n%s\r\n' % (len(body), body))
            elif args == ['INFO', 'all']:
                body = REDIS_INFO.replace('\n', '\r\n').encode()
                self.wfile.write(b'$%d\r\n%s\r\n' % (len(body), body))
            elif args[:2] == ['CONFIG', 'GET'] and len(args) == 3 and self.server.config:
                pair = [args[2], REDIS_CONFIG[args[2]]] if args[2] in REDIS_CONFIG else []
                self.wfile.write(b'*%d\r\n' % len(pair) + b''.join(
                    b'$%d\r\n%s\r\n' % (len(v), v.encode()) for v in pair))
            elif args == ['SLOWLOG', 'LEN']:
                self.wfile.write(b':4\r\n')
            else:
                self.wfile.write(b'-ERR unknown command\r\n')


class FakeRabbit(http.server.ThreadingHTTPServer):
    """A management API: GET with Basic auth; records (path, user, password) per request."""

    daemon_threads = True

    def __init__(self, user, password, status=200, routes=None):
        super().__init__(('127.0.0.1', 0), RabbitHandler)
        self.user, self.password, self.status, self.requests = user, password, status, []
        self.routes = routes or {}  # path: (status, JSON value) once logged in


class RabbitHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        auth = self.headers.get('Authorization', '')
        user, _, password = base64.b64decode(auth[6:]).decode().partition(':')
        self.server.requests.append((self.path, user, password))
        ok = (user, password) == (self.server.user, self.server.password)
        status = self.server.status if ok else 401
        body = json.dumps({'rabbitmq_version': '3.13.1', 'cluster_name': 'rabbit@example.org',
                           'echo': password, 'auth': auth[6:]}).encode()
        if ok and self.path in self.server.routes:
            status, value = self.server.routes[self.path]
            body = json.dumps(value).encode()
        body = body if status == 200 else b'{}'
        self.send_response(status)
        # Cowboy's order: a length followed by more headers, each line ending in CRLF.
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def serving(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_redis_tries_none_then_auth_on_one_connection(tmp_path):
    fake_proc(tmp_path, **NET)
    with serving(FakeRedis(password='PLANTED_r1')) as port:
        put(tmp_path, '/srv/a/.env', f'REDIS_HOST=127.0.0.1\nREDIS_PORT={port}\n'
            'REDIS_PASSWORD=PLANTED_r1\n')
        code, out, err = run_query(tmp_path, 'redis')
    assert code == 0 and 'PLANTED' not in out and 'PLANTED' not in err, err
    got = servers(out)
    assert got[0][:2] == [(f'endpoint redis 127.0.0.1:{port}', []),
                          ('login', [f'app-env\t/srv/a/.env\t1\t127.0.0.1:{port}'])]
    assert got[0][2][0] == 'version'
    assert 'echo:SECRET:redacted' in got[0][2][1] and 'redis_version:7.2.4' in got[0][2][1]
    assert got[0][3] == ('scrubbed', ['1'])


def test_redis_commands_cap_and_acl_user(tmp_path):
    fake_proc(tmp_path, **NET)
    fake = FakeRedis(password='PLANTED_ok', user='app')
    with serving(fake) as port:
        for n in range(3):
            put(tmp_path, f'/srv/{n}/.env', f'REDIS_HOST=127.0.0.1\nREDIS_PORT={port}\n'
                f'REDIS_USERNAME=app\nREDIS_PASSWORD=PLANTED_w{n}\n')
        put(tmp_path, '/srv/3/.env', f'REDIS_HOST=127.0.0.1\nREDIS_PORT={port}\n'
            'REDIS_USERNAME=app\nREDIS_PASSWORD=PLANTED_ok\n')
        code, out, err = run_query(tmp_path, 'redis')
    assert code == 0 and 'PLANTED' not in out, err
    assert fake.connections == 1
    assert fake.commands == [['INFO', 'server'], ['AUTH', 'app', 'PLANTED_w0'],
                             ['AUTH', 'app', 'PLANTED_w1']]
    assert servers(out)[0][1:] == [('login', ['-\t-\t3\t-']),
                                   ('redis not queried: login failed', [])]


def test_redis_without_password_needs_no_credential(tmp_path):
    fake_proc(tmp_path, **NET)
    fake = FakeRedis()
    with serving(fake) as port:
        put(tmp_path, '/srv/a/.env', f'REDIS_HOST=localhost\nREDIS_PORT={port}\n')
        code, out, err = run_query(tmp_path, 'redis')
    assert code == 0, err
    assert fake.commands == [['INFO', 'server']]
    assert servers(out)[0][1] == ('login', [f'none\t-\t0\t127.0.0.1:{port}'])


RABBIT_CONF = 'management.tcp.port = {port}\ndefault_user = app\ndefault_pass = PLANTED_rc\n'


def test_rabbitmq_tries_guest_on_loopback_then_the_conf(tmp_path):
    fake = FakeRabbit('app', 'PLANTED_rc')
    with serving(fake) as port:
        fake_proc(tmp_path, tcp=[('0.0.0.0', port, '0A')], **NET)
        put(tmp_path, '/etc/rabbitmq/rabbitmq.conf', RABBIT_CONF.format(port=port))
        code, out, err = run_query(tmp_path, 'rabbitmq')
    assert code == 0 and 'PLANTED' not in out and 'PLANTED' not in err, err
    assert fake.requests == [('/api/overview', 'guest', 'guest'),
                             ('/api/overview', 'app', 'PLANTED_rc')]
    got = servers(out)[0]
    assert got[:2] == [(f'endpoint rabbitmq 127.0.0.1:{port}', []),
                       ('login', [f'rabbitmq-conf\t/etc/rabbitmq/rabbitmq.conf\t1'
                                  f'\t127.0.0.1:{port}'])]
    echoed = json.loads(got[2][1][0])
    # The Basic token the server echoes is a form of the secret too.
    assert echoed['echo'] == echoed['auth'] == 'SECRET:redacted'
    assert base64.b64encode(b'app:PLANTED_rc').decode() not in out
    assert got[3] == ('scrubbed', ['2'])


def test_percent_encoded_secret_is_redacted(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD="PLANTED x/1"\n')
    answers = {MYSQL_VERSION: '8.0.36 PLANTED%20x%2F1'}
    with fake_clients(tmp_path, accept=['PLANTED x/1'], answers=answers) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
    assert code == 0 and 'PLANTED' not in out, err
    assert servers(out)[0][2] == ('version', ['8.0.36 SECRET:redacted', MYSQL_IDENTITY_ROW])


def test_refused_read_only_session_runs_nothing_more(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_p\n')
    with fake_clients(tmp_path, accept=['PLANTED_p'], refuse_ro=True) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert calls[0]['stdin'] == "SET SESSION TRANSACTION READ ONLY;\nSELECT '## preamble';\n"
    assert servers(out) == [[('endpoint mysql 127.0.0.1:3306', []),
                             ('login', ['app-env\t/srv/a/.env\t0\t127.0.0.1:3306']),
                             ('mysql not queried: read-only session refused', [])]]


# MySQL and MariaDB inventory (#31).

MYSQL_NAMES = ('sizes', 'engines', 'largest', 'no_pk', 'myisam', 'status', 'variables',
               'digests', 'accounts', 'replica')


def sent_statements(stdin):
    """The statements of a client's stdin after the version, markers as `## name`."""
    lines = [line.rstrip(';') for line in stdin.splitlines()]
    lines = lines[lines.index("SELECT '## version'") + 3:]
    return [re.sub(r"^SELECT '(## [a-z_]+)'$", r'\1', line) for line in lines]


@pytest.mark.parametrize('version, replica, accounts', [
    ('8.0.36-0ubuntu0.22.04.1', 'SHOW REPLICA STATUS', 'account_locked'),
    ('8.0.21', 'SHOW SLAVE STATUS', 'account_locked'),
    ('5.7.5-log', 'SHOW SLAVE STATUS', 'CONCAT(Password'),
    ('10.5.1-MariaDB', 'SHOW REPLICA STATUS', 'CONCAT(Password'),
    ('10.4.32-MariaDB-1:10.4.32+maria~deb10', 'SHOW SLAVE STATUS', 'CONCAT(Password'),
    ('unreadable', 'SHOW SLAVE STATUS', 'CONCAT(Password')])
def test_mysql_inventory_picks_statements_by_the_version_read(tmp_path, version, replica,
                                                             accounts):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_m\n')
    answers = {MYSQL_VERSION: version, replica: '\t192.0.2.9\t-\t3306'}
    with fake_clients(tmp_path, accept=['PLANTED_m'], answers=answers) as fake:
        code, out, err = run_query(tmp_path, 'mysql', *MYSQL_NAMES, path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    sent = sent_statements(calls[0]['stdin'])
    assert [s for s in sent if s.startswith('## ')] == [f'## {n}' for n in MYSQL_NAMES]
    # One statement per picked name, the one the version calls for.
    picked = sent[sent.index('## accounts') + 1:]
    assert len(picked) == 3 and accounts in picked[0] and picked[2] == replica
    listed = probecmds.read_statements(HERE / 'probes' / 'mysql-statements.txt')
    assert [s for s in sent if not s.startswith('## ')] and \
        not [s for s in sent if not s.startswith('## ') and s not in listed]
    got = dict(servers(out)[0][2:])
    assert list(got) == ['version', *MYSQL_NAMES, 'scrubbed']
    assert got['version'] == [version, MYSQL_IDENTITY_ROW]
    assert got['replica'] == ['\t192.0.2.9\t-\t3306']


def test_mysql_picked_stage_is_not_sent_when_the_login_fails(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_m\n')
    with fake_clients(tmp_path, accept=['other']) as fake:
        code, out, err = run_query(tmp_path, 'mysql', *MYSQL_NAMES, path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert [c['stdin'] for c in calls] == ['']
    assert servers(out)[0][-1] == ('mysql not queried: login failed', [])


def test_peer_switch_sets_gid_then_groups_then_uid():
    # Root only at run time; the order is checked in the source.
    text = DB_PL.read_text(encoding='utf-8')
    body = text[text.index('sub run_client'):text.index('sub sql_input')]
    steps = [body.index(s) for s in ('POSIX::setgid($uid->[1])', '$) = "$uid->[1] $uid->[1]"',
                                     'POSIX::setuid($uid->[0])', '_exit(126)')]
    assert steps == sorted(steps)
    check = body[steps[2]:body.index("$SIG{PIPE} = 'DEFAULT'")]
    for held in ('$(', '$)', '$<', '$>'):
        assert held in check, held


@pytest.mark.parametrize('refuse', ['-ERR unknown command', '-NOPERM this user has no rights'])
def test_redis_error_other_than_noauth_sends_no_secret(tmp_path, refuse):
    fake_proc(tmp_path, **NET)
    fake = FakeRedis(password='PLANTED_r', refuse=refuse)
    with serving(fake) as port:
        put(tmp_path, '/srv/a/.env', f'REDIS_HOST=127.0.0.1\nREDIS_PORT={port}\n'
            'REDIS_PASSWORD=PLANTED_r\n')
        code, out, err = run_query(tmp_path, 'redis')
    assert code == 0 and 'PLANTED' not in out, err
    assert fake.commands == [['INFO', 'server']]
    assert servers(out)[0][1:] == [('login', ['-\t-\t0\t-']),
                                   ('redis not queried: INFO refused', [])]


def test_rabbitmq_length_header_before_others_ends_each_reply(tmp_path):
    # A CR left on the length made the sidecar read until the server closed the connection.
    fake = FakeRabbit('app', 'PLANTED_rc')
    with serving(fake) as port:
        fake_proc(tmp_path, tcp=[('0.0.0.0', port, '0A')], **NET)
        put(tmp_path, '/etc/rabbitmq/rabbitmq.conf', RABBIT_CONF.format(port=port))
        start = time.monotonic()
        code, out, err = run_query(tmp_path, 'rabbitmq')
        elapsed = time.monotonic() - start
    assert code == 0, err
    assert servers(out)[0][1][1][0].startswith('rabbitmq-conf\t')
    assert elapsed < 5, elapsed


def test_rabbitmq_cap_counts_guest(tmp_path):
    fake = FakeRabbit('app', 'PLANTED_none')
    with serving(fake) as port:
        fake_proc(tmp_path, tcp=[('0.0.0.0', port, '0A')], **NET)
        put(tmp_path, '/etc/rabbitmq/rabbitmq.conf', RABBIT_CONF.format(port=port))
        put(tmp_path, '/srv/a/.env', 'RABBITMQ_HOST=127.0.0.1\nRABBITMQ_USER=app\n'
            'RABBITMQ_PASSWORD=PLANTED_ra\n')
        put(tmp_path, '/proc/1/environ', 'RABBITMQ_DEFAULT_USER=app\x00'
            'RABBITMQ_DEFAULT_PASS=PLANTED_env\x00')
        code, out, err = run_query(tmp_path, 'rabbitmq')
    assert code == 0 and 'PLANTED' not in out, err
    assert [r[1:] for r in fake.requests] == [('guest', 'guest'), ('app', 'PLANTED_ra'),
                                              ('app', 'PLANTED_rc')]
    assert servers(out)[0][1:] == [('login', ['-\t-\t3\t-']),
                                   ('rabbitmq not queried: login failed', [])]


def test_rabbitmq_404_means_no_management_api(tmp_path):
    fake = FakeRabbit('guest', 'guest', status=404)
    with serving(fake) as port:
        fake_proc(tmp_path, tcp=[('0.0.0.0', port, '0A')], **NET)
        put(tmp_path, '/etc/rabbitmq/rabbitmq.conf', f'management.tcp.port = {port}\n')
        code, out, err = run_query(tmp_path, 'rabbitmq')
    assert code == 0, err
    assert servers(out)[0][1:] == [('login', ['-\t-\t0\t-']),
                                   ('rabbitmq not queried: management API absent', [])]


# RabbitMQ inventory (#34): the management API paths after the login.
RABBIT_NAMES = ('vhosts', 'users', 'queues', 'nodes', 'connections')
RABBIT_PATHS = {
    'vhosts': '/api/vhosts',
    'users': '/api/users?columns=name,tags',
    'queues': '/api/queues?columns=name,vhost,messages,consumers,durable,state,memory'
              '&sort=messages&sort_reverse=true&page=1&page_size=500',
    'nodes': '/api/nodes',
    'connections': '/api/connections?columns=name&page=1&page_size=1',
}
RABBIT_USERS = [{'name': 'guest', 'tags': ['administrator'], 'password_hash': 'PLANTED_h1',
                 'hashing_algorithm': 'rabbit_password_hashing_sha256'},
                {'name': 'shop', 'tags': [], 'password_hash': 'PLANTED_h2', 'limits': {}}]


def rabbit_run(tmp_path, routes, *, tcp=None):
    """A loopback management API with `routes`, queried for every inventory name by guest."""
    fake = FakeRabbit('guest', 'guest', routes=routes)
    with serving(fake) as port:
        fake_proc(tmp_path, tcp=tcp or [('0.0.0.0', port, '0A')], **NET)
        put(tmp_path, '/etc/rabbitmq/rabbitmq.conf', f'management.tcp.port = {port}\n')
        code, out, err = run_query(tmp_path, 'rabbitmq', *RABBIT_NAMES)
    assert code == 0, err
    return fake, out, port


def test_rabbitmq_reads_each_path_once_and_users_without_hashes(tmp_path):
    routes = {RABBIT_PATHS['vhosts']: (200, [{'name': '/'}, {'name': 'shop'}]),
              RABBIT_PATHS['users']: (200, RABBIT_USERS),
              RABBIT_PATHS['queues']: (200, {'items': [], 'total_count': 0}),
              RABBIT_PATHS['nodes']: (200, [{'name': 'rabbit@mq', 'mem_alarm': False}]),
              RABBIT_PATHS['connections']: (200, {'items': [], 'total_count': 7})}
    fake, out, port = rabbit_run(tmp_path, routes)
    assert 'PLANTED' not in out and 'password_hash' not in out
    assert [r[0] for r in fake.requests] == ['/api/overview'] + [
        RABBIT_PATHS[n] for n in RABBIT_NAMES]
    got = dict(servers(out)[0])
    assert got['login'] == [f'guest\t-\t0\t127.0.0.1:{port}']
    assert json.loads(got['users'][0]) == [{'name': 'guest', 'tags': ['administrator']},
                                           {'name': 'shop', 'tags': []}]
    assert json.loads(got['connections'][0]) == {'items': [], 'total_count': 7}
    assert json.loads(got['vhosts'][0]) == [{'name': '/'}, {'name': 'shop'}]
    assert json.loads(got['version'][0])['rabbitmq_version'] == '3.13.1'


@pytest.mark.parametrize('status', [401, 403])
def test_rabbitmq_users_refused_is_users_not_read(tmp_path, status):
    fake, out, port = rabbit_run(tmp_path, {RABBIT_PATHS['users']: (status, {})})
    titles = [t for t, _ in servers(out)[0]]
    assert f'users not read: http {status}' in titles and 'users' not in titles
    assert 'queues' in titles and 'connections' in titles
    # A refused path after the login is no failed login.
    assert dict(servers(out)[0])['login'] == [f'guest\t-\t0\t127.0.0.1:{port}']


def test_rabbitmq_users_reply_that_is_not_json_is_not_printed(tmp_path):
    fake, out, _ = rabbit_run(tmp_path, {RABBIT_PATHS['users']: (200, 'PLANTED_x')})
    assert 'PLANTED' not in out
    assert 'users not read: bad reply' in [t for t, _ in servers(out)[0]]


def test_rabbitmq_refused_connection_means_no_management_api(tmp_path):
    with serving(FakeRabbit('guest', 'guest')) as port:
        pass
    fake_proc(tmp_path, tcp=[('0.0.0.0', port, '0A')], **NET)
    put(tmp_path, '/etc/rabbitmq/rabbitmq.conf', f'management.tcp.port = {port}\n')
    code, out, err = run_query(tmp_path, 'rabbitmq')
    assert code == 0, err
    assert servers(out)[0][1:] == [('login', ['-\t-\t0\t-']),
                                   ('rabbitmq not queried: management API absent', [])]


@pytest.mark.parametrize('conf,port', [('', 15671), ('management.ssl.port = 15699\n', 15699)])
def test_rabbitmq_tls_only_management_port(tmp_path, conf, port):
    fake_proc(tmp_path, tcp=[('0.0.0.0', 5671, '0A'), ('0.0.0.0', port, '0A')], **NET)
    put(tmp_path, '/etc/rabbitmq/rabbitmq.conf', conf)
    code, out, err = run_query(tmp_path, 'rabbitmq', *RABBIT_NAMES)
    assert code == 0, err
    assert out.endswith('## notes\n## rabbitmq not queried: management API on TLS only\n')


def test_rabbitmq_amqp_without_management_port(tmp_path):
    fake_proc(tmp_path, tcp=[('127.0.0.1', 5672, '0A')], **NET)
    code, out, err = run_query(tmp_path, 'rabbitmq')
    assert code == 0, err
    assert out.endswith('## notes\n## rabbitmq not queried: management API absent\n')


def test_no_rabbitmq_prints_only_discovery(tmp_path):
    fake_proc(tmp_path, tcp=[('0.0.0.0', 5432, '0A'), ('0.0.0.0', 5673, '01')], **NET)
    code, out, err = run_query(tmp_path, 'rabbitmq')
    assert code == 0, err
    assert out == '## endpoints\n## sources\n## notes\n'


def test_refused_connection(tmp_path):
    with serving(FakeRedis()) as port:
        pass
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/a/.env', f'REDIS_HOST=127.0.0.1\nREDIS_PORT={port}\n')
    code, out, err = run_query(tmp_path, 'redis')
    assert code == 0, err
    assert servers(out)[0][1:] == [('login', ['-\t-\t0\t-']),
                                   ('redis not queried: connection failed', [])]


def test_db_remote_ids_take_engine_and_address():
    assert facts.fact_id('db_remote', 'web/app', 'mysql', '172.18.0.3:3306') == \
        'db_remote:web/app/mysql/172.18.0.3:3306'
    assert facts.fact_id('db_remote', 'web', 'redis', '[fd00::5]:6379') == \
        'db_remote:web/redis/%5Bfd00::5%5D:6379'
    with pytest.raises(Exception):
        facts.fact_id('db_remote', 'web', 'mysql')


LISTS = {'mysql': 'mysql-statements.txt', 'postgres': 'pg-statements.txt',
         'redis': 'redis-commands.txt', 'rabbitmq': 'rabbitmq-paths.txt'}


@pytest.mark.parametrize('engine', sorted(LISTS))
def test_every_sidecar_constant_is_in_its_reviewed_list(engine):
    code = 'do $ARGV[0] or die "load\\n"; print map { "$_\\n" } main::constants($ARGV[1]);'
    proc = subprocess.run(['perl', '-e', code, str(DB_PL), engine], capture_output=True,
                          timeout=30, check=False)
    assert proc.returncode == 0, proc.stderr.decode()
    sent = {' '.join(line.split()) for line in proc.stdout.decode().splitlines()}
    listed = probecmds.read_statements(HERE / 'probes' / LISTS[engine])
    assert sent and sent <= listed
    if engine != 'mysql':  # the mysql list also holds the probe bodies' statements
        assert listed == sent


# PostgreSQL inventory (#32). A fake psql that also runs the meta-commands the sidecar sends
# (`\gset`, `\if`, `\else`, `\endif`) and answers per database (`PGDATABASE`).

FAKE_PSQL = r'''#!@PY@
import json, os, re, sys
with open(@CONF@, encoding='utf-8') as f:
    conf = json.load(f)
db, password = os.environ.get('PGDATABASE'), os.environ.get('PGPASSWORD')
def log(stdin):
    with open(@LOG@, 'a', encoding='utf-8') as f:
        f.write(json.dumps({'argv': sys.argv, 'env': dict(os.environ), 'stdin': stdin}) + '\n')
if password not in conf['accept']:
    log('')
    print('psql: error: FATAL:  password authentication failed for user', file=sys.stderr)
    sys.exit(2)
if db in conf['refuse']:
    log('')
    print('psql: error: FATAL:  ' + conf['refuse'][db], file=sys.stderr)
    sys.exit(2)
def answer(stmt):
    return conf['answers'].get(f'{db}|{stmt}', conf['answers'].get(stmt))
stdin, active, vars_ = '', [True], {}
for line in sys.stdin:
    stdin += line
    stmt = line.strip()
    if stmt.startswith('\\if '):
        active.append(active[-1] and vars_.get(stmt.split(':', 1)[1]) == 't')
    elif stmt == '\\else':
        active[-1] = not active[-1] and active[-2]
    elif stmt == '\\endif':
        active.pop()
    elif not active[-1]:
        continue
    elif stmt.endswith(' \\gset'):
        values = (answer(stmt) or '').split('\t')
        vars_.update(zip(re.findall(r' AS (\w+)', stmt), values))
    elif re.fullmatch(r"SELECT '(## [a-z_]+)';", stmt):
        print(stmt[8:-2])
    elif re.fullmatch(r"SELECT '([a-z_ ]+ not read)';", stmt):
        print(stmt[8:-2])
    elif answer(stmt.rstrip(';')) is not None:
        if answer(stmt.rstrip(';')):
            print(answer(stmt.rstrip(';')))
    else:
        print('ERROR:  unknown statement', file=sys.stderr)
log(stdin)
'''


def pg_stmt(prefix):
    """The one listed postgres statement that starts with the prefix."""
    listed = probecmds.read_statements(HERE / 'probes' / 'pg-statements.txt')
    found = [s for s in listed if s.startswith(prefix)]
    assert len(found) == 1, prefix
    return found[0]


PG_DATABASES = pg_stmt('SELECT datname,')
PG_ROLES = pg_stmt('SELECT rolname, rolsuper')
PG_AUTHID_OK = pg_stmt("SELECT coalesce(has_table_privilege(to_regclass('pg_catalog.pg_authid')")
PG_AUTHID = pg_stmt('SELECT rolname, coalesce(rolpassword')
PG_HBA_OK = pg_stmt("SELECT coalesce(has_table_privilege(to_regclass('pg_catalog.pg_hba")
PG_HBA = pg_stmt('SELECT line_number,')
PG_STATEMENTS_OK = pg_stmt("SELECT to_regclass('pg_stat_statements')")
PG_TOP_EXEC = pg_stmt('SELECT calls, round(total_exec_time')
PG_TOP_OLD = pg_stmt('SELECT calls, round(total_time')
PG_SCHEMAS = pg_stmt('SELECT current_database(), n.nspname, count(*)')
PG_TABLES = pg_stmt('SELECT current_database(), schemaname')
PG_NO_PK = pg_stmt('SELECT current_database(), n.nspname, c.relname')
PG_NAMES = ('databases', 'roles', 'role_passwords', 'hba', 'settings', 'activity',
            'replication_slots', 'statements', 'schemas', 'tables', 'no_pk')


def pg_answers(databases, **extra):
    """Answers of a made-up cluster: the databases rows, then per-database rows."""
    answers = {PG_VERSION: ANSWERS[PG_VERSION], PG_DATABASES: databases,
               PG_ROLES: 'app\tf\tt\tf', PG_AUTHID_OK: 'f', PG_HBA_OK: 'f',
               PG_STATEMENTS_OK: 'f\tf', PG_SCHEMAS: '', PG_TABLES: '', PG_NO_PK: ''}
    for stmt in pg_stmt('SELECT name, setting'), pg_stmt('SELECT state'), \
            pg_stmt('SELECT slot_name'):
        answers[stmt] = ''
    answers.update(extra)
    return answers


@contextlib.contextmanager
def fake_psql(root, accept, answers, refuse=None):
    """A bin folder holding the fake psql; yields a function that reads its calls."""
    bin_ = root.parent / f'{root.name}.pgbin'
    bin_.mkdir()
    conf, log = bin_ / 'conf.json', bin_ / 'calls.jsonl'
    conf.write_text(json.dumps({'accept': list(accept), 'answers': answers,
                                'refuse': refuse or {}}), encoding='utf-8')
    text = (FAKE_PSQL.replace('@PY@', sys.executable).replace('@CONF@', repr(str(conf)))
            .replace('@LOG@', repr(str(log))))
    (bin_ / 'psql').write_text(text, encoding='utf-8')
    (bin_ / 'psql').chmod(0o755)

    def calls():
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text(encoding='utf-8').splitlines()]
    try:
        yield bin_, calls
    finally:
        shutil.rmtree(bin_)


def pg_app(root, extra=''):
    fake_proc(root, **NET)
    put(root, '/srv/a/.env', 'DB_CONNECTION=pgsql\nDB_HOST=127.0.0.1\nDB_DATABASE=shop\n'
        f'DB_USERNAME=app\nDB_PASSWORD=PLANTED_pg\n{extra}')


def test_postgres_guards_send_meta_commands_and_fixed_notes(tmp_path):
    pg_app(tmp_path)
    answers = pg_answers('postgres\t7000000\tt\tf')
    with fake_psql(tmp_path, ['PLANTED_pg'], answers) as (bin_, calls):
        code, out, err = run_query(tmp_path, 'postgres', *PG_NAMES, path=bin_)
        got = calls()
    no_secret('PLANTED', code, out, err, got)
    assert len(got) == 1
    stdin = got[0]['stdin'].splitlines()
    # Meta-command lines take no `;`, statements do.
    at = stdin.index("SELECT '## role_passwords';")
    assert stdin[at:at + 7] == [
        "SELECT '## role_passwords';", PG_AUTHID_OK, '\\if :im_ok', PG_AUTHID + ';', '\\else',
        "SELECT 'role passwords not read';", '\\endif']
    block = dict(servers(out)[0])
    assert block['role_passwords'] == ['role passwords not read']
    assert block['hba'] == ['pg_hba not read']
    assert block['statements'] == ['statements not read']
    assert block['roles'] == ['app\tf\tt\tf']
    assert 'database not read' not in block


def test_postgres_guards_read_when_allowed_and_pick_the_column(tmp_path):
    pg_app(tmp_path)
    answers = pg_answers('postgres\t7000000\tt\tf', **{
        PG_AUTHID_OK: 't', PG_AUTHID: 'app\tt', PG_HBA_OK: 't',
        PG_HBA: '1\tlocal\tall\tpostgres\t\t\tpeer\t', PG_STATEMENTS_OK: 't\tf',
        PG_TOP_OLD: '9\t12.5\t1.389\tSELECT $1'})
    with fake_psql(tmp_path, ['PLANTED_pg'], answers) as (bin_, calls):
        code, out, err = run_query(tmp_path, 'postgres', *PG_NAMES, path=bin_)
    assert code == 0, err
    block = dict(servers(out)[0])
    assert block['role_passwords'] == ['app\tt']
    assert block['hba'] == ['1\tlocal\tall\tpostgres\t\t\tpeer\t']
    assert block['statements'] == ['9\t12.5\t1.389\tSELECT $1']


def test_postgres_opens_other_databases_and_appends_their_rows(tmp_path):
    pg_app(tmp_path)
    databases = '\n'.join(['postgres\t7000000\tt\tf', 'shop\t90000000\tt\tf',
                           'blog\t20000000\tt\tf', 'template1\t7000000\tt\tt',
                           'template0\t7000000\tf\tt', 'closed\t\tt\tf',
                           'odd=name\t50000000\tt\tf'])
    answers = pg_answers(databases, **{
        f'postgres|{PG_TABLES}': 'postgres\tpublic\tt0\t8192\t1\t0\t0\t0\t\t',
        f'shop|{PG_TABLES}': 'shop\tpublic\torders\t81920\t50\t2\t3\t4\t\t',
        f'blog|{PG_NO_PK}': 'blog\tpublic\tlog',
        f'blog|{PG_STATEMENTS_OK}': 't\tt', PG_TOP_EXEC: '3\t9.0\t3.0\tSELECT $1'})
    with fake_psql(tmp_path, ['PLANTED_pg'], answers) as (bin_, calls):
        code, out, err = run_query(tmp_path, 'postgres', *PG_NAMES, path=bin_)
        got = calls()
    no_secret('PLANTED', code, out, err, got)
    # The connection database, then the others by size; templates, a database without
    # CONNECT (no size) and a name with `=` are never opened.
    assert [c['env']['PGDATABASE'] for c in got] == ['postgres', 'shop', 'blog']
    markers = [re.findall(r"^SELECT '## (\w+)';$", c['stdin'], re.M) for c in got[1:]]
    # pg_stat_statements is looked for until a database has it.
    assert markers == [['schemas', 'tables', 'no_pk', 'statements']] * 2
    block = dict(servers(out)[0])
    assert block['tables'] == ['postgres\tpublic\tt0\t8192\t1\t0\t0\t0\t\t',
                               'shop\tpublic\torders\t81920\t50\t2\t3\t4\t\t']
    assert block['no_pk'] == ['blog\tpublic\tlog']
    assert block['statements'] == ['3\t9.0\t3.0\tSELECT $1']
    assert block['database not read'] == ['odd=name\tname refused']
    assert [t for t, _ in servers(out)[0]][-2:] == ['database not read', 'scrubbed']


def test_postgres_opens_the_20_largest_and_stops_after_3_failures(tmp_path):
    pg_app(tmp_path)
    databases = '\n'.join(f'db{n:02d}\t{1000 - n}\tt\tf' for n in range(25))
    with fake_psql(tmp_path, ['PLANTED_pg'], pg_answers(databases)) as (bin_, calls):
        code, out, err = run_query(tmp_path, 'postgres', *PG_NAMES, path=bin_)
        got = calls()
    assert code == 0, err
    assert [c['env']['PGDATABASE'] for c in got[1:]] == [f'db{n:02d}' for n in range(20)]
    assert 'database not read' not in dict(servers(out)[0])
    refuse = {f'db{n:02d}': 'no pg_hba.conf entry' for n in (0, 1, 2)}
    with fake_psql(tmp_path, ['PLANTED_pg'], pg_answers(databases), refuse) as (bin_, calls):
        code, out, err = run_query(tmp_path, 'postgres', *PG_NAMES, path=bin_)
        got = calls()
    assert code == 0, err
    assert len(got) == 4
    block = dict(servers(out)[0])
    assert block['login'] == ['app-env\t/srv/a/.env\t0\t127.0.0.1:5432']
    assert block['database not read'] == (
        [f'db{n:02d}\tconnection failed' for n in (0, 1, 2)]
        + [f'db{n:02d}\tnot opened' for n in range(3, 20)])


@pytest.mark.parametrize('refusal', ['database "postgres" does not exist',
                                     'permission denied for database "postgres"'])
def test_postgres_falls_back_to_the_source_database(tmp_path, refusal):
    pg_app(tmp_path)
    answers = pg_answers('shop\t9000\tt\tf')
    with fake_psql(tmp_path, ['PLANTED_pg'], answers, {'postgres': refusal}) as (bin_, calls):
        code, out, err = run_query(tmp_path, 'postgres', 'databases', path=bin_)
        got = calls()
    no_secret('PLANTED', code, out, err, got)
    assert [c['env']['PGDATABASE'] for c in got] == ['postgres', 'shop']
    assert refusal not in out
    block = dict(servers(out)[0])
    assert block['login'] == ['app-env\t/srv/a/.env\t1\t127.0.0.1:5432']
    assert block['databases'] == ['shop\t9000\tt\tf']


def test_postgres_no_fallback_on_a_wrong_password_or_without_a_database(tmp_path):
    pg_app(tmp_path)
    with fake_psql(tmp_path, ['other'], pg_answers('')) as (bin_, calls):
        code, out, err = run_query(tmp_path, 'postgres', path=bin_)
        assert [c['env']['PGDATABASE'] for c in calls()] == ['postgres']
    assert code == 0 and 'login failed' in out, err
    put(tmp_path, '/srv/a/.env', 'DB_CONNECTION=pgsql\nDB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_pg\n')
    refuse = {'postgres': 'database "postgres" does not exist'}
    with fake_psql(tmp_path, ['PLANTED_pg'], pg_answers(''), refuse) as (bin_, calls):
        code, out, err = run_query(tmp_path, 'postgres', path=bin_)
        assert [c['env']['PGDATABASE'] for c in calls()] == ['postgres']
    assert code == 0 and 'login failed' in out, err


@pytest.mark.parametrize('rel, text, db', [
    ('/srv/a/.env', 'DATABASE_URL=postgres://u:PLANTED_pg@127.0.0.1:5432/fromurl\n',
     'fromurl'),
    ('/srv/a/.env', 'DB_CONNECTION=pgsql\nDB_HOST=127.0.0.1\nDB_NAME=fromname\n'
     'DB_PASSWORD=PLANTED_pg\n', 'fromname'),
    ('/var/www/cms/sites/default/settings.php',
     "<?php\n$databases['default']['default'] = ['database' => 'drupaldb', 'username' => 'u',"
     " 'password' => 'PLANTED_pg', 'host' => '127.0.0.1', 'driver' => 'pgsql'];\n",
     'drupaldb'),
    ('/var/www/j/configuration.php', "<?php\nclass JConfig {\npublic $dbtype = 'pgsql';\n"
     "public $host = '127.0.0.1';\npublic $user = 'u';\npublic $password = 'PLANTED_pg';\n"
     "public $db = 'joomladb';\n}\n", 'joomladb'),
    ('/proc/1/environ', 'POSTGRES_USER=pgowner\0POSTGRES_PASSWORD=PLANTED_pg\0', 'pgowner'),
])
def test_each_config_shape_names_its_database(tmp_path, rel, text, db):
    fake_proc(tmp_path, tcp=[('127.0.0.1', 5432, '0A')], **NET)
    put(tmp_path, rel, text)
    refuse = {'postgres': 'database "postgres" does not exist'}
    with fake_psql(tmp_path, ['PLANTED_pg'], pg_answers(''), refuse) as (bin_, calls):
        code, out, err = run_query(tmp_path, 'postgres', path=bin_)
        got = calls()
    no_secret('PLANTED', code, out, err, got)
    assert db not in out
    assert [c['env']['PGDATABASE'] for c in got] == ['postgres', db]


# Redis inventory (#33): INFO all, CONFIG GET of named keys, SLOWLOG LEN.

REDIS_KEYS = ('bind', 'protected-mode', 'maxmemory', 'maxmemory-policy', 'save', 'appendonly',
              'port', 'tls-port')
REDIS_SH = HERE / 'probes' / 'svc' / 'redis.sh'


def redis_env(root, port, password='PLANTED_inv'):
    fake_proc(root, **NET)
    put(root, '/srv/a/.env', f'REDIS_HOST=127.0.0.1\nREDIS_PORT={port}\n'
        f'REDIS_PASSWORD={password}\n')


def test_redis_inventory_sends_only_the_listed_commands(tmp_path):
    fake = FakeRedis(password='PLANTED_inv')
    with serving(fake) as port:
        redis_env(tmp_path, port)
        code, out, err = run_query(tmp_path, 'redis', 'info', 'config', 'slowlog')
    assert code == 0 and 'PLANTED' not in out and 'PLANTED' not in err, err
    assert fake.connections == 1
    assert fake.commands == [['INFO', 'server'], ['AUTH', 'PLANTED_inv'], ['INFO', 'server'],
                             ['INFO', 'all'], *(['CONFIG', 'GET', k] for k in REDIS_KEYS),
                             ['SLOWLOG', 'LEN']]
    got = dict(servers(out)[0])
    assert 'db0:keys=12,expires=2,avg_ttl=0' in got['info']
    assert got['config'] == ['bind', '127.0.0.1 -::1', 'protected-mode', 'yes', 'maxmemory', '0',
                             'maxmemory-policy', 'noeviction', 'save', '3600 1 300 100',
                             'appendonly', 'no', 'port', '6379']
    assert got['slowlog'] == ['4']


def test_redis_config_unavailable_keeps_the_rest(tmp_path):
    fake = FakeRedis(password='PLANTED_inv', config=False)
    with serving(fake) as port:
        redis_env(tmp_path, port)
        code, out, err = run_query(tmp_path, 'redis', 'info', 'config', 'slowlog')
    assert code == 0 and 'PLANTED' not in out, err
    assert [c for c in fake.commands if c[0] == 'CONFIG'] == [['CONFIG', 'GET', 'bind']]
    titles = [title for title, _ in servers(out)[0]]
    assert titles[2:] == ['version', 'info', 'config not read: CONFIG unavailable', 'slowlog',
                          'scrubbed']
    assert 'unknown command' not in out


def test_redis_probe_body_feeds_the_parser(tmp_path):
    from conftest import parse_sections, section
    fake = FakeRedis(password='PLANTED_inv')
    with serving(fake) as port:
        redis_env(tmp_path, port)
        # Only perl on PATH: the body's `docker` branch must not see the workstation's docker.
        tools = tmp_path.parent / f'{tmp_path.name}.tools'
        tools.mkdir()
        (tools / 'perl').symlink_to(shutil.which('perl'))
        env = {'PATH': str(tools), 'LC_ALL': 'C', 'IM_DB_ROOT': str(tmp_path),
               'IM_SIDECAR': str(DB_PL), 'IM_EXCLUDE': EXCLUDE, 'IM_DB_FILES': ''}
        try:
            proc = subprocess.run([shutil.which('sh'), str(REDIS_SH)], capture_output=True,
                                  timeout=60, check=False, env=env)
        finally:
            shutil.rmtree(tools)
    assert proc.returncode == 0 and b'PLANTED' not in proc.stdout, proc.stderr
    assert not [c for c in fake.commands if 'requirepass' in c or c[0] in ('KEYS', 'SCAN', 'GET')]
    data = parse_sections([section('svc.redis', proc.stdout)]).get('redis:web')['data']
    assert (data['version'], data['identity'], data['run_id']) == ('7.2.4', 'b' * 40, 'b' * 40)
    assert data['endpoint'] == f'127.0.0.1:{port}'
    assert data['credential'] == {'kind': 'app-env', 'file': '/srv/a/.env'}
    assert (data['failed_logins'], data['requirepass_set']) == (1, True)
    assert data['keyspace'] == {'db0': {'keys': 12, 'expires': 2}}
    assert data['config']['tls-port'] is None and data['slowlog_len'] == 4


# Widened sources (#40): home .my.cnf, conf.d, config.php, compose files, target.json paths.

PASSWD = ('root:x:0:0:root:/root:/bin/bash\n'
          'mysql:x:106:110:MySQL Server,,,:/var/lib/mysql:/bin/false\n'
          'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n'
          'nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n'
          'app:x:1001:1001::/var/lib/mysql:/bin/sh\n'
          'odd:x:9:9::relative:/bin/sh\n'
          'hidden:x:1002:1002::/home/keep-out:/bin/sh\n')
CLIENT_CNF = '[mysql]\npassword = PLANTED_other\n[client]\nuser = app\npassword = PLANTED_h1\n'
PHP_DEFINES = """<?php
// define('DB_PASSWORD', 'PLANTED_commented');
define('DB_HOST', '172.18.0.3');
define("DB_USER", 'shop');
define('DB_PASSWORD', 'PLANTED_d1');
define('AMQP_HOST', '172.18.0.9');
define('AMQP_USER', 'mq');
define('AMQP_PASS', 'PLANTED_a1');
"""
PHP_ASSIGN = """<?php
/* $config['db']['pass'] = 'PLANTED_old'; */
$config['db']['host'] = '127.0.0.1';
$config['db']['user'] = 'shop';
$config['db']['pass'] = 'PLANTED_c1';
$config['db']['pass'] = 'PLANTED_second';
$config['site']['title'] = 'PLANTED_not_a_field';
"""
PHP_PG = """<?php
$db['default']['dbdriver'] = 'postgre';
$db['default']['hostname'] = 'localhost';
$db['default']['username'] = 'shop';
$db['default']['password'] = 'PLANTED_g1';
$db['default']['database'] = 'shop';
"""
COMPOSE = """# made up
name: shop
services:
  db:
    image: mariadb:11
    environment:
      MYSQL_ROOT_PASSWORD: ${ROOT_PW}
      MARIADB_ROOT_PASSWORD: "PLANTED_cr"   # quoted
  app:
    image: shop:1
    environment:
      - DB_HOST=172.18.0.6
      - "DB_USERNAME=shop"
      - DB_PASSWORD=${DB_PW:-PLANTED_cdef}
      - UNSET=${NOPE}
    volumes:
      - ./src:/var/www/html
  cache:
    environment:
      REDIS_PASSWORD: ${MISSING}
volumes:
  data:
    environment:
      MYSQL_ROOT_PASSWORD: PLANTED_not_a_service
"""
LABELLED = """services:
  db:
    environment:
      MYSQL_ROOT_PASSWORD: PLANTED_l1
  web:
    environment:
      DB_HOST: db
      DB_USER: shop
      DB_PASSWORD: PLANTED_l2
  aio:
    environment:
      DB_HOST: 127.0.0.1
      DB_PASSWORD: PLANTED_l3
  ext:
    environment:
      DB_HOST: 203.0.113.9
      DB_PASSWORD: PLANTED_l4
"""


def label_line(folder, service, *ips):
    """One container as the probe body pipes it: labels JSON, a blank, networks JSON."""
    tags = {'com.docker.compose.project.working_dir': folder,
            'com.docker.compose.service': service, 'org.example.other': 'x'}
    nets = {f'net{n}': {'IPAddress': ip, 'Gateway': '172.18.0.1'} for n, ip in enumerate(ips)}
    return f'{json.dumps(tags)} {json.dumps(nets)}\n'


LABELS = (label_line('/data/stack', 'db', '172.18.0.5')
          + label_line('/data/stack/', 'web', '172.18.0.6', '172.19.0.6')
          + label_line('/data/stack', 'aio', '172.18.0.7')
          + label_line('/home/keep-out/x', 'db', '172.18.0.8')
          + label_line('relative', 'db', '172.18.0.9') + label_line('', '', '172.17.0.2')
          + 'null {}\nnot json\n{} {}\n')


def test_home_my_cnf_reads_each_account_home_once(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/etc/passwd', PASSWD)
    put(tmp_path, '/root/.my.cnf', CLIENT_CNF)
    put(tmp_path, '/var/lib/mysql/.my.cnf', CLIENT_CNF.replace('h1', 'h2'))
    put(tmp_path, '/var/www/.my.cnf', CLIENT_CNF.replace('h1', 'h3'))
    put(tmp_path, '/home/keep-out/.my.cnf', CLIENT_CNF.replace('h1', 'hidden'))
    got = discover(tmp_path, 'mysql', secrets=['PLANTED'])
    assert rows(got['sources']) == [('root-my-cnf', '/root/.my.cnf', 'yes', '-'),
                                    ('home-my-cnf', '/var/lib/mysql/.my.cnf', 'yes', '-'),
                                    ('home-my-cnf', '/var/www/.my.cnf', 'yes', '-')]
    assert discover(tmp_path, 'postgres')['sources'] == []


def test_rabbitmq_conf_reads_every_conf_of_its_folder(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/etc/rabbitmq/conf.d/10-defaults.conf', RABBIT)
    put(tmp_path, '/etc/rabbitmq/conf.d/20-other.conf', 'log.file.level = info\n')
    put(tmp_path, '/etc/rabbitmq/enabled_plugins', RABBIT)
    put(tmp_path, '/etc/rabbitmq/conf.d/deeper/x.conf', RABBIT.replace('pw', 'deep'))
    got = discover(tmp_path, 'rabbitmq', secrets=['PLANTED'])
    assert rows(got['sources']) == [
        ('rabbitmq-conf', '/etc/rabbitmq/conf.d/10-defaults.conf', 'yes', '-')]


@pytest.mark.parametrize('engine,text,want', [
    ('mysql', PHP_DEFINES, ('yes', '172.18.0.3:3306')),
    ('rabbitmq', PHP_DEFINES, ('yes', '172.18.0.9:15672')),
    ('mysql', PHP_ASSIGN, ('yes', '127.0.0.1:3306')),
    ('postgres', PHP_PG, ('yes', '127.0.0.1:5432')),
])
def test_php_config_shapes(tmp_path, engine, text, want):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/var/www/shop/app/config.php', text)
    put(tmp_path, '/var/www/shop/lib/config.php', "<?php\n$config['theme'] = 'dark';\n")
    got = discover(tmp_path, engine, secrets=['PLANTED'])
    assert rows(got['sources']) == [('php-config', '/var/www/shop/app/config.php', *want)]


def test_compose_environment_shapes_and_interpolation(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/shop/docker-compose.yml', COMPOSE)
    put(tmp_path, '/srv/shop/.env', 'ROOT_PW=PLANTED_env_root\n')
    got = discover(tmp_path, 'mysql', secrets=['PLANTED'])
    path = '/srv/shop/docker-compose.yml'
    # .env beside it is no app-env source: it holds no DB_* key.
    assert rows(got['sources']) == [('compose', path, 'yes', '-'), ('compose', path, 'yes', '-'),
                                    ('compose', path, 'yes', '172.18.0.6:3306')]
    got = discover(tmp_path, 'redis', secrets=['PLANTED'])
    assert rows(got['sources']) == [('none', '-', 'no', '-')]
    for name in ('compose.yml', 'compose.yaml', 'docker-compose.yaml'):
        put(tmp_path, f'/opt/{name}/{name}', COMPOSE)  # no service names: nothing resolved
    files = [r[1] for r in rows(discover(tmp_path, 'mysql')['sources'])]
    assert sorted(set(files)) == ['/opt/compose.yaml/compose.yaml', '/opt/compose.yml/compose.yml',
                                  '/opt/docker-compose.yaml/docker-compose.yaml', path]


def test_compose_labels_map_services_to_their_containers(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/data/stack/compose.yaml', LABELLED)
    put(tmp_path, '/home/keep-out/x/compose.yml', LABELLED.replace('PLANTED', 'PLANTED_hidden'))
    put(tmp_path, '/relative/compose.yml', LABELLED.replace('PLANTED', 'PLANTED_rel'))
    code, out, err = run_db(tmp_path, 'mysql', labels=LABELS)
    assert code == 0 and 'PLANTED' not in out + err and 'keep-out' not in out, err
    got = parts(out)
    path = '/data/stack/compose.yaml'
    assert rows(got['endpoints']) == [('mysql', '172.18.0.5:3306', 'compose', 'db'),
                                      ('mysql', '172.18.0.7:3306', 'compose', 'aio')]
    assert rows(got['sources']) == [('compose', path, 'yes', '172.18.0.5:3306'),
                                    ('compose', path, 'yes', '172.18.0.5:3306'),
                                    ('compose', path, 'no', '172.18.0.7:3306'),
                                    ('compose', path, 'no', '-')]
    assert rows(got['notes']) == [('outside reach', path)]
    # Without labels (a container run) the folder is not searched at all.
    assert discover(tmp_path, 'mysql')['sources'] == []


FILES = ('mysql\tmy-cnf\t/data/conf/client.cnf\nrabbitmq\trabbitmq-conf\t/data/mq/r.conf\n'
         'mysql\tphp-config\t/home/keep-out/config.php\nmysql\tcompose\t/data/c/compose.yml\n'
         'mysql\tapp-env\t/data/missing/.env')


def test_target_file_entries_come_after_the_admin_sources(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/data/conf/client.cnf', CLIENT_CNF)
    put(tmp_path, '/data/mq/r.conf', RABBIT)
    put(tmp_path, '/home/keep-out/config.php', PHP_ASSIGN)
    put(tmp_path, '/data/c/compose.yml', COMPOSE)
    put(tmp_path, '/root/.my.cnf', CLIENT_CNF.replace('h1', 'r1'))
    put(tmp_path, '/srv/a/.env', 'DB_PASSWORD=PLANTED_e1\n')
    code, out, err = run_db(tmp_path, 'mysql', files=FILES)
    assert code == 0 and 'PLANTED' not in out + err and 'keep-out' not in out, err
    assert [r[:2] for r in rows(parts(out)['sources'])] == [
        ('root-my-cnf', '/root/.my.cnf'), ('target-file', '/data/c/compose.yml'),
        ('target-file', '/data/c/compose.yml'), ('target-file', '/data/conf/client.cnf'),
        ('app-env', '/srv/a/.env')]
    fake_proc(tmp_path, tcp=[('0.0.0.0', 15672, '0A')], **NET)
    code, out, err = run_db(tmp_path, 'rabbitmq', files=FILES)
    assert code == 0 and 'PLANTED' not in out + err, err
    assert rows(parts(out)['sources']) == [('guest', '-', 'yes', '127.0.0.1:15672'),
                                           ('target-file', '/data/mq/r.conf', 'yes', '-')]


def test_loopback_and_localhost_configs_join_the_listener(tmp_path):
    fake_proc(tmp_path, tcp6=[('::', 3306, '0A')], unix=[('/run/mysqld/mysqld.sock', True)],
              **NET)
    put(tmp_path, '/opt/pma/config.inc.php', PMA.replace("'PLANTED_pw'", "''"))
    put(tmp_path, '/srv/a/.env', 'DB_HOST=127.0.0.1\nDB_PASSWORD=PLANTED_j1\n')
    put(tmp_path, '/srv/b/.env', 'DB_HOST=127.0.0.1\nDB_PORT=3307\nDB_PASSWORD=PLANTED_j2\n')
    got = discover(tmp_path, 'mysql', secrets=['PLANTED'])
    assert rows(got['endpoints']) == [('mysql', '/run/mysqld/mysqld.sock', 'listen', '-'),
                                      ('mysql', '[::1]:3306', 'listen', '-'),
                                      ('mysql', '127.0.0.1:3307', 'app-env', '127.0.0.1')]
    assert rows(got['sources']) == [
        ('socket', '-', 'no', '/run/mysqld/mysqld.sock'),
        ('app-env', '/srv/a/.env', 'no', '[::1]:3306'),
        ('app-env', '/srv/b/.env', 'no', '127.0.0.1:3307'),
        ('phpmyadmin', '/opt/pma/config.inc.php', 'yes', '/run/mysqld/mysqld.sock')]


def mysql_case(root, case):
    """Plants one widened source for a mysql login; returns (kind, file, files, labels)."""
    if case == 'home-my-cnf':
        fake_proc(root, unix=[('/run/mysqld/mysqld.sock', True)], **NET)
        put(root, '/etc/passwd', PASSWD)
        put(root, '/var/lib/mysql/.my.cnf', CLIENT_CNF.replace('h1', 'q'))
        return 'home-my-cnf', '/var/lib/mysql/.my.cnf', '', ''
    if case == 'php-config':
        fake_proc(root, tcp=[('127.0.0.1', 3306, '0A')], **NET)
        put(root, '/var/www/app/config.php', PHP_ASSIGN.replace('c1', 'q'))
        return 'php-config', '/var/www/app/config.php', '', ''
    if case == 'compose':
        fake_proc(root, **NET)
        put(root, '/data/stack/compose.yaml', LABELLED.replace('l1', 'q'))
        return 'compose', '/data/stack/compose.yaml', '', LABELS
    fake_proc(root, tcp=[('127.0.0.1', 3306, '0A')], **NET)
    put(root, '/data/conf/client.cnf', CLIENT_CNF.replace('h1', 'q') + 'host = 127.0.0.1\n')
    return 'target-file', '/data/conf/client.cnf', FILES, ''


@pytest.mark.parametrize('case', ['home-my-cnf', 'php-config', 'compose', 'target-file'])
def test_widened_mysql_source_secret_stays_in_the_pipe(tmp_path, case):
    kind, path, files, labels = mysql_case(tmp_path, case)
    with fake_clients(tmp_path, accept=['PLANTED_q']) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin, files=files, labels=labels)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert calls and not [v for c in calls for v in c['env'].values() if 'PLANTED' in v]
    assert any('password="PLANTED_q"' in (c['defaults'] or '') for c in calls)
    logins = [b[1] for b in servers(out) if b[1][0] == 'login']
    assert [row.split('\t')[:2] for _, (row,) in logins if not row.startswith('-')] == [
        [kind, path]]


def test_widened_postgres_source_secret_is_only_in_pgpassword(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, '/srv/app/config.php', PHP_PG)
    with fake_clients(tmp_path, accept=['PLANTED_g1']) as fake:
        code, out, err = run_query(tmp_path, 'postgres', path=fake.bin)
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert [k for c in calls for k, v in c['env'].items() if 'PLANTED' in v] == ['PGPASSWORD']
    assert servers(out)[0][1] == ('login', ['php-config\t/srv/app/config.php\t0\t127.0.0.1:5432'])


@pytest.mark.parametrize('rel,text', [
    ('/etc/rabbitmq/conf.d/10-defaults.conf', 'default_user = app\ndefault_pass = PLANTED_rq\n'),
    ('/var/www/mq/config.php', "<?php\ndefine('AMQP_HOST', '127.0.0.1');\n"
     "define('AMQP_USER', 'app');\ndefine('AMQP_PASSWORD', 'PLANTED_rq');\n"),
])
def test_widened_rabbitmq_source_secret_is_never_printed(tmp_path, rel, text):
    fake = FakeRabbit('app', 'PLANTED_rq')
    with serving(fake) as port:
        fake_proc(tmp_path, tcp=[('0.0.0.0', port, '0A')], **NET)
        put(tmp_path, '/etc/rabbitmq/rabbitmq.conf', f'management.tcp.port = {port}\n')
        put(tmp_path, rel, text)
        code, out, err = run_query(tmp_path, 'rabbitmq')
    assert code == 0 and 'PLANTED' not in out + err, err
    assert [r[1:] for r in fake.requests] == [('guest', 'guest'), ('app', 'PLANTED_rq')]
    kind = 'rabbitmq-conf' if rel.startswith('/etc') else 'php-config'
    assert servers(out)[0][1] == ('login', [f'{kind}\t{rel}\t1\t127.0.0.1:{port}'])


SYMFONY = (HERE / 'fixtures' / 'db' / 'parameters.yml').read_text(encoding='utf-8')
SF_PATH = '/var/www/site/current/app/config/parameters.yml'  # depth 5: never searched


def sf_files(engine):
    """The FILES argument naming the Symfony fixture for one engine."""
    return f'{engine}\tsymfony\t{SF_PATH}'


def file_sources(lines):
    """Source rows without the built-in ones (RabbitMQ `guest`, Redis `none`)."""
    return [r for r in rows(lines) if r[0] not in ('guest', 'none')]


SF_DRIVERS = {'pdo_mysql': SYMFONY, 'pdo_pgsql': SYMFONY.replace('pdo_mysql', 'pdo_pgsql'),
              'pdo_sqlite': SYMFONY.replace('pdo_mysql', 'pdo_sqlite'),
              'no-driver': SYMFONY.replace('    database_driver: pdo_mysql\n', '')}


@pytest.mark.parametrize('engine,driver,want', [
    ('mysql', 'pdo_mysql', [('target-file', SF_PATH, 'yes', '127.0.0.1:3306')]),
    ('mysql', 'no-driver', [('target-file', SF_PATH, 'yes', '127.0.0.1:3306')]),
    ('postgres', 'pdo_pgsql', [('target-file', SF_PATH, 'yes', '127.0.0.1:5432')]),
    ('mysql', 'pdo_pgsql', []),
    ('postgres', 'pdo_mysql', []),
    ('mysql', 'pdo_sqlite', []),
    ('rabbitmq', 'pdo_mysql', [('target-file', SF_PATH, 'yes', '127.0.0.1:15672')]),
    ('redis', 'pdo_mysql', [('target-file', SF_PATH, 'no', '127.0.0.1:6379')]),
])
def test_symfony_keys_map_to_their_engine(tmp_path, engine, driver, want):
    fake_proc(tmp_path, **NET)
    put(tmp_path, SF_PATH, SF_DRIVERS[driver])
    got = discover(tmp_path, engine, secrets=['PLANTED'], files=sf_files(engine))
    assert file_sources(got['sources']) == want
    # The nested doctrine block (an off-link host) is never read: no `outside reach` note.
    assert got['notes'] == []
    assert file_sources(discover(tmp_path, engine, secrets=['PLANTED'])['sources']) == []


SF_EMPTY = ('parameters:\n  database_host: 127.0.0.1\n  database_user: ~\n'
            '  database_password: null\n  rabbitmq_host: 127.0.0.1\n  rabbitmq_user: ""\n'
            "  rabbitmq_password: ''\n  redis_host: ~\n  redis_password: NULL\n"
            '  redis_user:\n  redis_vhost: 127.0.0.1\n')


@pytest.mark.parametrize('engine,endpoints', [
    ('mysql', [('mysql', '127.0.0.1:3306', 'target-file', '127.0.0.1')]),
    ('rabbitmq', [('rabbitmq', '127.0.0.1:15672', 'target-file', '127.0.0.1')]),
    ('redis', []),
])
def test_symfony_tilde_null_and_empty_are_no_value(tmp_path, engine, endpoints):
    fake_proc(tmp_path, **NET)
    put(tmp_path, SF_PATH, SF_EMPTY)
    got = discover(tmp_path, engine, files=sf_files(engine))
    assert rows(got['endpoints']) == endpoints
    assert file_sources(got['sources']) == []


def test_symfony_tilde_password_is_never_sent(tmp_path):
    fake_proc(tmp_path, **NET)
    put(tmp_path, SF_PATH, SYMFONY.replace("'PLANTED_db''pw'", '~'))
    with fake_clients(tmp_path, accept=[None]) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin, files=sf_files('mysql'))
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert [c['defaults'] for c in calls] == ['[client]\nuser="app"\nhost=127.0.0.1\nport=3306\n']


@pytest.mark.parametrize('value', ["'%env(DB_PASSWORD)%'", '"%database_pw%"', '%secret%'])
def test_symfony_placeholder_password_is_no_value(tmp_path, value):
    # Symfony resolves %name% and %env(NAME)% itself; sent as written it is a wasted login.
    fake_proc(tmp_path, **NET)
    put(tmp_path, SF_PATH, SYMFONY.replace("'PLANTED_db''pw'", value))
    with fake_clients(tmp_path, accept=[None]) as fake:
        code, out, err = run_query(tmp_path, 'mysql', path=fake.bin, files=sf_files('mysql'))
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert [c['defaults'] for c in calls] == ['[client]\nuser="app"\nhost=127.0.0.1\nport=3306\n']


@pytest.mark.parametrize('engine', ['mysql', 'postgres'])
def test_symfony_database_secret_stays_with_the_client(tmp_path, engine):
    fake_proc(tmp_path, **NET)
    text = SYMFONY.replace('pdo_mysql', 'pdo_pgsql') if engine == 'postgres' else SYMFONY
    put(tmp_path, SF_PATH, text)
    with fake_clients(tmp_path, accept=["PLANTED_db'pw"]) as fake:
        code, out, err = run_query(tmp_path, engine, path=fake.bin, files=sf_files(engine))
        calls = fake.calls()
    no_secret('PLANTED', code, out, err, calls)
    assert len(calls) == 1
    leaked = [k for k, v in calls[0]['env'].items() if 'PLANTED' in v]
    if engine == 'postgres':
        assert leaked == ['PGPASSWORD'] and calls[0]['env']['PGUSER'] == 'app'
        assert calls[0]['defaults'] is None
    else:
        assert leaked == []
        assert calls[0]['defaults'] == ('[client]\nuser="app"\npassword="PLANTED_db\'pw"\n'
                                        'host=127.0.0.1\nport=3306\n')
    port = {'mysql': 3306, 'postgres': 5432}[engine]
    assert servers(out)[0][1] == ('login', [f'target-file\t{SF_PATH}\t0\t127.0.0.1:{port}'])


def test_symfony_rabbitmq_secret_is_never_printed(tmp_path):
    fake = FakeRabbit('mq', 'PLANTED_mq"pw')
    with serving(fake) as port:
        fake_proc(tmp_path, tcp=[('0.0.0.0', port, '0A')], **NET)
        put(tmp_path, '/etc/rabbitmq/rabbitmq.conf', f'management.tcp.port = {port}\n')
        put(tmp_path, SF_PATH, SYMFONY)
        code, out, err = run_query(tmp_path, 'rabbitmq', files=sf_files('rabbitmq'))
    assert code == 0 and 'PLANTED' not in out + err, err
    assert [r[1:] for r in fake.requests] == [('guest', 'guest'), ('mq', 'PLANTED_mq"pw')]
    assert servers(out)[0][1] == ('login', [f'target-file\t{SF_PATH}\t1\t127.0.0.1:{port}'])


def test_symfony_redis_secret_is_never_printed(tmp_path):
    fake_proc(tmp_path, **NET)
    fake = FakeRedis(password='PLANTED_rd')
    with serving(fake) as port:
        put(tmp_path, SF_PATH, SYMFONY.replace('redis_port: 6379', f'redis_port: {port}'))
        code, out, err = run_query(tmp_path, 'redis', files=sf_files('redis'))
    assert code == 0 and 'PLANTED' not in out + err, err
    assert fake.commands[:2] == [['INFO', 'server'], ['AUTH', 'PLANTED_rd']]
    assert servers(out)[0][1] == ('login', [f'target-file\t{SF_PATH}\t1\t127.0.0.1:{port}'])
