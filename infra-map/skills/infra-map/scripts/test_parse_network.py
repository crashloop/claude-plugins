"""Tests of the network parsers: addresses, listeners, connections, firewall."""
import pytest

from conftest import fixture_text, make_run, parse_sections, section
from facts import ParseError, parse_run
from parsers.network import listener_ports


def facts_of(*pairs, host='web', target='host'):
    """Parses `(probe, fixture name)` pairs on one target."""
    return parse_sections([section(p, fixture_text(n), target=target) for p, n in pairs],
                          host=host)


def data(fs, fid):
    fact = fs.get(fid)
    assert fact is not None, fid
    return fact['data']


def coverage_notes(fs, scope, probe):
    return data(fs, f'coverage:{scope}/{probe}')['notes']


# base.addresses

def test_addresses_json():
    fs = facts_of(('base.addresses', 'base.addresses'))
    assert data(fs, 'interface:web/eth0') == {
        'addresses': ['192.0.2.10/24', '2001:db8::10/64'], 'state': 'UP'}
    assert data(fs, 'interface:web/lo')['addresses'] == ['127.0.0.1/8', '::1/128']
    assert data(fs, 'interface:web/docker0')['state'] == 'DOWN'
    host = data(fs, 'host:web')
    assert host['nameservers'] == ['192.0.2.53', '2001:db8::53']
    assert host['default_route'] == {'gateway': '192.0.2.1', 'dev': 'eth0'}
    assert fs.get('interface:web/eth0')['src']['probes'] == ['base.addresses']


def test_plain_ip_addr_fallback():
    fs = facts_of(('base.addresses', 'base.addresses.plain'))
    assert data(fs, 'interface:web/eth0') == {'addresses': ['192.0.2.5/24'], 'state': 'UP'}
    assert data(fs, 'interface:web/lo')['addresses'] == ['127.0.0.1/8', '::1/128']
    host = data(fs, 'host:web')
    assert host['nameservers'] == ['198.51.100.53']
    assert host['default_route'] == {'gateway': '192.0.2.1', 'dev': 'eth0'}


def test_proc_route_and_if_inet6_fallback():
    fs = facts_of(('base.addresses', 'base.addresses.proc'))
    assert data(fs, 'interface:web/eth0') == {'addresses': ['2001:db8::10/64'],
                                              'state': None}
    assert data(fs, 'interface:web/lo')['addresses'] == ['::1/128']
    host = data(fs, 'host:web')
    assert host['default_route'] == {'gateway': '192.0.2.1', 'dev': 'eth0'}
    assert host['nameservers'] == ['192.0.2.53']


def test_addresses_in_container_scope_go_on_the_container():
    fs = facts_of(('base.addresses', 'base.addresses.plain'), target='container:app')
    assert data(fs, 'interface:web/app/eth0')['addresses'] == ['192.0.2.5/24']
    box = data(fs, 'container:web/app')
    assert box['nameservers'] == ['198.51.100.53']
    assert box['default_route'] == {'gateway': '192.0.2.1', 'dev': 'eth0'}
    assert fs.get('host:web') is None


def test_no_default_route_and_no_resolv():
    fs = parse_sections([section('base.addresses', '## addr\n[]\n## route\n[]\n## resolv\n')])
    assert data(fs, 'host:web') == {'nameservers': [], 'default_route': None}


def test_bad_addr_json_raises_without_value():
    with pytest.raises(ParseError) as err:
        parse_sections([section('base.addresses', '## addr\n[{"ifname": "x"\n')])
    assert err.value.line == 2
    assert 'x' not in err.value.what


# base.listeners

def test_listeners_ss():
    fs = facts_of(('base.listeners', 'base.listeners'))
    assert data(fs, 'listener:web/tcp/22') == {
        'proto': 'tcp', 'port': 22, 'addresses': ['0.0.0.0'], 'process': ['sshd'],
        'user': None}
    assert data(fs, 'listener:web/udp/53') == {
        'proto': 'udp', 'port': 53, 'addresses': ['127.0.0.53'],
        'process': ['systemd-resolve'], 'user': None}
    assert data(fs, 'listener:web/tcp/3306')['process'] == []
    assert data(fs, 'listener:web/tcp/8080')['addresses'] == ['2001:db8::10']


def test_listener_binds_merge_into_one_fact():
    fs = facts_of(('base.listeners', 'base.listeners'))
    assert data(fs, 'listener:web/tcp/443') == {
        'proto': 'tcp', 'port': 443, 'addresses': ['0.0.0.0', '::'],
        'process': ['haproxy', 'nginx'], 'user': None}
    assert len(fs.of_type('listener')) == 5


def test_listeners_ss_header_line_is_skipped():
    text = ('## ss\nNetid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n'
            'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n')
    fs = parse_sections([section('base.listeners', text)])
    assert [fid for fid, _ in fs.of_type('listener')] == ['listener:web/tcp/22']


def test_listeners_ss_glued_netid_and_state():
    fs = facts_of(('base.listeners', 'base.listeners.glued'))
    assert data(fs, 'listener:web/tcp/22') == {
        'proto': 'tcp', 'port': 22, 'addresses': ['0.0.0.0'], 'process': ['sshd'],
        'user': None}
    assert data(fs, 'listener:web/udp/65535')['addresses'] == ['192.0.2.10']
    assert data(fs, 'listener:web/tcp/443')['process'] == ['docker-proxy']


def test_proc_net_listeners():
    fs = facts_of(('base.listeners', 'base.listeners.proc'))
    assert data(fs, 'listener:web/tcp/22') == {
        'proto': 'tcp', 'port': 22, 'addresses': ['0.0.0.0', '::'], 'process': [],
        'user': None}
    assert data(fs, 'listener:web/tcp/3306')['addresses'] == ['127.0.0.1']
    assert data(fs, 'listener:web/tcp/443')['addresses'] == ['2001:db8::10']
    assert data(fs, 'listener:web/udp/53')['addresses'] == ['127.0.0.53']
    assert fs.get('listener:web/tcp/8080') is None


def test_listeners_bad_line_raises():
    with pytest.raises(ParseError) as err:
        parse_sections([section('base.listeners', '## ss\ntcp LISTEN 0 1 nonsense\n')])
    assert err.value.line == 2


def test_listener_ports_lists_every_bind():
    fs = parse_sections([
        section('base.listeners', fixture_text('base.listeners')),
        section('base.listeners', fixture_text('base.listeners.proc'),
                target='container:app')])
    ports = listener_ports(fs, 'web')
    assert ('0.0.0.0', 'tcp', 443) in ports and ('::', 'tcp', 443) in ports
    assert ('127.0.0.53', 'udp', 53) in ports
    assert len(ports) == 6
    assert ports == sorted(ports)
    assert listener_ports(fs, 'web/app') == [
        ('0.0.0.0', 'tcp', 22), ('127.0.0.1', 'tcp', 3306), ('127.0.0.53', 'udp', 53),
        ('2001:db8::10', 'tcp', 443), ('::', 'tcp', 22)]


# base.connections

def test_connections_ss():
    fs = facts_of(('base.connections', 'base.connections'))
    assert data(fs, 'connection:web/nginx/203.0.113.5/local/443') == {
        'process': 'nginx', 'peer': '203.0.113.5', 'side': 'local', 'port': 443,
        'count': 12}
    assert data(fs, 'connection:web/nginx/2001:db8::99/local/443')['count'] == 3
    assert data(fs, 'connection:web/sshd/203.0.113.7/local/22')['count'] == 2
    assert data(fs, 'connection:web/app/198.51.100.20/remote/3306')['side'] == 'remote'
    assert data(fs, 'connection:web/-/203.0.113.9/remote/443')['process'] is None


def test_connections_proc_use_listener_ports():
    fs = parse_sections([
        section('base.connections', fixture_text('base.connections.proc')),
        section('base.listeners', fixture_text('base.listeners.proc'))])
    assert data(fs, 'connection:web/-/203.0.113.5/local/22') == {
        'process': None, 'peer': '203.0.113.5', 'side': 'local', 'port': 22, 'count': 2}
    assert data(fs, 'connection:web/-/203.0.113.7/local/22')['count'] == 1
    assert data(fs, 'connection:web/-/198.51.100.20/remote/3306')['count'] == 1
    assert len(fs.of_type('connection')) == 3


def test_connections_process_name_with_spaces():
    text = ('## count process peer port\n'
            '     12 gunicorn: worke 10.0.0.9 local:8000\n'
            '      2 a  b   c 10.0.0.8 remote:5432\n')
    fs = parse_sections([section('base.connections', text)])
    got = sorted((d['process'], d['peer'], d['side'], d['port'], d['count'])
                 for _, d in ((f, x['data']) for f, x in fs.of_type('connection')))
    assert got == [('a b c', '10.0.0.8', 'remote', 5432, 2),
                   ('gunicorn: worke', '10.0.0.9', 'local', 8000, 12)]


def test_connections_ss_line_too_short_raises():
    text = '## count process peer port\n      1 10.0.0.9 local:8000\n'
    with pytest.raises(ParseError):
        parse_sections([section('base.connections', text)])


def test_connections_cap_is_noted():
    line = '      1 app 198.51.100.20 remote:3306\n'
    text = '## count process peer port\n' + ''.join(
        line.replace('20 ', f'{i} ') for i in range(100))
    fs = parse_sections([section('base.connections', text)])
    assert len(fs.of_type('connection')) == 100
    assert 'connections: list capped' in coverage_notes(fs, 'web', 'base.connections')


# base.firewall

def test_firewall_iptables():
    fs = facts_of(('base.firewall', 'base.firewall'))
    assert data(fs, 'firewall:web/iptables/filter/INPUT') == {
        'tool': 'iptables', 'table': 'filter', 'chain': 'INPUT', 'policy': 'DROP',
        'rules': ['-A INPUT -i lo -j ACCEPT',
                  '-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT']}
    assert data(fs, 'firewall:web/iptables/filter/OUTPUT')['rules'] == []
    assert data(fs, 'firewall:web/iptables/nat/PREROUTING')['policy'] == 'ACCEPT'
    assert data(fs, 'firewall:web/ip6tables/filter/INPUT')['policy'] == 'ACCEPT'
    assert fs.get('firewall:web/ip6tables/nat/PREROUTING') is None
    assert 'ip6tables nat: not listed' in coverage_notes(fs, 'web', 'base.firewall')


def test_docker_chains_keep_their_rules():
    fs = facts_of(('base.firewall', 'base.firewall'))
    assert data(fs, 'firewall:web/iptables/filter/DOCKER') == {
        'tool': 'iptables', 'table': 'filter', 'chain': 'DOCKER', 'policy': None,
        'rules': ['-A DOCKER -d 198.51.100.2/32 ! -i docker0 -o docker0 -p tcp -m tcp '
                  '--dport 80 -j ACCEPT']}
    assert data(fs, 'firewall:web/iptables/nat/DOCKER')['rules'] == [
        '-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT '
        '--to-destination 198.51.100.2:80']
    assert data(fs, 'firewall:web/iptables/filter/DOCKER-USER')['rules'] == [
        '-A DOCKER-USER -j RETURN']


def test_firewall_counters_do_not_change_facts():
    text = fixture_text('base.firewall')
    again = text.replace('-c 120 7680', '-c 999 99999').replace(
        'packets 4410 bytes 551200', 'packets 1 bytes 2')
    first = facts_of(('base.firewall', 'base.firewall'))
    second = parse_sections([section('base.firewall', again)])
    assert first.of_type('firewall') == second.of_type('firewall')


def test_firewall_ufw_active():
    fs = facts_of(('base.firewall', 'base.firewall'))
    assert data(fs, 'firewall:web/ufw/status/-') == {
        'tool': 'ufw', 'table': 'status', 'chain': None, 'active': True,
        'policy': 'deny (incoming), allow (outgoing), disabled (routed)',
        'rules': ['22/tcp                     ALLOW IN    Anywhere',
                  '443                        ALLOW IN    203.0.113.0/24',
                  '22/tcp (v6)                ALLOW IN    Anywhere (v6)']}


def test_ufw_inactive_and_absent():
    fs = facts_of(('base.firewall', 'base.firewall.ufw_inactive'))
    assert data(fs, 'firewall:web/ufw/status/-') == {
        'tool': 'ufw', 'table': 'status', 'chain': None, 'active': False, 'policy': None,
        'rules': []}
    assert fs.of_type('firewall') == [('firewall:web/ufw/status/-',
                                       fs.get('firewall:web/ufw/status/-'))]
    notes = coverage_notes(fs, 'web', 'base.firewall')
    assert 'iptables filter: not listed' in notes
    absent = parse_sections([section('base.firewall', '## backend legacy\n')])
    assert absent.of_type('firewall') == []


def test_firewall_nft():
    fs = facts_of(('base.firewall', 'base.firewall'))
    assert data(fs, 'firewall:web/nft/inet.guard/input') == {
        'tool': 'nft', 'table': 'inet.guard', 'chain': 'input', 'policy': 'drop',
        'rules': ['ct state established,related counter accept',
                  'tcp dport { 22, 443 } accept',
                  'ip saddr @blocked drop',
                  'tcp dport vmap { 80 : accept, 8080 : drop }']}
    assert data(fs, 'firewall:web/nft/inet.guard/helper') == {
        'tool': 'nft', 'table': 'inet.guard', 'chain': 'helper', 'policy': None,
        'rules': []}
    assert data(fs, 'firewall:web/nft/ip.nat/POSTROUTING')['rules'] == [
        'oifname != "docker0" ip saddr 198.51.100.0/24 counter masquerade']


def test_network_facts_pass_check_facts(tmp_path):
    names = ('base.addresses', 'base.listeners', 'base.connections', 'base.firewall')
    run = make_run(tmp_path, [section(n, fixture_text(n)) for n in names]
                   + [section('base.addresses', fixture_text('base.addresses.plain'),
                              target='container:app')])
    doc = parse_run(run, strict=True)
    assert doc['errors'] == []
    assert doc['facts']['host:web']['data']['reached'] is True
    assert doc['facts']['container:web/app']['data']['nameservers'] == ['198.51.100.53']


def test_nft_unbalanced_ruleset_raises():
    with pytest.raises(ParseError):
        parse_sections([section('base.firewall', '## nft\ntable inet x {\n\tchain y {\n')])
