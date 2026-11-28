"""Tests of the deep parsers (parsers/deep.py) on made-up probe output."""
import pytest

import facts
from conftest import fixture_text, parse_sections, section


def parse(probe, name=None, *, target='host'):
    return parse_sections([section(probe, fixture_text(name or probe), target=target)])


def data(fs, fid):
    fact = fs.get(fid)
    assert fact is not None, fid
    return fact['data']


def notes(fs, scope, probe):
    return data(fs, f'coverage:{scope}/{probe}')['notes']


# deep.filelist


def test_filelist_summary():
    got = data(parse('deep.filelist'), 'file_summary:web')
    assert got['files'] == 4
    assert got['bytes'] == 53820
    assert got['entries'] == 9
    assert got['errors'] == 1
    assert got['rows'] == 9
    assert got['types'] == {'d': 3, 'f': 4, 'l': 1, 'p': 1}
    assert got['by_folder'] == {
        '/': {'files': 1, 'bytes': 700}, '/etc': {'files': 1, 'bytes': 120},
        '/etc/app': {'files': 1, 'bytes': 3000},
        '/srv/data': {'files': 1, 'bytes': 50000}}
    assert [f['path'] for f in got['largest']] == [
        '/srv/data/big\\x09name.bin', '/etc/app/conf.d/main.conf', '/top.txt', '/etc/hostname']
    assert got['largest'][0] == {'path': '/srv/data/big\\x09name.bin', 'size': 50000,
                                 'modify': '2026-11-26T18:30:00Z', 'uid': 1000}
    assert [f['path'] for f in got['newest']] == [
        '/top.txt', '/srv/data/big\\x09name.bin', '/etc/app/conf.d/main.conf', '/etc/hostname']


def test_filelist_in_a_container_scope():
    fs = parse('deep.filelist', target='container:app')
    assert data(fs, 'file_summary:web/app')['files'] == 4


def test_filelist_keeps_200_largest_and_newest():
    header = fixture_text('deep.filelist').split('\n')[1]
    rows = [f'f\trw-r--r--\t0644\t0\t0\t{i}\t{i}\t1\t\t2026-11-{1 + i % 27:02d}T00:00:'
            f'{i % 60:02d}.000000000Z\t-\t-\t/d/e/f{i}\t' for i in range(500)]
    text = '\n'.join([header] + rows + ['# END entries=500 errors=0', ''])
    got = data(parse_sections([section('deep.filelist', text)]), 'file_summary:web')
    assert len(got['largest']) == 200 and len(got['newest']) == 200
    assert got['largest'][0]['size'] == 499 and got['largest'][-1]['size'] == 300
    want = max(f'2026-11-{1 + i % 27:02d}T00:00:{i % 60:02d}Z' for i in range(500))
    assert got['newest'][0]['modify'] == want
    assert got['by_folder'] == {'/d/e': {'files': 500, 'bytes': sum(range(500))}}


def test_filelist_without_trailer_is_noted_and_a_cut_last_row_skipped():
    text = fixture_text('deep.filelist').rsplit('# END', 1)[0] + 'f\trw-r--r--\t06'
    fs = parse_sections([section('deep.filelist', text, status='timeout')])
    got = data(fs, 'file_summary:web')
    assert got['entries'] is None and got['errors'] is None
    assert got['files'] == 4
    assert 'no END trailer: the list was cut' in notes(fs, 'web', 'deep.filelist')


def test_filelist_bad_row_in_the_middle_raises():
    lines = fixture_text('deep.filelist').split('\n')
    lines.insert(4, 'f\tbroken')
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('deep.filelist', '\n'.join(lines))])
    assert err.value.line == 5


def test_filelist_unexpected_header_raises():
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('deep.filelist', '## pruned (daemon.json absent)\nnope\n')])
    assert err.value.line == 2


def test_filelist_unsupported_adds_no_fact():
    text = '## files unsupported: the sidecar reads statx by its x86_64 number\n'
    fs = parse_sections([section('deep.filelist', text)])
    assert fs.get('file_summary:web') is None
    assert notes(fs, 'web', 'deep.filelist') == [text[3:-1]]


# deep.suid, deep.caps, deep.pkg_verify


def test_suid_check_items():
    got = data(parse('deep.suid'), 'check:web/deep.suid')
    assert got['count'] == 3
    assert got['items'][1] == {
        'part': 'setuid and setgid files',
        'text': 'unowned\t-rwsr-x--- 1 0 1000 16000 Nov 26 18:30 /opt/tool/bin/run helper',
        'owner': 'unowned', 'perm': '-rwsr-x---', 'uid': 0, 'gid': 1000, 'size': 16000,
        'path': '/opt/tool/bin/run helper'}
    assert got['pruned'] == ['/home/archive', '/var/lib/docker', '/var/lib/containerd',
                             '/var/lib/containers']


def test_suid_without_dpkg_is_noted():
    fs = parse('deep.suid', 'deep.suid.nodpkg')
    assert data(fs, 'check:web/deep.suid')['items'][0]['owner'] == 'unknown'
    assert notes(fs, 'web', 'deep.suid') == ['owner unsupported: no dpkg']


def test_caps_check_items_both_getcap_forms():
    got = data(parse('deep.caps'), 'check:web/deep.caps')
    assert got['count'] == 3
    assert [(i['path'], i['caps']) for i in got['items']] == [
        ('/usr/bin/ping', 'cap_net_raw=ep'),
        ('/usr/lib/x86_64-linux-gnu/gstreamer1.0/gst-ptp-helper',
         'cap_net_bind_service,cap_net_admin=ep'),
        ('/opt/old tool/bin/probe', 'cap_net_raw+ep')]
    assert got['items'][0]['part'] == ''


def test_pkg_verify_check_items():
    got = data(parse('deep.pkg_verify'), 'check:web/deep.pkg_verify')
    assert got['count'] == 3
    assert [(i['flags'], i['conffile'], i['path']) for i in got['items']] == [
        ('??5??????', False, '/usr/lib/app/plugin.so'),
        ('??5??????', True, '/etc/app/app.conf'),
        ('missing', True, '/etc/app/extra.conf')]


def test_pkg_verify_clean_is_an_empty_check():
    fs = parse_sections([section('deep.pkg_verify', '')])
    assert data(fs, 'check:web/deep.pkg_verify') == {'items': [], 'count': 0}


# deep.web_traffic, deep.rsync_traffic


WEB_TRAFFIC = {
    'requests': 400, 'bytes': 2000000, 'unparsed': 3, 'withheld': 1,
    'by_day': {'2026-11-26': {'requests': 300, 'bytes': 1500000},
               '2026-11-27': {'requests': 100, 'bytes': 500000}},
    'clients_by_day': {'2026-11-26': 12, '2026-11-27': 5},
    'by_hour': {'2026-11-26 10': {'requests': 200, 'bytes': 1000000},
                '2026-11-26 11': {'requests': 100, 'bytes': 500000},
                '2026-11-27 09': {'requests': 100, 'bytes': 500000}},
    'status': {'200': 380, '404': 15, 'other': 5},
    'segments': [{'segment': 'api', 'requests': 250, 'bytes': 1200000},
                 {'segment': '/', 'requests': 150, 'bytes': 800000}]}


def test_web_traffic_fills_log_summary_traffic():
    fs = parse('deep.web_traffic')
    got = data(fs, 'log_summary:web//var/log/nginx/access.log')
    assert got == {'kind': 'web', 'traffic': WEB_TRAFFIC}
    assert fs.get('log_summary:web//var/log/nginx/old.log') is None
    assert len(notes(fs, 'web', 'deep.web_traffic')) == 2


def test_web_traffic_merges_with_weblogs():
    fs = parse_sections([section('svc.weblogs', fixture_text('svc.weblogs')),
                         section('deep.web_traffic', fixture_text('deep.web_traffic'))],
                        identity='base.identity')
    fact = fs.get('log_summary:web//var/log/nginx/access.log')
    assert fact['data']['traffic'] == WEB_TRAFFIC
    assert fact['data']['bytes'] == 6000
    assert fact['src']['probes'] == ['deep.web_traffic', 'svc.weblogs']


def test_web_traffic_bad_row_raises():
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('deep.web_traffic', '## log /var/log/a.log\nday x\n')])
    assert err.value.line == 2


def test_rsync_traffic_metric():
    fs = parse('deep.rsync_traffic')
    assert data(fs, 'metric:web/rsync') == {'name': 'rsync', 'values': {
        'logs': ['/var/log/rsyncd.log'], 'transfers': 6, 'bytes': 4001000, 'unparsed': 1,
        'by_day': {'2026-11-26': {'transfers': 4, 'bytes': 4000000},
                   '2026-11-27': {'transfers': 2, 'bytes': 1000}},
        'by_hour': {'2026-11-26 01': {'transfers': 4, 'bytes': 4000000},
                    '2026-11-27 02': {'transfers': 2, 'bytes': 1000}}}}
    assert notes(fs, 'web', 'deep.rsync_traffic') == [
        'log /home/backup/rsync.log not read: outside /var/log']


def test_rsync_traffic_syslog_only_adds_no_metric():
    text = '## log syslog not read: rsyncd.conf names no log file\n'
    assert parse_sections([section('deep.rsync_traffic', text)]).get('metric:web/rsync') is None


# deep.web_php, deep.web_hash


def test_web_php_webroots():
    fs = parse('deep.web_php')
    assert data(fs, 'webroot:web//var/www/site') == {
        'php_files': 120, 'php_recent': 2, 'php_in_upload': 1,
        'php_recent_paths': ['/var/www/site/index.php', '/var/www/site/lib/new.php'],
        'php_in_upload_paths': ['/var/www/site/uploads/shell.php']}
    assert data(fs, 'webroot:web//var/www/static')['php_files'] == 0
    assert fs.get('webroot:web//srv/empty') is None
    assert notes(fs, 'web', 'deep.web_php') == ['root $document_root not read: it holds a variable']


def test_web_php_unexpected_line_raises():
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('deep.web_php', '## root /srv/a\nphp files x\n')])
    assert err.value.line == 2


def test_web_hash_merges_into_webroot():
    fs = parse_sections([section('deep.web_hash', fixture_text('deep.web_hash')),
                         section('deep.web_php', fixture_text('deep.web_php'))])
    got = data(fs, 'webroot:web//var/www/site')
    assert got['hashes'] == {'/var/www/site/index.php': '0' * 63 + '1',
                             '/var/www/site/logo.png': '0' * 63 + '2',
                             '/var/www/site/odd\\name.php': '0' * 63 + '3'}
    assert got['php_files'] == 120
    assert fs.get('webroot:web//srv/app') is None


def test_web_hash_bad_row_raises():
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('deep.web_hash', '## root /srv/a\nnot a hash row\n')])
    assert err.value.line == 2


# deep.cpu_sample


def test_cpu_sample_metric():
    got = data(parse('deep.cpu_sample'), 'metric:web/vmstat')
    assert got['name'] == 'vmstat'
    values = got['values']
    assert values['columns'][:3] == ['r', 'b', 'swpd'] and len(values['columns']) == 17
    assert values['since_boot']['free'] == 812345
    assert [s['id'] for s in values['samples']] == [87, 80]
    assert values['samples'][1]['wa'] == 9


def test_cpu_sample_short_row_raises():
    text = ' r  b\n 1\n'
    with pytest.raises(facts.ParseError) as err:
        parse_sections([section('deep.cpu_sample', text)])
    assert err.value.line == 2
