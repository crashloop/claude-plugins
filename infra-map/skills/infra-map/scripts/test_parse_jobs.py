"""Tests for the job parsers: cron, timers, at, anacron, systemd, sysv and supervisor."""
import hashlib

from conftest import fixture_text, parse_sections, section


def _hex(*parts):
    return hashlib.sha256('\n'.join(parts).encode()).hexdigest()[:12]


def _facts(probe, text=None, **kw):
    return parse_sections([section(probe, fixture_text(probe) if text is None else text,
                                   **kw)])


def _cov_notes(fs, probe, scope='web'):
    return fs.get(f'coverage:{scope}/{probe}')['data']['notes']


def test_cron_tables_listings_and_access():
    fs = _facts('base.cron')
    jobs = dict(fs.of_type('job'))
    hourly = 'cd / && run-parts --report /etc/cron.hourly'
    fid = f'job:web/cron/{_hex("/etc/crontab", "17 *	* * *	root	" + hourly)}'
    assert jobs[fid]['data'] == {
        'kind': 'cron', 'schedule': '17 *	* * *', 'user': 'root', 'command': hourly,
        'file': '/etc/crontab', 'copies': 1}
    assert jobs[fid]['src'] == {'host': 'web', 'target': 'host', 'probes': ['base.cron']}
    boot_line = '@reboot root /usr/local/bin/backup-check'
    boot = jobs[f'job:web/cron/{_hex("/etc/cron.d/backup", boot_line)}']
    assert boot['data']['schedule'] == '@reboot'
    assert boot['data']['user'] == 'root'
    user = [f['data'] for f in jobs.values() if f['data']['file'].endswith('/deploy')]
    assert {d['user'] for d in user} == {'deploy'}
    report = next(d for d in user if d['schedule'] == '@daily')
    assert report['command'] == '/home/deploy/bin/report.sh > /dev/null 2>&1'
    assert len(jobs) == 6

    check = fs.get('check:web/base.cron')['data']
    variables = [i for i in check['items'] if i['part'] == 'tables' and 'name' in i]
    assert [(i['file'], i['name']) for i in variables] == [
        ('/etc/crontab', 'SHELL'), ('/etc/crontab', 'PATH'), ('/etc/cron.d/backup', 'MAILTO')]
    bad = [i for i in check['items'] if i['part'] == 'tables' and 'name' not in i]
    assert bad == [{'part': 'tables', 'text': 'broken',
                    'file': '/var/spool/cron/crontabs/deploy'}]
    assert 'unreadable cron line' in _cov_notes(fs, 'base.cron')
    listing = [i for i in check['items'] if i['part'] == 'listings']
    assert listing[1] == {
        'part': 'listings',
        'text': '-rwxr-xr-x 0 1478 2026-10-02 06:25:13.123456789 +0200 '
                '/etc/cron.daily/logrotate',
        'mode': '-rwxr-xr-x', 'uid': 0, 'bytes': 1478, 'modified': '2026-10-02T06:25:13',
        'path': '/etc/cron.daily/logrotate'}
    access = [i for i in check['items'] if i['part'] == 'access']
    assert access == [{'part': 'access', 'text': '0 644 6 /etc/cron.allow', 'uid': 0,
                       'mode': '644', 'bytes': 6, 'path': '/etc/cron.allow'}]
    assert check['count'] == len(check['items']) == 8


def test_cron_equal_lines_are_one_job_with_copies():
    fs = _facts('base.cron')
    line = '0 3 * * * /home/deploy/bin/rotate.sh'
    fid = f'job:web/cron/{_hex("/var/spool/cron/crontabs/deploy", line)}'
    assert fs.get(fid)['data']['copies'] == 2


def test_cron_job_ids_are_stable_when_lines_move():
    line = '/etc/cron.d/backup:*/15 8-18 * * 1-5 backup /usr/local/bin/sync-backup --quiet'
    first = _facts('base.cron', f'## tables\n{line}\n')
    moved = _facts('base.cron', '## tables\n/etc/cron.d/backup:MAILTO=root\n'
                   '/etc/cron.d/backup:0 1 * * * root /bin/true\n' + line + '\n')
    ids = set(dict(first.of_type('job')))
    assert len(ids) == 1
    assert ids <= set(dict(moved.of_type('job')))


def test_cron_step_and_range_schedules_kept_verbatim():
    text = ('## tables\n/etc/cron.d/x:*/15  8-18 * * 1-5 root /bin/a\n'
            '/var/spool/cron/crontabs/ann:0,30 */2 1-7 jan-mar mon,wed /bin/b\n')
    got = {f['data']['schedule'] for _, f in _facts('base.cron', text).of_type('job')}
    assert got == {'*/15  8-18 * * 1-5', '0,30 */2 1-7 jan-mar mon,wed'}


def test_cron_in_a_container_uses_its_scope():
    fs = _facts('base.cron', '## tables\n/etc/crontab:0 1 * * * root /bin/true\n',
                target='container:app')
    assert [fid.split('/')[:3] for fid, _ in fs.of_type('job')] == [
        ['job:web', 'app', 'cron']]
    assert fs.get('check:web/app/base.cron')['data']['count'] == 0


def test_timers_at_and_anacron():
    fs = _facts('base.timers')
    rotate = fs.get(f'job:web/timer/{_hex("logrotate.timer")}')['data']
    assert rotate == {
        'kind': 'timer', 'schedule': None, 'user': None, 'command': None, 'file': None,
        'next': '2026-11-27T11:00:00', 'last': '2026-11-27T10:00:00',
        'unit': 'logrotate.timer', 'activates': 'logrotate.service'}
    sync = fs.get(f'job:web/timer/{_hex("backup-sync.timer")}')['data']
    assert (sync['next'], sync['last']) == ('2026-11-28T00:00:00', None)
    report = fs.get(f'job:web/timer/{_hex("report.timer")}')['data']
    assert (report['next'], report['last']) == (None, '2026-11-26T09:30:00')

    assert fs.get('job:web/at/-')['data'] == {
        'kind': 'at', 'schedule': None, 'user': None, 'command': None, 'file': None,
        'count': 2}
    daily_line = '1\t5\tcron.daily\trun-parts --report /etc/cron.daily'
    daily = fs.get(f'job:web/anacron/{_hex(daily_line)}')['data']
    assert daily == {
        'kind': 'anacron', 'schedule': '1', 'delay': 5, 'name': 'cron.daily', 'user': 'root',
        'command': 'run-parts --report /etc/cron.daily', 'file': '/etc/anacrontab',
        'copies': 1}
    monthly = [f['data'] for _, f in fs.of_type('job') if f['data']['kind'] == 'anacron'
               and f['data']['name'] == 'cron.monthly']
    assert monthly[0]['schedule'] == '@monthly'
    check = fs.get('check:web/base.timers')['data']
    assert [i['name'] for i in check['items']] == ['SHELL', 'START_HOURS_RANGE']
    assert check['items'][1] == {'part': 'anacrontab', 'text': 'START_HOURS_RANGE=3-22',
                                 'name': 'START_HOURS_RANGE'}
    assert len(fs.of_type('job')) == 6


def test_timer_ids_ignore_run_times():
    header = ('NEXT                        LEFT          LAST                        '
              'PASSED       UNIT                         ACTIVATES\n')
    one = ('Fri 2026-11-27 11:00:00 CET 59min left    Fri 2026-11-27 10:00:00 CET 1s ago   '
           '    logrotate.timer              logrotate.service\n')
    two = ('Sat 2026-11-28 11:00:00 CET 23h left      Fri 2026-11-27 11:00:00 CET 2s ago   '
           '    logrotate.timer              logrotate.service\n')
    ids = []
    for row in (one, two):
        fs = _facts('base.timers', '## timers\n' + header + row + '## at queue\n0\n')
        ids.append([fid for fid, f in fs.of_type('job') if f['data']['kind'] == 'timer'])
    assert ids[0] == ids[1] and len(ids[0]) == 1


def test_at_queue_without_atq():
    fs = _facts('base.timers', '## at queue\nno atq\n## anacrontab\n')
    assert fs.get('job:web/at/-') is None
    assert 'no atq' in _cov_notes(fs, 'base.timers')
    assert fs.get('check:web/base.timers')['data'] == {'items': [], 'count': 0}


def test_timers_without_a_table_are_noted():
    fs = _facts('base.timers', '## timers\nSystem has not been booted with systemd.\n'
                '## at queue\n0\n')
    assert fs.get('job:web/at/-')['data']['count'] == 0
    assert 'timers table missing' in _cov_notes(fs, 'base.timers')


def test_units_running_enabled_failed():
    fs = _facts('base.units')
    units = {fid: f['data'] for fid, f in fs.of_type('unit')}
    assert units['unit:web/systemd/cron.service'] == {
        'manager': 'systemd', 'state': 'running', 'active': 'active', 'load': 'loaded',
        'description': 'Regular background program processing daemon', 'enabled': True}
    assert units['unit:web/systemd/ssh.service']['enabled'] is False
    assert units['unit:web/systemd/backup-sync.timer'] == {
        'manager': 'systemd', 'state': None, 'enabled': True}
    assert 'unit:web/systemd/getty%40.service' not in units
    assert units['unit:web/systemd/getty@.service']['enabled'] is True
    failed = units['unit:web/systemd/legacy-app.service']
    assert (failed['state'], failed['active'], failed['enabled']) == ('failed', 'failed', False)
    assert len(units) == 6


def test_unowned_units_and_rc_local():
    fs = _facts('base.unowned_units')
    app = fs.get('unit:web/systemd/legacy-app.service')['data']
    assert app == {'manager': 'systemd', 'packaged': False,
                   'file': '/etc/systemd/system/legacy-app.service', 'modified': '2026-03-14'}
    assert fs.get('unit:web/sysv/oldmon')['data'] == {
        'manager': 'sysv', 'packaged': False, 'file': '/etc/init.d/oldmon',
        'modified': '2025-12-02'}
    check = fs.get('check:web/base.unowned_units')['data']
    assert check['items'] == [
        {'part': 'unowned', 'text': '2026-03-15 /etc/systemd/system/legacy-app.service.d/'
         'override.conf', 'path': '/etc/systemd/system/legacy-app.service.d/override.conf',
         'modified': '2026-03-15'},
        {'part': 'unowned', 'text': '2026-04-01 /lib/systemd/system/legacy-app.service',
         'path': '/lib/systemd/system/legacy-app.service', 'modified': '2026-04-01'},
        {'part': 'rc.local', 'text': '/usr/local/bin/firewall-up'},
        {'part': 'rc.local', 'text': 'exit 0'}]
    assert check['count'] == 4


def test_unowned_merges_with_units():
    fs = parse_sections([section('base.units', fixture_text('base.units')),
                         section('base.unowned_units', fixture_text('base.unowned_units'))])
    fact = fs.get('unit:web/systemd/legacy-app.service')
    assert (fact['data']['state'], fact['data']['packaged']) == ('failed', False)
    assert fact['src']['probes'] == ['base.units', 'base.unowned_units']


def test_unowned_without_dpkg():
    fs = _facts('base.unowned_units', 'no dpkg database\n', status='missing')
    assert fs.of_type('unit') == [] and fs.get('check:web/base.unowned_units') is None
    assert 'no dpkg database' in _cov_notes(fs, 'base.unowned_units')


def test_supervisor_programs_sections_and_status():
    fs = _facts('svc.supervisor')
    units = {fid: f['data'] for fid, f in fs.of_type('unit')}
    assert units['unit:web/supervisor/queue'] == {
        'manager': 'supervisor', 'command': '/usr/bin/php /var/www/app/artisan queue:work',
        'user': 'www-data', 'autostart': True, 'file': '/etc/supervisor/conf.d/queue.conf',
        'state': 'RUNNING', 'processes': 2}
    mailer = units['unit:web/supervisor/mailer']
    assert (mailer['autostart'], mailer['user'], mailer['state']) == (False, None, 'STOPPED')
    assert units['unit:web/supervisor/orphan'] == {
        'manager': 'supervisor', 'state': 'FATAL', 'processes': 1}
    check = fs.get('check:web/svc.supervisor')['data']
    assert [(i['section'], i['text']) for i in check['items']] == [
        ('include', '[include]'), ('include', 'files = /etc/supervisor/conf.d/*.conf'),
        ('group:workers', '[group:workers]'), ('group:workers', 'programs=mailer')]
    assert check['items'][0]['file'] == '/etc/supervisor/supervisord.conf'
    assert check['items'][0]['part'] == 'programs'


def test_supervisor_without_supervisorctl():
    text = ('## programs\n/etc/supervisord.conf: [program:a]\n'
            '/etc/supervisord.conf: command=/bin/a\n## status unsupported: no supervisorctl\n')
    fs = _facts('svc.supervisor', text)
    assert fs.get('unit:web/supervisor/a')['data'] == {
        'manager': 'supervisor', 'command': '/bin/a', 'user': None, 'autostart': None,
        'file': '/etc/supervisord.conf'}
    assert _cov_notes(fs, 'svc.supervisor') == ['status unsupported: no supervisorctl']


def test_supervisor_status_error_is_noted():
    text = '## programs\n## status\nunix:///var/run/supervisor.sock no such file\n'
    fs = _facts('svc.supervisor', text)
    assert fs.of_type('unit') == []
    assert 'status not read' in _cov_notes(fs, 'svc.supervisor')
