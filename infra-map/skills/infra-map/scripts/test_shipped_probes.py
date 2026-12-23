"""Tests for the shipped probes: every pack under `probes/`, and the base pack in detail."""
import dataclasses
import gzip
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

import mask
import probelint
import probes
import scan
import stream

HERE = Path(__file__).parent
SHIPPED = HERE / 'probes'
# The plan's grep; the names are split so this file passes the same grep.
TARGET_TEXT = re.compile('hd' + 'ds|u' + r'p6|@[a-z0-9.-]+\.(it|com)', re.IGNORECASE)

# id: (scope, root, mask), as the plan's table for the base pack sets them.
BASE = {
    'base.identity': ('both', 'no', 'full'),
    'base.tools': ('both', 'no', 'full'),
    'base.cpu_mem': ('both', 'no', 'full'),
    'base.proc_census': ('both', 'no', 'full'),
    'base.addresses': ('both', 'no', 'full'),
    'base.listeners': ('both', 'prefer', 'full'),
    'base.connections': ('both', 'prefer', 'full'),
    'base.net_counters': ('both', 'no', 'full'),
    'base.sysctl': ('both', 'no', 'full'),
    'base.mounts': ('both', 'no', 'full'),
    'base.blockdev': ('host', 'no', 'full'),
    'base.packages': ('both', 'no', 'full'),
    'base.pkg_history': ('host', 'yes', 'full'),
    'base.accounts': ('both', 'no', 'full'),
    'base.empty_pw': ('both', 'yes', 'full'),
    'base.sudoers': ('both', 'yes', 'full'),
    'base.ssh_keys': ('both', 'yes', 'named'),
    'base.sshd': ('both', 'yes', 'full'),
    'base.firewall': ('host', 'yes', 'full'),
    'base.cron': ('both', 'yes', 'full'),
    'base.timers': ('host', 'no', 'full'),
    'base.units': ('host', 'no', 'full'),
    'base.unowned_units': ('host', 'yes', 'full'),
    'base.startup': ('both', 'yes', 'full'),
    'base.preload': ('both', 'no', 'full'),
    'base.sessions': ('host', 'yes', 'full'),
    'base.auth_log': ('host', 'yes', 'full'),
    'base.histories': ('both', 'yes', 'full'),
    'base.tmp': ('both', 'yes', 'full'),
    'base.deleted_exe': ('host', 'yes', 'full'),
    'base.hidden_pids': ('host', 'yes', 'full'),
    'base.modules': ('host', 'yes', 'full'),
    'base.pam': ('host', 'yes', 'full'),
    'base.local_bin': ('both', 'no', 'full'),
    'base.logs': ('both', 'yes', 'full'),
    'base.monitoring': ('host', 'no', 'full'),
}
# id: (scope, root, mask, needs), as the plan's table for these packs sets them.
SERVICES = {
    'storage.mdstat': ('host', 'no', 'full', ()),
    'storage.md_detail': ('host', 'yes', 'full', ('mdadm',)),
    'storage.lvm': ('host', 'yes', 'full', ('lvs',)),
    'storage.swap': ('host', 'no', 'full', ()),
    'storage.smart': ('host', 'yes', 'full', ('smartctl',)),
    'docker.version': ('host', 'prefer', 'named', ('docker',)),
    'docker.containers': ('host', 'prefer', 'named', ('docker',)),
    'docker.inspect': ('host', 'prefer', 'named', ('docker',)),
    'docker.env': ('host', 'prefer', 'named', ('docker',)),
    'docker.df': ('host', 'prefer', 'named', ('docker',)),
    'docker.stats': ('host', 'prefer', 'named', ('docker',)),
    'docker.networks': ('host', 'prefer', 'named', ('docker',)),
    'docker.layers': ('host', 'prefer', 'named', ('docker',)),
    'svc.nginx': ('both', 'prefer', 'full', ('nginx',)),
    'svc.weblogs': ('both', 'prefer', 'full', ('nginx',)),
    'svc.tls_files': ('both', 'yes', 'named', ('nginx', 'openssl')),
    'svc.php': ('both', 'no', 'full', ('php',)),
    'svc.mysql': ('both', 'prefer', 'full', ('mysql',)),
    'svc.rabbitmq': ('both', 'prefer', 'full', ('perl',)),
    'svc.openvpn': ('both', 'prefer', 'full', ('openvpn',)),
    'svc.rsyncd': ('both', 'prefer', 'full', ()),
    'svc.postgres': ('both', 'prefer', 'full', ('psql',)),
    'svc.supervisor': ('both', 'prefer', 'full', ()),
    'svc.redis': ('both', 'prefer', 'full', ('perl',)),
}
CONFIGS = HERE / 'fixtures' / 'configs'
# Per fixture config: one harmless line the mask must leave as it is.
KEEP = {'nginx.conf': 'listen 443 ssl;', 'php-fpm-pool.conf': 'pm.max_children = 12',
        'my.cnf': 'user = backup', 'openvpn-server.conf': 'client-to-client',
        'rsyncd.conf': 'read only = yes', 'supervisord.conf': 'autorestart=true'}
# id: (scope, root, timeout, limit KB, mask), as the plan's table for the deep pack sets them.
DEEP = {
    'deep.filelist': ('both', 'yes', 900, 1048576, 'named'),
    'deep.du': ('both', 'yes', 600, 1024, 'full'),
    'deep.suid': ('both', 'yes', 600, 1024, 'full'),
    'deep.caps': ('host', 'yes', 600, 256, 'full'),
    'deep.pkg_verify': ('both', 'yes', 900, 4096, 'full'),
    'deep.web_traffic': ('both', 'prefer', 600, 4096, 'full'),
    'deep.rsync_traffic': ('both', 'prefer', 300, 1024, 'full'),
    'deep.web_php': ('both', 'prefer', 600, 4096, 'full'),
    'deep.web_hash': ('both', 'yes', 900, 65536, 'named'),
    'deep.cpu_sample': ('host', 'no', 30, 256, 'full'),
}
FILELIST = SHIPPED / 'deep' / 'filelist.pl'
# The original filelist.pl lives outside the plugin; a test compares against it when set.
ORIGINAL_FILELIST = os.environ.get('IM_ORIGINAL_FILELIST', '')
ACCESS_LOG = HERE / 'fixtures' / 'logs' / 'access-combined.log'
LOG_PROBES = {'base.pkg_history', 'base.auth_log', 'deep.web_traffic', 'deep.rsync_traffic'}
# Probes that print whole files, as the user asked, bounded by this stated limit in KB.
WHOLE = {'base.histories', 'base.pkg_history', 'base.sessions'}
WHOLE_LIMIT = 16384
# A history with made-up secrets in the forms people type, and harmless look-alikes.
PLANTED = HERE / 'fixtures' / 'histories' / 'planted.history'
# Tools whose first run can load a kernel module, and the tests that show it is loaded.
AUTOLOAD = {
    'iptables': ('/proc/net/ip_tables_names', '/sys/module/nf_tables'),
    'ip6tables': ('/proc/net/ip6_tables_names', '/sys/module/nf_tables'),
    'ufw': ('/proc/net/ip_tables_names', '/sys/module/nf_tables'),
    'nft': ('/sys/module/nf_tables',),
    'ss': ('/sys/module/tcp_diag',),
}


LEADING = {'then', 'do', 'else', '{', '(', '!', 'if', 'elif', 'while'}
# Commands that may ask the name service, which can reach a directory over the network.
LOOKUPS = ('getent', 'timedatectl')
EXCLUDE = ['/home', '/root', '/mnt', '/media']
BUSYBOX = shutil.which('busybox')
# Probes whose parts use GNU find -printf or procps ps options.
BUSYBOX_PROBES = ['base.cpu_mem', 'base.proc_census', 'base.tmp', 'base.local_bin',
                  'base.logs', 'base.cron', 'base.unowned_units', 'base.mounts',
                  'base.deleted_exe']


def runs(line, tool):
    """True when a shell line runs `tool` in any command position."""
    for seg in re.split(r'\|\||&&|[|;]', line):
        words = seg.split()
        while words and words[0] in LEADING:
            words.pop(0)
        if words and words[0] == tool:
            return True
    return False


def is_guard(line, guards):
    """True when a test line names a guard and negates nothing."""
    return '!' not in line and any(g in line for g in guards)


def unguarded(body, tool, guards):
    """Lines that run `tool` outside an if or elif branch whose test names a guard."""
    found, stack = [], []
    for num, raw in enumerate(body.replace('\\\n', ' ').splitlines(), 1):
        line = raw.strip()
        words = line.split()
        if not words:
            continue
        outer = stack[:-1] if words[0] == 'elif' else stack
        if runs(line, tool) and not any(outer):
            found.append(num)
        if words[0] == 'if':
            stack.append(is_guard(line, guards))
        elif words[0] == 'elif' and stack:
            stack[-1] = is_guard(line, guards)
        elif words[0] == 'else' and stack:
            stack[-1] = False
        elif words[0] == 'fi' and stack:
            stack.pop()
    return found


def parts(text):
    """The non-blank lines of each `## <part>` of a probe's output."""
    found, name = {}, None
    for line in text.splitlines():
        if line.startswith('## '):
            name = line[3:]
            found.setdefault(name, [])
        elif name is not None and line.strip():
            found[name].append(line)
    return found


def run_body(probe, path, exclude=None):
    """Runs a probe as the bootstrap would, homes excluded; returns (rc, stdout text)."""
    proc = subprocess.run(['dash', '-c', stream.probe_script(probe, exclude or EXCLUDE)],
                          env={'PATH': path, 'LANG': 'C'}, cwd='/', capture_output=True,
                          timeout=60, check=False)
    return proc.returncode, proc.stdout.decode(errors='replace')


@pytest.fixture(name='shipped', scope='module')
def fixture_shipped():
    return probes.load_probes([SHIPPED])


@pytest.fixture(name='allowed', scope='module')
def fixture_allowed():
    return probes.read_allowed(probes.DEFAULT_ALLOWED)


def test_every_shipped_probe_loads(shipped):
    files = probes.probe_files(SHIPPED)
    assert files
    assert len(shipped) == len(files)


def test_every_shipped_probe_passes_the_lint(shipped, allowed):
    for item in shipped:
        assert probelint.lint(item, allowed) == [], item.id


@pytest.mark.parametrize('shell', [['dash', '-n'], ['bash', '--posix', '-n']])
def test_every_body_passes_dash_and_bash_syntax_check(shipped, shell):
    assert shutil.which(shell[0]), f'{shell[0]} is needed for this test'
    for item in shipped:
        # -n reads the body and runs nothing.
        proc = subprocess.run(shell, input=item.body.encode(), capture_output=True,
                              timeout=30, check=False)
        assert proc.returncode == 0, (item.id, proc.stderr.decode(errors='replace'))


def test_base_pack_is_complete(shipped):
    got = {p.id: (p.scope, p.root, p.mask) for p in shipped if p.id.startswith('base.')}
    assert got == BASE
    assert all(p.cost == 'light' for p in shipped if p.id in BASE)


def test_storage_docker_and_svc_packs_are_complete(shipped):
    packs = ('storage.', 'docker.', 'svc.')
    got = {p.id: (p.scope, p.root, p.mask, tuple(p.needs)) for p in shipped
           if p.id.startswith(packs)}
    assert got == SERVICES
    assert all(p.cost == 'light' for p in shipped if p.id in SERVICES)
    assert next(p for p in shipped if p.id == 'docker.layers').timeout == 30


def test_no_probe_runs_docker_info(shipped):
    # docker info runs every CLI plugin binary to read its metadata: unreviewed code.
    for item in shipped:
        for line in item.body.replace('\\\n', ' ').splitlines():
            for seg in re.split(r'\|\||&&|[|;]', line):
                words = seg.split()
                while words and words[0] in LEADING:
                    words.pop(0)
                if words[:1] == ['docker']:
                    rest = [w for w in words[1:] if not w.startswith('-')]
                    assert rest[:1] != ['info'] and rest[:2] != ['system', 'info'], item.id


def test_docker_info_check_finds_a_call():
    body = 'if true; then docker --debug system info 2>&1; fi\n'
    probe = probes.Probe(id='t.x', about='x', scope='host', root='no', cost='light',
                         timeout=10, mask='full', needs=(), limit=256, sidecar=None,
                         body=body, path=HERE / 'x.sh')
    with pytest.raises(AssertionError):
        test_no_probe_runs_docker_info([probe])


def fake_docker(tmp_path, inspect):
    """A `docker` that lists two containers and networks, prints `inspect` for any inspect
    call and logs its arguments to `args.txt`."""
    fake = tmp_path / 'bin'
    fake.mkdir()
    out = tmp_path / 'inspect.txt'
    out.write_text(inspect, encoding='utf-8')
    tool = fake / 'docker'
    tool.write_text(f'#!/bin/sh\necho "$*" >> {tmp_path}/args.txt\ncase "$1 $2" in\n'
                    '    ps*|"network ls") echo c1; echo c2 ;;\n'
                    f'    inspect*|"network inspect") cat {out} ;;\nesac\n', encoding='utf-8')
    tool.chmod(0o755)
    return f'{fake}:/usr/sbin:/usr/bin:/sbin:/bin'


ENV_VALUES = ('PLANTED_env1', 'PLANTED_env2 with spaces', 'PLANTED_env3]', 'PLANTED_env4',
              'PLANTED_env5"', 'PLANTED_env6\\')
ARG_VALUES = ('PLANTED_arg1', 'PLANTED_cmd1', 'PLANTED_ent1', 'PLANTED_hc1')
# What `docker inspect --format '{{json .}}'` prints: one compact object per container.
INSPECT = [
    {'Id': 'c1', 'Path': 'redis-server', 'Name': '/web',
     'Args': ['--requirepass', 'PLANTED_arg1', '--port', '6379'],
     'Config': {'Hostname': 'web', 'Env': ['DB_PASSWORD=PLANTED_env1',
                                           'NOTE=PLANTED_env2 with spaces', 'ODD=PLANTED_env3]',
                                           'Q=a"PLANTED_env5"', 'B=PLANTED_env6\\'],
                'Cmd': ['--password', 'PLANTED_cmd1'],
                'Entrypoint': ['app', '--token=PLANTED_ent1'],
                'Healthcheck': {'Test': ['CMD', 'check', '--api-key', 'PLANTED_hc1']}}},
    {'Id': 'c2', 'Config': {'Env': ['X=PLANTED_env4'], 'Cmd': None}},
    {'Id': 'c3', 'Config': {'Env': None}},
]


def test_docker_inspect_drops_env(shipped, tmp_path):
    lines = ''.join(json.dumps(c, separators=(',', ':')) + '\n' for c in INSPECT)
    probe = next(p for p in shipped if p.id == 'docker.inspect')
    code, out = run_body(probe, fake_docker(tmp_path, lines))
    assert code == 0
    assert all(v not in out for v in ENV_VALUES)
    got = [json.loads(line) for line in out.splitlines()]
    assert [c['Config']['Env'] for c in got] == [None, None, None]
    assert got[0]['Args'] == INSPECT[0]['Args'] and got[0]['Config']['Hostname'] == 'web'
    assert '{{json .}}' in (tmp_path / 'args.txt').read_text()
    # The arrays stay on one line: the mask hides each value after a credential flag,
    # and the second check would see one the mask missed.
    assert all(v in out for v in ARG_VALUES)
    masked = mask.run_mask(out, salt='test-salt', mode='named')
    assert 'PLANTED' not in masked and '"--port","6379"' in masked
    assert 'argument' in {rule for rule, _ in scan.pattern_hits(out.encode())}


def test_docker_inspect_drops_a_line_whose_env_it_cannot_remove(shipped, tmp_path):
    odd = '{"Id":"c1","Config":{"Env": ["X=PLANTED_env1"]}}\n[\n    "Env": [\n'
    probe = next(p for p in shipped if p.id == 'docker.inspect')
    code, out = run_body(probe, fake_docker(tmp_path, odd))
    assert code == 0 and 'PLANTED' not in out and '"Env"' not in out


def test_docker_networks_print_one_line_per_network(shipped, tmp_path):
    probe = next(p for p in shipped if p.id == 'docker.networks')
    code, _ = run_body(probe, fake_docker(tmp_path, '{"Name":"n1"}\n'))
    calls = (tmp_path / 'args.txt').read_text().splitlines()
    assert code == 0
    assert all('{{json .}}' in c for c in calls if c.startswith('network inspect'))
    assert any(c.startswith('network inspect') for c in calls)


def test_json_argument_pairs_are_masked_in_named_mode():
    pairs = ['["--requirepass","PLANTED_p1"]', '["-p","x","--password","PLANTED_p2"]',
             '["--token=PLANTED_p3"]', '["--api-key", "PLANTED_p4"]',
             '["--password-file","/run/secrets/db"]', '["--secret","--verbose"]']
    got = mask.run_mask('\n'.join(pairs) + '\n', salt='test-salt', mode='named')
    assert 'PLANTED' not in got
    assert '/run/secrets/db' in got and '"--secret","--verbose"' in got


# Fix round 2: short client flags inside docker JSON arrays and single command strings.
CLIENT_FLAGS = [
    '"Test":["CMD","mysql","-u","root","-pPLANTED_c1"]',
    '"Test":["CMD","mysqladmin","ping","-p","PLANTED_c2"]',
    '"Cmd":["redis-cli","-h","cache","-a","PLANTED_c3","ping"]',
    '"Entrypoint":["redis-cli","-aPLANTED_c4"]',
    '"Test":["CMD","mongosh","-u","admin","-p","PLANTED_c5","--eval","1"]',
    '"Test":["CMD-SHELL","mysqladmin ping -u root -pPLANTED_c6 || exit 1"]',
    '"Cmd":["redis-cli -a PLANTED_c7 ping"]',
    '"Cmd":["sh","-c","mongosh -u admin -p PLANTED_c8 --eval 1"]',
    '"Cmd":["redis-server --requirepass PLANTED_c9 --port 6379"]',
]
CLIENT_HARMLESS = ['"Cmd":["redis-cli","-p","6379","ping"]', '"Cmd":["mysql","-P","3306"]',
                   '"Cmd":["mysql","-h","db","--port","3306"]']


def test_short_client_flags_in_docker_arrays_are_masked():
    got = mask.run_mask('\n'.join(CLIENT_FLAGS + CLIENT_HARMLESS) + '\n', salt='test-salt',
                        mode='named').splitlines()
    assert [n for n, line in enumerate(got) if 'PLANTED' in line] == []
    assert got[len(CLIENT_FLAGS):] == CLIENT_HARMLESS
    # The second check backs the mask: each unmasked form is a hit, no harmless one is.
    for line in CLIENT_FLAGS:
        assert scan.pattern_hits(line.encode()), line
    for line in CLIENT_HARMLESS:
        assert scan.pattern_hits(line.encode()) == [], line


def test_json_client_row_reuses_the_shell_client_words():
    rows = {r['id']: r['regex'] for r in mask.read_table(mask.PARAMS, mask.PARAM_COLUMNS)}
    json_row = rows['config-json-client-flag']
    for rid, words in (('flag-mysql-p', 'mysql|mariadb'), ('flag-redis-cli', 'redis-cli'),
                       ('flag-mongo', 'mongo')):
        assert words in rows[rid] and words in json_row, rid


def test_imenv_names_with_spaces_and_bare_entries_are_masked():
    got = mask.run_mask('IMENV web A B=PLANTED_sp1\nIMENV web =PLANTED_sp2\n'
                        'IMENV web PLANTED_sp3\nIMENV web PATH=/usr/bin\n',
                        salt='test-salt', mode='named')
    assert 'PLANTED' not in got and '/usr/bin' not in got
    assert 'IMENV web A B=SECRET:' in got and 'IMENV web PATH=SECRET:' in got


def test_rabbitmq_runs_the_db_sidecar_and_never_rabbitmqctl(shipped, tmp_path):
    probe = next(p for p in shipped if p.id == 'svc.rabbitmq')
    assert probe.sidecar == SHIPPED / 'svc' / 'db.pl'
    assert 'rabbitmqctl' not in re.sub(r'(?m)^#.*$', '', probe.body)
    # A made-up root where only AMQP listens: the sidecar runs in query mode from fd 3.
    net = tmp_path / 'proc' / 'net'
    net.mkdir(parents=True)
    (net / 'tcp').write_text('  sl  local_address rem_address   st\n'
                             '   0: 0100007F:1628 00000000:0000 0A 0 0 0 0 0 1 1 0\n',
                             encoding='utf-8')
    with open(probe.sidecar, 'rb') as sidecar:
        proc = subprocess.run(['dash', '-c', stream.probe_script(probe, EXCLUDE)],
                              env={'PATH': '/usr/bin:/bin', 'IM_DB_ROOT': str(tmp_path)},
                              stdin=sidecar, cwd='/', capture_output=True, timeout=60,
                              check=False)
    assert proc.returncode == 0, proc.stderr.decode()
    assert proc.stdout.decode() == ('## endpoints\n## sources\n## notes\n'
                                    '## rabbitmq not queried: management API absent\n')


def test_docker_env_lines_are_always_masked(shipped, tmp_path):
    def run(text):
        return mask.run_mask(text, salt='test-salt', mode='named')

    assert '/usr/bin' not in run('IMENV c PATH=/usr/bin\n')
    assert 'h.example' not in run('IMENV c DB=postgres://u:pw@h.example/db\n')
    one, two = run('IMENV a X=v1\nIMENV b Y=v1\n').splitlines()
    assert one.split('=', 1)[1] == two.split('=', 1)[1]
    assert one.startswith('IMENV a X=SECRET:')
    # The probe prints each variable on one line, its name visible, a newline kept escaped.
    probe = next(p for p in shipped if p.id == 'docker.env')
    printed = 'IMENV /web "PATH=/usr/bin"\nIMENV /web "MULTI=PLANTED_a\\nPLANTED_b"\n'
    code, out = run_body(probe, fake_docker(tmp_path, printed))
    assert code == 0
    assert out.splitlines() == ['IMENV web PATH=/usr/bin', 'IMENV web MULTI=PLANTED_a\\nPLANTED_b']
    masked = run(out)
    assert 'IMENV web PATH=SECRET:' in masked and 'IMENV web MULTI=SECRET:' in masked
    assert 'PLANTED' not in masked and '/usr/bin' not in masked


def test_docker_ps_label_secrets_are_masked():
    # docker ps joins the labels into one "k=v,k=v" string; a key can hold dots.
    line = ('{"ID":"c1","Labels":"app=web,k3d.cluster.token=PLANTED_lbl1,tier=db",'
            '"Names":"web"}\n')
    got = mask.run_mask(line, salt='test-salt', mode='named')
    assert 'PLANTED' not in got and 'app=web' in got and 'tier=db' in got
    assert scan.pattern_hits(got.encode()) == []


@pytest.mark.parametrize('mode', ['full', 'named'])
def test_service_configs_come_out_clean(mode):
    files = sorted(CONFIGS.iterdir())
    assert sorted(p.name for p in files) == sorted(KEEP)
    for path in files:
        text = path.read_text(encoding='utf-8')
        assert len(set(re.findall(r'PLANTED_\w+', text))) >= 2, path.name
        got = mask.run_mask(text, salt='test-salt', mode=mode)
        leaks = [n for n, line in enumerate(got.splitlines(), 1) if 'PLANTED' in line]
        assert leaks == [], (path.name, leaks)
        assert KEEP[path.name] in [line.strip() for line in got.splitlines()], path.name


def test_no_target_specific_text():
    files = [p for p in SHIPPED.rglob('*') if p.is_file()]
    hits = [f'{p.relative_to(SHIPPED)}:{num}' for p in files
            for num, line in enumerate(p.read_text(encoding='utf-8').splitlines(), 1)
            if TARGET_TEXT.search(line)]
    assert hits == []


def test_tree_walkers_honour_exclusions(shipped):
    for item in shipped:
        body = item.body
        if 'find /' in body or '/home' in body or '/root' in body:
            assert 'IM_PRUNE' in body or 'im_skip' in body, item.id
        for line in body.replace('\\\n', ' ').splitlines():
            if re.search(r'(^|[|;(]\s*|\s)find /', line):
                assert '$IM_PRUNE' in line, (item.id, line)


def test_no_kernel_module_autoload(shipped):
    for item in shipped:
        for tool, guards in AUTOLOAD.items():
            assert unguarded(item.body, tool, guards) == [], (item.id, tool)
    firewall = next(p for p in shipped if p.id == 'base.firewall').body
    for guard in ('/proc/net/ip_tables_names', '/proc/net/ip6_tables_names',
                  '/sys/module/nf_tables'):
        assert guard in firewall
    assert 'not loaded' in firewall


def test_unguarded_finds_a_bare_call():
    guard = ('/sys/module/nf_tables',)
    assert unguarded('iptables -S\n', 'iptables', guard) == [1]
    assert unguarded('true || iptables -S\n', 'iptables', guard) == [1]
    body = 'if [ -d /sys/module/nf_tables ]; then\n    nft list ruleset\nelse\n    nft x\nfi\n'
    assert unguarded(body, 'nft', guard) == [4]
    body = 'if [ ! -d /sys/module/nf_tables ]; then\n    nft list ruleset\nfi\n'
    assert unguarded(body, 'nft', guard) == [2]


def test_no_directory_lookups(shipped):
    for item in shipped:
        lines = item.body.replace('\\\n', ' ').splitlines()
        for tool in LOOKUPS:
            assert not [n for n, line in enumerate(lines, 1) if runs(line, tool)], (item.id, tool)
        assert not [line for line in lines if runs(line, 'hostname') and ' -f' in line]


def test_feeding_finds_start_with_paths_then_prune_then_xdev(shipped):
    for item in shipped:
        for line in item.body.replace('\\\n', ' ').splitlines():
            for seg in line.split('|'):
                words = seg.split()
                if 'find' not in words or '-print0' not in words:
                    continue
                words = words[words.index('find') + 1:]
                at = words.index('$IM_PRUNE')
                assert at and all(w.startswith(('/', '"/')) for w in words[:at]), (item.id, seg)
                assert '-xdev' in words[at:], (item.id, seg)


@pytest.mark.skipif(BUSYBOX is None, reason='needs busybox')
@pytest.mark.parametrize('probe_id', BUSYBOX_PROBES)
def test_busybox_tools_never_give_a_silent_empty_part(shipped, tmp_path, probe_id):
    fake = tmp_path / 'bin'
    fake.mkdir()
    for tool in ('find', 'ps', 'stat', 'ls', 'xargs', 'df'):
        (fake / tool).symlink_to(BUSYBOX)
    probe = next(p for p in shipped if p.id == probe_id)
    system = '/usr/sbin:/usr/bin:/sbin:/bin'
    _, gnu = run_body(probe, system)
    code, busy = run_body(probe, f'{fake}:{system}')
    assert code == 0, probe_id
    got, full = parts(busy), parts(gnu)
    for name, lines in got.items():  # a part only the fallback prints must hold lines
        if name not in full and ' unsupported: ' not in name:
            assert lines, (probe_id, name)
    for name, lines in full.items():
        if not lines:
            continue
        if name in got:
            assert got[name], (probe_id, name)
        else:
            assert any(k.startswith(name + ' unsupported: ') for k in got), (probe_id, name)


def test_log_readers_are_bounded(shipped, allowed):
    for item in shipped:
        found = probelint.check(item.body, allowed, cost=item.cost, limit=item.limit,
                                sidecar=item.sidecar is not None, whole=item.whole)
        assert [m for _, m in found if 'log read' in m] == [], item.id
    # The rule must see the log probes as log reads: a larger limit is refused.
    flagged = {item.id for item in shipped
               if any('a log read needs limit' in m for _, m in probelint.check(
                   item.body, allowed, cost='light', limit=4 * probelint.LOG_LIMIT,
                   sidecar=item.sidecar is not None))}
    assert LOG_PROBES <= flagged


def test_weblogs_zcat_pipelines_discard_their_stderr(shipped):
    # `head -n 1` closing the pipe makes xargs report SIGPIPE on stderr, which the stream keeps.
    body = next(p for p in shipped if p.id == 'svc.weblogs').body
    zcats = re.findall(r'xargs -0 -r zcat -f --[^|]*\|', body)
    assert len(zcats) == 2
    assert all('2>/dev/null' in z for z in zcats), zcats


def test_rsyncd_config_has_room_for_a_long_module_list(shipped):
    assert next(p for p in shipped if p.id == 'svc.rsyncd').limit == 1024


def test_only_the_history_probes_print_whole_files(shipped):
    got = {p.id: (p.limit, p.mask) for p in shipped if p.whole}
    assert got == {i: (WHOLE_LIMIT, 'full') for i in WHOLE}


def test_histories_print_every_line_and_skip_excluded_homes(shipped, tmp_path):
    probe = next(p for p in shipped if p.id == 'base.histories')
    item = edited(probe, {'/root /home': f'{tmp_path}/root {tmp_path}/home'})
    for user in ('ann', 'um9'):
        (tmp_path / 'home' / user).mkdir(parents=True)
    (tmp_path / 'root').mkdir()
    lines = ([f'ls /srv/{n}' for n in range(500)] + PLANTED.read_text().splitlines()
             + ['echo done'] * 3)
    (tmp_path / 'home' / 'ann' / '.bash_history').write_text('\n'.join(lines) + '\n')
    (tmp_path / 'root' / '.zsh_history').write_text(': 1700000000:0;ls /opt\n')
    (tmp_path / 'home' / 'um9' / '.bash_history').write_text('ls /excluded-marker\n')
    code, out = run_body(item, '/usr/bin:/bin', [f'{tmp_path}/home/um9'])
    assert code == 0
    got = parts(out)
    name = f'{tmp_path}/home/ann/.bash_history'
    assert got[f'file {name}'] == lines  # every line, bare: the mask sees each command
    assert got[f'file {tmp_path}/root/.zsh_history'] == [': 1700000000:0;ls /opt']
    top = got['top commands']
    assert top[:2] == ['count 4', 'echo done'] and len(top) == 80
    assert 'excluded-marker' not in out and 'um9' not in out
    masked = mask.run_mask(out, salt='test-salt', mode='full')
    assert 'Planted' not in masked  # every made-up value is masked
    assert scan.pattern_hits(masked.encode()) == []
    kept = parts(masked)[f'file {name}']
    assert len(kept) == len(lines)
    for line in ('passwd', 'gcc -pthread -o app app.c', 'git log --oneline', 'echo done'):
        assert line in kept, line


def test_zsh_history_never_prints_a_bare_file_header(shipped, tmp_path):
    probe = next(p for p in shipped if p.id == 'base.histories')
    item = edited(probe, {'/root /home': f'{tmp_path}/root {tmp_path}/home'})
    (tmp_path / 'home').mkdir()
    (tmp_path / 'root').mkdir()
    lines = [': 1700000000:0;ls /opt', ': 1700000001:0;## file /x', ': 1700000002:0;# note']
    (tmp_path / 'root' / '.zsh_history').write_text('\n'.join(lines) + '\n')
    code, out = run_body(item, '/usr/bin:/bin')
    assert code == 0
    assert '## file /x' not in out.splitlines()
    got = parts(out)
    assert got['top commands'] == ['count 1', 'ls /opt']
    assert got[f'file {tmp_path}/root/.zsh_history'] == lines  # prefixes kept per file


def apt_history(tmp_path):
    """An apt log folder with 14 rotations, plain and compressed; returns (folder, files)."""
    folder = tmp_path / 'apt'
    folder.mkdir()
    names = [f'history.log.{n}.gz' for n in range(13, 1, -1)] + ['history.log.1',
                                                                  'history.log']
    for num, name in enumerate(names):
        text = ''.join(f'Start-Date: {num} {k}\nError: {num} {k}\n\n' for k in range(300))
        data = text.encode()
        (folder / name).write_bytes(gzip.compress(data) if name.endswith('.gz') else data)
    return folder, names


@pytest.mark.parametrize('busy', [False, True])
def test_pkg_history_prints_every_rotation_in_full_oldest_first(shipped, tmp_path, busy):
    if busy and BUSYBOX is None:
        pytest.skip('needs busybox')
    probe = next(p for p in shipped if p.id == 'base.pkg_history')
    folder, names = apt_history(tmp_path)
    item = edited(probe, {'/var/log/apt': str(folder)})
    path = '/usr/bin:/bin'
    if busy:
        fake = tmp_path / 'busy'
        fake.mkdir()
        for tool in ('zcat', 'find', 'xargs'):
            (fake / tool).symlink_to(BUSYBOX)
        path = f'{fake}:{path}'
    code, out = run_body(item, path)
    assert code == 0
    got = parts(out)
    assert list(got) == [f'file {folder}/{name}' for name in names]
    for num, name in enumerate(names):
        want = [f'{kind}: {num} {k}' for k in range(300) for kind in ('Start-Date', 'Error')]
        assert got[f'file {folder}/{name}'] == want, name


def test_sessions_read_every_wtmp_file_in_full(shipped, tmp_path):
    probe = next(p for p in shipped if p.id == 'base.sessions')
    logs, fake = tmp_path / 'log', tmp_path / 'bin'
    logs.mkdir()
    fake.mkdir()
    for name in ('wtmp', 'wtmp.1', 'wtmp.2.gz', 'btmp'):
        (logs / name).write_bytes(b'')
    for tool, text in (('last', 'echo "last $*"'), ('who', 'echo "who $*"')):
        (fake / tool).write_text(f'#!/bin/sh\n{text}\n')
        (fake / tool).chmod(0o755)
    item = edited(probe, {'/var/log': str(logs)})
    code, out = run_body(item, f'{fake}:/usr/bin:/bin')
    assert code == 0
    got = parts(out)
    assert list(got) == ['files', 'last', 'who']
    assert sorted(line.split()[-1] for line in got['files']) == [
        f'{logs}/{name}' for name in ('wtmp', 'wtmp.1', 'wtmp.2.gz')]
    assert got['last'] == [f'last -F -w -i -f {logs}/wtmp.1', f'last -F -w -i -f {logs}/wtmp']
    assert got['who'] == ['who -u']


def test_deep_pack_is_complete(shipped):
    got = {p.id: (p.scope, p.root, p.timeout, p.limit, p.mask) for p in shipped
           if p.id.startswith('deep.')}
    assert got == DEEP
    filelist = next(p for p in shipped if p.id == 'deep.filelist')
    assert filelist.sidecar == FILELIST


def test_deep_probes_are_heavy(shipped):
    deep = [p for p in shipped if p.id.startswith('deep.')]
    assert deep and all(p.cost == 'heavy' for p in deep)


def file_tree(root):
    """Builds a small tree: a kept folder, a pruned one, a look-alike sibling and a link."""
    for rel in ('keep/a.txt', 'keep/sub/b.txt', 'skip/c.txt', 'skip/deep/d.txt',
                'skipper/e.txt', 'odd\tname.txt'):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rel, encoding='utf-8')
    (root / 'keep' / 'link').symlink_to('../skip')


def filelist_rows(script, root, *extra, names=False):
    """Runs a filelist.pl on `root`; returns its rows, the access time column blanked.

    Each walk reads the folders, which can move their access times. `names`: the script
    prints user and group name columns (the original); they are dropped.
    """
    cmd = ['perl', str(script), str(root), 'ext2,ext3,ext4,xfs,btrfs,tmpfs', *extra]
    proc = subprocess.run(cmd, capture_output=True, timeout=60, check=False)
    assert proc.returncode == 0, proc.stderr.decode(errors='replace')
    rows = [row.split('\t') for row in proc.stdout.decode().splitlines()]
    if names:
        rows = [r[:4] + r[5:6] + r[7:] if len(r) == 16 else r for r in rows]
    return ['\t'.join(r[:11] + [''] + r[12:]) if len(r) == 14 else '\t'.join(r)
            for r in rows]


def filelist_paths(rows):
    """The path column of the file rows (header and END line left out)."""
    return [row.split('\t')[12] for row in rows[1:-1]]


def test_filelist_skips_a_path_gone_before_its_statx(tmp_path):
    # A warning on stderr landed inside a row of the merged stream (seen in a deep run).
    cmd = ['perl', str(FILELIST), str(tmp_path / 'gone'), 'ext2,ext3,ext4,xfs,btrfs,tmpfs']
    proc = subprocess.run(cmd, capture_output=True, timeout=60, check=False)
    assert proc.returncode == 0 and proc.stderr == b''
    assert proc.stdout.decode().splitlines()[-1] == '# END entries=0 errors=0'


def test_filelist_prunes_excluded_paths(tmp_path):
    file_tree(tmp_path)
    skip = tmp_path / 'skip'
    rows = filelist_rows(FILELIST, tmp_path, f'/nowhere\n{skip}/\n')
    paths = filelist_paths(rows)
    assert not [p for p in paths if p == str(skip) or p.startswith(f'{skip}/')]
    assert f'{tmp_path}/skipper/e.txt' in paths and f'{tmp_path}/keep/sub/b.txt' in paths
    # The link is listed, never followed into the pruned folder.
    assert f'{tmp_path}/keep/link' in paths
    assert rows[-1] == f'# END entries={len(paths)} errors=0'


def test_filelist_prunes_container_roots_and_the_docker_data_root(shipped, tmp_path):
    tree = tmp_path / 'tree'
    for rel in ('var/lib/docker/overlay2/x', 'var/lib/containerd/y', 'data/docker/z',
                'var/lib/dockerfile/kept'):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(rel, encoding='utf-8')
    config = tmp_path / 'daemon.json'
    config.write_text(json.dumps({'data-root': f'{tree}/data/docker/'}), encoding='utf-8')
    rows = filelist_rows(FILELIST, tree, '', str(config), f'{tree}/var/lib/docker',
                         f'{tree}/var/lib/containerd')
    paths = filelist_paths(rows)
    assert f'{tree}/var/lib/dockerfile/kept' in paths and f'{tree}/data' in paths
    assert not [p for p in paths if '/docker/' in p or p.endswith(('/docker', '/containerd'))
                or '/containerd/' in p]
    # Owners are numeric: uid and gid columns only, no names.
    assert rows[0].split('\t')[3:5] == ['uid', 'gid'] and len(rows[0].split('\t')) == 14
    # The body passes the same roots, and says what it pruned.
    body = next(p for p in shipped if p.id == 'deep.filelist').body
    roots = '/etc/docker/daemon.json /var/lib/docker /var/lib/containerd /var/lib/containers'
    assert body.count(roots) == 2 and '## pruned' in body


def odd_daemon_json(path, kind, data_root):
    """Makes `path` a daemon.json of one kind: good, devzero, fifo, big or link."""
    text = json.dumps({'data-root': data_root})
    if kind == 'devzero':
        path.symlink_to('/dev/zero')
    elif kind == 'fifo':
        os.mkfifo(path)
    elif kind == 'link':
        (path.parent / 'real.json').write_text(text, encoding='utf-8')
        path.symlink_to('real.json')
    else:
        path.write_text(text + (' ' * 70000 if kind == 'big' else ''), encoding='utf-8')


@pytest.mark.parametrize('kind', ['good', 'devzero', 'fifo', 'big', 'link'])
def test_filelist_reads_daemon_json_only_as_a_small_regular_file(tmp_path, kind):
    tree = tmp_path / 'tree'
    (tree / 'data' / 'docker').mkdir(parents=True)
    (tree / 'data' / 'docker' / 'z').write_text('z', encoding='utf-8')
    config = tmp_path / 'conf' / 'daemon.json'
    config.parent.mkdir()
    odd_daemon_json(config, kind, f'{tree}/data/docker')
    start = time.monotonic()
    paths = filelist_paths(filelist_rows(FILELIST, tree, '', str(config)))
    assert time.monotonic() - start < 10
    assert (f'{tree}/data/docker/z' in paths) == (kind != 'good')


DAEMON_GUARD = ('find /etc/docker $IM_PRUNE -xdev -maxdepth 1 -name daemon.json -size -65k '
                '-type f -print0')


@pytest.mark.parametrize('kind', ['good', 'devzero', 'fifo', 'big', 'link', 'absent'])
def test_filelist_body_reads_daemon_json_only_as_a_small_regular_file(shipped, tmp_path,
                                                                      kind):
    conf = tmp_path / 'docker'
    conf.mkdir()
    if kind != 'absent':
        odd_daemon_json(conf / 'daemon.json', kind, '/srv/dockerdata/')
    fake = tmp_path / 'bin'
    fake.mkdir()
    (fake / 'perl').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    (fake / 'perl').chmod(0o755)
    probe = next(p for p in shipped if p.id == 'deep.filelist')
    item = dataclasses.replace(probe, body=probe.body.replace('/etc/docker', str(conf)))
    start = time.monotonic()
    code, out = run_body(item, f'{fake}:/usr/bin:/bin')
    assert code == 0 and time.monotonic() - start < 10
    pruned = next(line for line in out.splitlines() if line.startswith('## pruned '))
    assert '  ' not in pruned
    want = {'good': 'read', 'absent': 'absent'}.get(kind, 'ignored')
    assert pruned.endswith(f'(daemon.json {want})')
    assert ('/srv/dockerdata ' in pruned) == (kind == 'good')


def test_daemon_json_guard_is_the_same_in_every_reader(shipped):
    readers = {p.id for p in shipped if '/etc/docker/daemon.json' in p.body}
    assert readers == {'deep.filelist', 'deep.du', 'deep.suid', 'docker.version'}
    for item in shipped:
        if item.id in readers:
            assert DAEMON_GUARD in ' '.join(item.body.replace('\\\n', ' ').split()), item.id


@pytest.mark.parametrize('kind', ['good', 'devzero', 'fifo', 'big', 'link', 'absent'])
def test_docker_version_prints_daemon_json_only_as_a_small_regular_file(shipped, tmp_path,
                                                                        kind):
    conf = tmp_path / 'docker'
    conf.mkdir()
    if kind != 'absent':
        odd_daemon_json(conf / 'daemon.json', kind, '/srv/dockerdata')
    fake = tmp_path / 'bin'
    fake.mkdir()
    (fake / 'docker').write_text('#!/bin/sh\necho fake\n', encoding='utf-8')
    (fake / 'docker').chmod(0o755)
    probe = next(p for p in shipped if p.id == 'docker.version')
    item = dataclasses.replace(probe, body=probe.body.replace('/etc/docker', str(conf)))
    start = time.monotonic()
    code, out = run_body(item, f'{fake}:/usr/bin:/bin')
    assert code == 0 and time.monotonic() - start < 10
    got = parts(out)['daemon.json']
    if kind == 'good':
        assert got == [json.dumps({'data-root': '/srv/dockerdata'})]
    else:
        assert got == [{'absent': 'absent'}.get(kind, 'ignored: not a regular file of at '
                                                      'most 64 KB')]


def suid_tree(tree):
    """A tree with one setuid file kept and one in each container storage root."""
    for rel in ('bin/kept', 'var/lib/docker/overlay2/l/diff/su', 'var/lib/containerd/su',
                'var/lib/containers/su', 'data/docker/su'):
        path = tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('x', encoding='utf-8')
        path.chmod(0o4755)
    (tree / 'etc' / 'docker').mkdir(parents=True)
    (tree / 'etc' / 'docker' / 'daemon.json').write_text(
        json.dumps({'data-root': f'{tree}/data/docker/'}), encoding='utf-8')
    (tree / 'mounts').write_text(f'/dev/x {tree} ext4 rw 0 0\n', encoding='utf-8')


def test_suid_prunes_the_container_storage_roots(shipped, tmp_path):
    tree = tmp_path / 'tree'
    suid_tree(tree)
    probe = next(p for p in shipped if p.id == 'deep.suid')
    body = probe.body.replace('/proc/self/mounts', str(tree / 'mounts'))
    for root in ('/var/lib/', '/etc/docker'):
        body = body.replace(root, f'{tree}{root}')
    code, out = run_body(dataclasses.replace(probe, body=body), '/usr/bin:/bin')
    assert code == 0
    rows = parts(out)['setuid and setgid files']
    assert [r for r in rows if r.endswith(f'{tree}/bin/kept')]
    assert not [r for r in rows if '/su' in r.split(' ')[-1]], rows
    pruned = next(line for line in out.splitlines() if line.startswith('## pruned '))
    assert f'{tree}/var/lib/docker {tree}/var/lib/containerd' in pruned
    assert pruned.endswith(f' {tree}/data/docker (daemon.json read)')


def nginx_fixture(tmp_path):
    """Logs, an empty config folder and a fake nginx; returns (bin folder, body edits)."""
    logs = tmp_path / 'log'
    (logs / 'nginx').mkdir(parents=True)
    lines = ACCESS_LOG.read_text(encoding='utf-8').splitlines(keepends=True)
    (logs / 'nginx' / 'access.log').write_text(''.join(lines[15:]), encoding='utf-8')
    with gzip.open(logs / 'nginx' / 'access.log.2.gz', 'wt', encoding='utf-8') as out:
        out.write(''.join(lines[:15]))
    (tmp_path / 'conf').mkdir()
    fake = tmp_path / 'bin'
    fake.mkdir()
    (fake / 'nginx').write_text(
        f'#!/bin/sh\necho "--prefix=/x --http-log-path={logs}/nginx/access.log" >&2\n',
        encoding='utf-8')
    (fake / 'nginx').chmod(0o755)
    return fake, {'/var/log': str(logs), '/etc/nginx': str(tmp_path / 'conf')}


def rsync_fixture(tmp_path):
    """An rsync log with a plain and a gz rotation, and its config; returns body edits."""
    logs = tmp_path / 'log'
    logs.mkdir()
    row = '2026/11/{} 0{}:00:01 [7] sent 1,000 bytes  received 9 bytes  total size 5\n'
    (logs / 'rsyncd.log').write_text(row.format(10, 8) * 2, encoding='utf-8')
    with gzip.open(logs / 'rsyncd.log.1.gz', 'wt', encoding='utf-8') as out:
        out.write(row.format(11, 9) * 3)
    conf = tmp_path / 'rsyncd.conf'
    conf.write_text(f'log file = {logs}/rsyncd.log\n', encoding='utf-8')
    return {'/etc/rsyncd.conf': str(conf), '/etc/rsyncd.d': str(tmp_path / 'none'),
            '/var/log': str(logs)}


def edited(probe, edits):
    """The probe with each path of `edits` replaced in its body."""
    body = probe.body
    for old, new in edits.items():
        body = body.replace(old, new)
    return dataclasses.replace(probe, body=body)


@pytest.mark.skipif(BUSYBOX is None, reason='needs busybox')
@pytest.mark.parametrize('probe_id', ['deep.web_traffic', 'deep.rsync_traffic'])
def test_busybox_logs_are_unsupported_never_miscounted(shipped, tmp_path, probe_id):
    probe = next(p for p in shipped if p.id == probe_id)
    if probe_id == 'deep.web_traffic':
        fake, edits = nginx_fixture(tmp_path)
        want = 'total 30 7150'
    else:
        fake, edits = tmp_path / 'bin', rsync_fixture(tmp_path)
        fake.mkdir()
        want = 'total 5 5000'
    item = edited(probe, edits)
    busy = tmp_path / 'busy'
    busy.mkdir()
    for tool in ('zcat', 'find', 'xargs'):
        (busy / tool).symlink_to(BUSYBOX)
    _, gnu = run_body(item, f'{fake}:/usr/bin:/bin')
    code, out = run_body(item, f'{busy}:{fake}:/usr/bin:/bin')
    assert code == 0 and want in gnu.splitlines()
    log = next(line for line in gnu.splitlines() if line.startswith('## log '))
    assert out.splitlines() == [log + ' unsupported: zcat -f refuses plain text (busybox)']


def busy_path(tmp_path, *extra):
    """A PATH whose zcat, find and xargs are busybox, then `extra` folders, then the system."""
    busy = tmp_path / 'busy'
    busy.mkdir()
    for tool in ('zcat', 'find', 'xargs'):
        (busy / tool).symlink_to(BUSYBOX)
    return ':'.join([str(busy), *map(str, extra), '/usr/bin', '/bin'])


@pytest.mark.skipif(BUSYBOX is None, reason='needs busybox')
def test_weblogs_reads_a_plain_oldest_file_under_busybox(shipped, tmp_path):
    fake, edits = nginx_fixture(tmp_path)
    plain = tmp_path / 'log' / 'nginx' / 'access.log'
    os.utime(plain, (1, 1))  # the plain file is the oldest: its first line is read
    item = edited(next(p for p in shipped if p.id == 'svc.weblogs'), edits)
    _, gnu = run_body(item, f'{fake}:/usr/bin:/bin')
    code, busy = run_body(item, busy_path(tmp_path, fake))
    assert code == 0
    first = [line for line in gnu.splitlines() if line.startswith('first ')]
    assert first and 'unknown' not in first[0]
    assert busy == gnu


def auth_fixture(tmp_path):
    """An auth log with a plain and a gz rotation; returns the body edits."""
    logs = tmp_path / 'log'
    logs.mkdir()
    row = ('Nov 2{} 08:00:0{} web sshd[7]: Accepted publickey for bob from 192.0.2.{} '
           'port 50000 ssh2\n')
    (logs / 'auth.log').write_text(row.format(7, 1, 1) + row.format(7, 2, 2))
    with gzip.open(logs / 'auth.log.2.gz', 'wt') as out:
        out.write(row.format(5, 1, 3))
    return {'/var/log': str(logs)}


@pytest.mark.skipif(BUSYBOX is None, reason='needs busybox')
def test_auth_log_is_unsupported_under_busybox_never_partial(shipped, tmp_path):
    item = edited(next(p for p in shipped if p.id == 'base.auth_log'), auth_fixture(tmp_path))
    _, gnu = run_body(item, '/usr/bin:/bin')
    code, busy = run_body(item, busy_path(tmp_path))
    assert 'lines 3' in gnu.splitlines()
    assert code == 0
    assert busy.splitlines() == ['## unsupported: zcat -f refuses plain text (busybox)']


CUSTOM_LOG = [  # $remote_addr after "$request": the old status key was the address
    '- - [10/Nov/2026:08:00:01 +0000] "GET /a HTTP/1.1" 192.0.2.55 200 100 "-" "x"',
    '- - [10/Nov/2026:08:00:02 +0000] "GET /b HTTP/1.1" 2001:db8::5 200 100 "-" "x"',
    '- - [10/Nov/2026:08:00:03 +0000] "GET /198.51.100.7/c HTTP/1.1" 200 10 "-" "x"',
    '- - [10/Nov/2026:08:00:04 +0000] "GET /2001:db8::9/d HTTP/1.1" 200 10 "-" "x"',
    '203.0.113.9 - - [10/Nov/2026:08:00:05 +0000] "GET /e HTTP/1.1" 200 203.0.113.8 "-"',
]


def test_web_traffic_prints_no_address_under_a_custom_format(shipped):
    probe = next(p for p in shipped if p.id == 'deep.web_traffic')
    proc = subprocess.run(['awk', awk_program(probe.body)],
                          input='\n'.join(CUSTOM_LOG + ['']).encode(),
                          env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'},
                          capture_output=True, timeout=30, check=True)
    out = proc.stdout.decode()
    assert not re.search(r'192\.0\.2|198\.51\.100|203\.0\.113|2001:db8|:', out), out
    rows = out.splitlines()
    # Bytes count only beside a valid status, and only as digits.
    assert 'total 5 20' in rows and 'withheld 0' in rows
    assert sorted(r for r in rows if r.startswith('status ')) == [
        'status 200 3', 'status other 2']
    assert sorted(r.split()[-1] for r in rows if r.startswith('segment ')) == [
        'a', 'b', 'e', 'other']


def test_web_traffic_output_guard_drops_an_address_line(shipped):
    # A key that slips past validation still never reaches the output.
    program = awk_program(next(p for p in shipped if p.id == 'deep.web_traffic').body)
    assert 'function out(' in program
    probe = program + '\nBEGIN {out("status 192.0.2.1 1"); out("seg [2001:db8::1]"); out("ok")}'
    proc = subprocess.run(['awk', probe], input=b'', env={'LC_ALL': 'C', 'PATH': '/usr/bin'},
                          capture_output=True, timeout=30, check=True)
    out = proc.stdout.decode()
    assert 'ok' in out.splitlines() and 'withheld 2' in out.splitlines()
    assert not re.search(r'192\.0\.2|2001:db8', out)


@pytest.mark.skipif(not Path(ORIGINAL_FILELIST).is_file() or not ORIGINAL_FILELIST,
                    reason='set IM_ORIGINAL_FILELIST to the original filelist.pl')
def test_filelist_matches_the_original(tmp_path):
    file_tree(tmp_path)
    ours = filelist_rows(FILELIST, tmp_path)
    assert ours == filelist_rows(Path(ORIGINAL_FILELIST), tmp_path, names=True)
    assert ours == filelist_rows(FILELIST, tmp_path, '', str(tmp_path / 'no-such.json'))


def test_du_walks_each_start_and_sums_two_levels(shipped, tmp_path):
    fake = tmp_path / 'bin'
    fake.mkdir()
    (fake / 'find').write_text(
        '#!/bin/sh\ncase "$*" in *-maxdepth*) exit 0 ;; esac\n'
        r"printf 'd\t4\t\nd\t4\ta\nf\t8\ta/x\nd\t4\ta/b\nf\t16\ta/b/c/y\nf\t2\ttop\n'" '\n',
        encoding='utf-8')
    (fake / 'find').chmod(0o755)
    probe = next(p for p in shipped if p.id == 'deep.du')
    code, out = run_body(probe, f'{fake}:/usr/bin:/bin')
    assert code == 0
    assert parts(out)['start /'] == ['38\t.', '32\ta', '20\ta/b']


def test_du_adds_each_local_mount_as_a_start(shipped, tmp_path):
    tree = tmp_path / 'tree'
    for rel in ('a/x', 'b/y', 'n/z', 'p/q', 't/u'):
        (tree / rel).mkdir(parents=True)
    (tree / 'a' / 'x' / 'f').write_bytes(b'x' * 8192)
    (tree / 'hosts').write_text('x', encoding='utf-8')
    rows = [f'/dev/sda1 {tree} ext4', f'/dev/sdb1 {tree}/a ext4', f'/dev/sdc1 {tree}/b xfs',
            f'/dev/sdb1 {tree}/a ext4', f'192.0.2.7:/srv {tree}/n nfs4', f'proc {tree}/p proc',
            f'tmpfs {tree}/t tmpfs', f'/dev/sdd1 {tree}/sp\\040ace btrfs',
            f'/dev/sda1 {tree}/hosts ext4', '/dev/sde1 /home ext4']
    (tmp_path / 'mounts').write_text(''.join(f'{r} rw 0 0\n' for r in rows), encoding='utf-8')
    probe = edited(next(p for p in shipped if p.id == 'deep.du'), {
        '/proc/self/mounts': str(tmp_path / 'mounts'), 'starts=/\n': f'starts={tree}\n',
        'command -v docker': 'command -v no-such-docker'})
    code, out = run_body(probe, '/usr/bin:/bin')
    assert code == 0
    got = parts(out)
    assert list(got) == [f'start {tree}', 'start /home excluded', f'start {tree}/a',
                         f'start {tree}/b']
    names = {k: sorted(r.split('\t')[1] for r in v) for k, v in got.items()}
    assert names[f'start {tree}/a'] == ['.', 'x'] and names[f'start {tree}/b'] == ['.', 'y']
    assert int(got[f'start {tree}/a'][0].split('\t')[0]) >= 8


def awk_program(body):
    """The one single-quoted program of the awk that a log pipeline feeds."""
    found = re.findall(r"LC_ALL=C awk '([^']*)'", body)
    assert len(found) == 1
    return found[0]


def test_web_traffic_awk_on_a_sample_log(shipped, tmp_path):
    lines = ACCESS_LOG.read_text(encoding='utf-8').splitlines(keepends=True)
    assert len(lines) == 30
    (tmp_path / 'access.log').write_text(''.join(lines[15:]), encoding='utf-8')
    with gzip.open(tmp_path / 'access.log.2.gz', 'wt', encoding='utf-8') as out:
        out.write(''.join(lines[:15]))
    probe = next(p for p in shipped if p.id == 'deep.web_traffic')
    unzip = subprocess.run(['zcat', '-f', 'access.log.2.gz', 'access.log'], cwd=tmp_path,
                           capture_output=True, timeout=30, check=True)
    proc = subprocess.run(['awk', awk_program(probe.body)], input=unzip.stdout,
                          env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'},
                          capture_output=True, timeout=30, check=True)
    out = proc.stdout.decode()
    rows = out.splitlines()
    assert 'total 30 7150' in rows and 'unparsed 0' in rows
    assert sorted(r for r in rows if r.startswith('day ')) == [
        'day 2026-11-10 12 2800 3', 'day 2026-11-11 10 2650 2', 'day 2026-11-12 8 1700 4']
    assert sorted(r for r in rows if r.startswith('hour ')) == [
        'hour 2026-11-10 08 6 1400', 'hour 2026-11-10 09 6 1400',
        'hour 2026-11-11 13 10 2650', 'hour 2026-11-12 23 8 1700']
    assert sorted(r for r in rows if r.startswith('status ')) == [
        'status 200 20', 'status 301 3', 'status 404 5', 'status 500 2']
    segments = [r for r in rows if r.startswith('segment ')]
    # Ties go by name: ".env" sorts before "/", the segment of the bare root path.
    assert segments[:5] == ['segment 01 15 1650 api', 'segment 02 5 5000 static',
                            'segment 03 3 300 index.html', 'segment 04 1 50 .env',
                            'segment 05 1 0 /']
    assert len(segments) == 10
    assert not re.search(r'192\.0\.2|198\.51\.100|203\.0\.113|Mozilla|id=3', out)


# svc.mysql through the db.pl sidecar (#31).

def mysql_bin(tmp_path, perl):
    """A PATH folder: a refusing `mysql`, `head`, and with `perl` a fake printing its args."""
    fake = tmp_path / 'bin'
    fake.mkdir()
    tools = {'mysql': 'echo "ERROR 1045 (28000): Access denied" >&2\nexit 1\n'}
    if perl:
        tools['perl'] = 'echo "## perl"\nfor a in "$@"; do echo "arg $a"; done\n'
    for name, body in tools.items():
        (fake / name).write_text(f'#!/bin/sh\n{body}', encoding='utf-8')
        (fake / name).chmod(0o755)
    for tool in ('dash', 'head'):
        (fake / tool).symlink_to(shutil.which(tool))
    return str(fake)


def test_mysql_runs_the_sidecar_with_its_query_names(shipped, tmp_path):
    probe = next(p for p in shipped if p.id == 'svc.mysql')
    assert probe.sidecar == SHIPPED / 'svc' / 'db.pl'
    code, out = run_body(probe, mysql_bin(tmp_path, perl=True))
    assert code == 0
    got = parts(out)
    assert list(got) == ['credential files', 'perl']
    # The excluded paths come as one argument, one per line; then target.json's files (none).
    assert got['perl'] == ['arg /dev/fd/3', 'arg mysql', f'arg {EXCLUDE[0]}', *EXCLUDE[1:],
                           'arg ', 'arg query', *[f'arg {n}' for n in (
                               'sizes', 'engines', 'largest', 'no_pk', 'myisam', 'status',
                               'variables', 'digests', 'accounts', 'replica')]]


FAKE_DOCKER = """case $1 in
    ps) echo "ps $*"; echo c0ffee1 ;;
    inspect) echo "args $*"
        echo '{"com.docker.compose.service": "db"} {"n": {"IPAddress": "172.18.0.5"}}' ;;
esac
"""


@pytest.mark.parametrize('pid,engine', [('svc.mysql', 'mysql'), ('svc.postgres', 'postgres'),
                                        ('svc.redis', 'redis'), ('svc.rabbitmq', 'rabbitmq')])
def test_db_probes_pipe_compose_labels_and_pass_the_files(shipped, tmp_path, pid, engine):
    probe = next(p for p in shipped if p.id == pid)
    path = mysql_bin(tmp_path, perl=True)
    (Path(path) / 'perl').write_text('#!/bin/sh\necho "## perl"\nfor a in "$@"; do echo "arg $a"; '
                                     'done\nwhile read -r l; do echo "in $l"; done\n',
                                     encoding='utf-8')
    (Path(path) / 'docker').write_text(f'#!/bin/sh\n{FAKE_DOCKER}', encoding='utf-8')
    (Path(path) / 'docker').chmod(0o755)
    code, out = run_body(probe, path)
    assert code == 0
    got = parts(out)['perl']
    assert got[:3] == ['arg /dev/fd/3', f'arg {engine}', f'arg {EXCLUDE[0]}']
    assert got[2 + len(EXCLUDE)] == 'arg ' and got[3 + len(EXCLUDE)] == 'arg query'
    # Running containers only (`ps -q`, no -a: the bootstrap streams no other), then their
    # labels on stdin. The fake ps echoes its own arguments among the ids.
    assert [line for line in got if line.startswith('in ')] == [
        'in args inspect --type container --format {{json .Config.Labels}} '
        '{{json .NetworkSettings.Networks}} -- ps ps -q --no-trunc c0ffee1',
        'in {"com.docker.compose.service": "db"} {"n": {"IPAddress": "172.18.0.5"}}']


def test_mysql_without_perl_runs_the_passwordless_queries(shipped, tmp_path):
    probe = next(p for p in shipped if p.id == 'svc.mysql')
    code, out = run_body(probe, mysql_bin(tmp_path, perl=False))
    assert code == 0
    assert list(parts(out)) == ['credential files', 'mysql not queried: no perl',
                                'mysql credentials needed']
