"""Tests for the shipped probes: every pack under `probes/`, and the base pack in detail."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import probelint
import probes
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
LOG_PROBES = {'base.pkg_history', 'base.auth_log'}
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


def run_body(probe, path):
    """Runs a probe as the bootstrap would, homes excluded; returns (rc, stdout text)."""
    proc = subprocess.run(['dash', '-c', stream.probe_script(probe, EXCLUDE)],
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
                                sidecar=item.sidecar is not None)
        assert [m for _, m in found if 'log read' in m] == [], item.id
    # The rule must see the log probes as log reads: a larger limit is refused.
    flagged = {item.id for item in shipped
               if any('a log read needs limit' in m for _, m in probelint.check(
                   item.body, allowed, cost='light', limit=4 * probelint.LOG_LIMIT,
                   sidecar=item.sidecar is not None))}
    assert LOG_PROBES <= flagged
