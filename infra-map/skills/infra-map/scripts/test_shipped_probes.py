"""Tests for the shipped probes: every pack under `probes/`, and the base pack in detail."""
import re
import shutil
import subprocess

import pytest

import probelint
import probes

HERE = probes.Path(__file__).parent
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


def unguarded(body, tool, guards):
    """Lines that run `tool` outside an if or elif branch whose test names a guard."""
    found, stack = [], []
    for num, raw in enumerate(body.replace('\\\n', ' ').splitlines(), 1):
        line = raw.strip()
        words = line.split()
        if not words:
            continue
        if words[0] == 'if':
            stack.append(any(g in line for g in guards))
        elif words[0] == 'elif' and stack:
            stack[-1] = any(g in line for g in guards)
        elif words[0] == 'else' and stack:
            stack[-1] = False
        elif words[0] == 'fi' and stack:
            stack.pop()
        elif words[0] == tool and not any(stack):
            found.append(num)
    return found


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
    assert unguarded('iptables -S\n', 'iptables', ('/sys/module/nf_tables',)) == [1]
    body = 'if [ -d /sys/module/nf_tables ]; then\n    nft list ruleset\nelse\n    nft x\nfi\n'
    assert unguarded(body, 'nft', ('/sys/module/nf_tables',)) == [4]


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
