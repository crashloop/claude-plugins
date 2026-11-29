"""Parse budget benchmark: `parse_run` on a synthetic quick run, and `deep.filelist` rows/s.

Usage: python3 -I bench_facts.py [--filelist RUN_DIR]
Without arguments it times both on made-up data and exits 1 when a bound is missed. With
`--filelist` it times the `deep.filelist` parser alone on each section of a real run and
prints only row counts and rates, never a value.
"""
import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))  # python3 -I drops the script folder

import bundle  # noqa: E402
import facts  # noqa: E402
import parsers  # noqa: E402

PARSE_BUDGET_S = 2.0  # the spec allows 10 s for parse plus build; plan 3b's build needs room
# 70% of 1,663,381 rows/s, the rate of the first production deep run (2,054,911 rows,
# 2026-11-28): 30% headroom for a loaded machine, at the cost of missing a smaller regression.
FILELIST_MIN_ROWS_S = 1_160_000
FILELIST_ROWS = 200_000
CONTAINERS = ('app1', 'app2')
PACKAGES = 2000
HISTORY_LINES = 20_000
INSPECT_BYTES = 60_000
RSYNCD_BYTES = 280_000


def _packages():
    rows = [f'lib{i:04d}-tool:amd64\t1.{i}-1+deb12u1\tsrc{i // 3:04d}\t1.{i}-1\tii'
            for i in range(PACKAGES)]
    return '## dpkg\n' + '\n'.join(rows) + '\n'


def _inspect(fixture_line):
    """One inspect JSON line per container, labels padding the lines to INSPECT_BYTES."""
    lines = []
    for n, name in enumerate(CONTAINERS):
        obj = json.loads(fixture_line)
        obj['Name'] = f'/{name}'
        obj['Id'] = f'{n:x}' * 64
        labels, size = {}, len(fixture_line)
        while size < INSPECT_BYTES // len(CONTAINERS):
            key = f'org.example.label.{len(labels):05d}'
            labels[key] = 'x' * 40
            size += len(key) + 46
        obj.setdefault('Config', {})['Labels'] = labels
        lines.append(json.dumps(obj, separators=(',', ':')))
    return '\n'.join(lines) + '\n'


def _histories():
    files = '## files\n0 900000 2026-11-27 09:00:00.000000000 +0100 /root/.bash_history\n'
    body = '\n'.join(f'ls -la /srv/data/folder{i % 500}' for i in range(HISTORY_LINES))
    return files + '## file /root/.bash_history\n' + body + '\n'


def _rsyncd():
    lines, size, n = ['/etc/rsyncd.conf:log file = /var/log/rsyncd.log'], 0, 0
    while size < RSYNCD_BYTES:
        conf = f'/etc/rsyncd.d/m{n:05d}.conf'
        block = [f'{conf}:[m{n:05d}]', f'{conf}:    path = /srv/backup/m{n:05d}',
                 f'{conf}:    read only = yes', f'{conf}:    hosts allow = 192.0.2.0/24']
        lines.extend(block)
        size += sum(len(b) + 1 for b in block)
        n += 1
    return '## config\n' + '\n'.join(lines) + '\n## secrets files\n'


def make_quick_run(tmp):
    """Writes a synthetic quick run under `tmp`: a host and two containers.

    Each target has an identity and 2,000 packages; the host has a 60 KB inspect, 20,000
    history lines and a 280 KB rsyncd config. Data is made up.

    Returns:
        The run folder.
    """
    from conftest import fixture_text, make_run, section  # test helpers; pytest is the runner
    identity = fixture_text('base.identity')
    inspect_line = fixture_text('docker.inspect').split('\n')[0]
    secs = [section('base.identity', identity), section('base.packages', _packages()),
            section('docker.inspect', _inspect(inspect_line)),
            section('base.histories', _histories()), section('svc.rsyncd', _rsyncd())]
    for name in CONTAINERS:
        target = f'container:{name}'
        secs += [section('base.identity', fixture_text('base.identity.container'),
                         target=target),
                 section('base.packages', _packages(), target=target)]
    return make_run(tmp, secs)


def filelist_rows(n):
    """`deep.filelist` output of `n` made-up rows (one in ten a folder), with its trailer."""
    head = ('## pruned /var/lib/docker (daemon.json absent)\n'
            'type\tperm\tmode\tuid\tgid\tsize\tinode\tnlink\tbirth\tmodify\tchange\taccess'
            '\tpath\tlink_target\n')
    stamp = '2026-11-{:02d}T{:02d}:00:00.000000000Z'
    rows = []
    for i in range(n):
        kind = 'd' if i % 10 == 0 else 'f'
        when = stamp.format(1 + i % 27, i % 24)
        rows.append(f'{kind}\trw-r--r--\t0644\t{i % 2000}\t0\t{(i * 7919) % 10_000_000}\t{i}'
                    f'\t1\t{when}\t{when}\t{when}\t{when}\t/srv/d{i % 40}/e{i % 300}/f{i}\t')
    return (head + '\n'.join(rows) + f'\n# END entries={n} errors=0\n').encode()


def _best(fn, repeat):
    # CPU seconds, not wall: other jobs on a loaded build machine must not fail the budget.
    best = None
    for _ in range(repeat):
        start = time.process_time()
        fn()
        took = time.process_time() - start
        best = took if best is None else min(best, took)
    return best


def time_parse_run(run, repeat=3):
    """Best of `repeat` CPU seconds of `facts.parse_run(run)`."""
    parsers.load_all()
    return _best(lambda: facts.parse_run(run), repeat)


def _filelist_once(sec, host='web'):
    """Parses one `deep.filelist` section; returns its row count."""
    fs = facts.FactSet()
    scope = facts.scope_of(host, sec.target)
    parsers.load_all()['deep.filelist'](sec, facts.Ctx(host, sec.target, scope, sec.probe,
                                                       fs, None))
    fact = fs.get(facts.fact_id('file_summary', scope))
    return fact['data']['rows'] if fact else 0


def time_filelist(n=FILELIST_ROWS, repeat=5):
    """(rows, rows per CPU second, best of `repeat`) of the parser on `n` generated rows."""
    sec = bundle.Section('deep.filelist', 'host', 'named', 'ok', '-', 0, 0, filelist_rows(n))
    rows = _filelist_once(sec)
    took = _best(lambda: _filelist_once(sec), repeat)
    return rows, rows / took


def _real_filelist(run_dir):
    total_rows = total_s = 0.0
    for host, secs in sorted(bundle.read_run(run_dir).items()):
        for sec in secs:
            if sec.probe != 'deep.filelist':
                continue
            start = time.perf_counter()
            rows = _filelist_once(sec, host)
            took = time.perf_counter() - start
            total_rows += rows
            total_s += took
            print(f'{host} {sec.target}: {rows} rows, {rows / took:,.0f} rows/s')
    rate = total_rows / total_s if total_s else 0
    print(f'total: {total_rows:.0f} rows, {rate:,.0f} rows/s')
    return 0


def main(argv=None):
    """Prints the timings; exit 1 when a bound is missed, 2 on bad arguments."""
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--filelist', metavar='RUN_DIR', type=Path)
    args = ap.parse_args(argv)
    if args.filelist is not None:
        return _real_filelist(args.filelist)
    with tempfile.TemporaryDirectory(prefix='im-bench-') as tmp:
        took = time_parse_run(make_quick_run(Path(tmp)))
    rows, rate = time_filelist()
    print(f'parse_run quick: {took:.3f} s (budget {PARSE_BUDGET_S} s)')
    print(f'deep.filelist: {rows} rows, {rate:,.0f} rows/s (bound {FILELIST_MIN_ROWS_S:,})')
    return 0 if took < PARSE_BUDGET_S and rate >= FILELIST_MIN_ROWS_S else 1


if __name__ == '__main__':
    sys.exit(main())
