"""The collector: runs each host's bootstrap, writes the run folder, then the second check.

CLI: `python3 -I collect.py TARGET_DIR [--profile quick|deep] [--only ID] [--host ID]
[--no-outside] [--dry-run]`. Exit codes: 0 done; 2 bad target or arguments; 3 quarantined
(a hit, or an error before the second check passed); 4 a host was unreachable or its stream
was cut (the others are still collected); 130 or 143 interrupted by SIGINT or SIGTERM (every
host session is closed and the run stays quarantined, reason `interrupted`).
"""
import argparse
import contextlib
import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))  # python3 -I drops the script folder

import bundle  # noqa: E402
import inside_ports  # noqa: E402
import mask  # noqa: E402
import outside as outside_probes  # noqa: E402
import probes  # noqa: E402
import scan  # noqa: E402
import stream  # noqa: E402
import target  # noqa: E402
# No forwarding: an agent or X socket on the target would be a file there, and a risk.
SSH_OPTIONS = ('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'LogLevel=ERROR',
               '-o', 'ServerAliveInterval=15', '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no',
               '-o', 'ClearAllForwardings=yes', '-o', 'PermitLocalCommand=no')
MAX_HOSTS = 4
DEADLINE_SLACK = 60
DEADLINE_CAP = 1800
CHUNK = 65536
KILL_GRACE = 1
EXIT_OK, EXIT_BAD, EXIT_QUARANTINED, EXIT_PARTIAL = 0, 2, 3, 4
STREAM_LINE = re.compile(rb'^@@IM1 ([0-9a-f]{16}) (stream|done) (S[0-9]+)(?: (\S+))?\Z')


def available_probes():
    """The shipped probes, loaded and linted."""
    return probes.load_probes([HERE / 'probes'])


def transport_command(host):
    """The command that runs a bootstrap read on stdin: `ssh ALIAS sh -s` or `sh -s`."""
    if host.get('local') is True:
        return ['sh', '-s']
    return ['ssh', *SSH_OPTIONS, host['ssh'], 'sh', '-s']


class _Process:
    """The stdout chunks of a transport command; `close` kills it.

    Raises OSError from iteration when the command exits 255 having printed nothing: ssh
    could not reach the host.
    """

    def __init__(self, argv, script):
        self.argv, self.got = argv, False
        # Its own process group, so `close` reaches every child that holds the pipe.
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     start_new_session=True)
        self.writer = threading.Thread(target=self._feed, args=(script.encode(),),
                                       daemon=True)
        self.writer.start()

    def _feed(self, data):
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.close()
        except (BrokenPipeError, ValueError, OSError):
            pass

    def __iter__(self):
        return self

    def __next__(self):
        chunk = self.proc.stdout.read1(CHUNK)
        if chunk:
            self.got = True
            return chunk
        self.writer.join(5)
        code = self.proc.wait()
        if code == 255 and not self.got:
            raise OSError(f'{self.argv[0]} exited 255: the host was not reached')
        raise StopIteration

    def _signal_group(self, sig):
        try:
            os.killpg(self.proc.pid, sig)
        except ProcessLookupError:
            pass

    def close(self):
        """Stops the command's process group: TERM, a short grace, KILL, then reaps it.

        What it printed so far stays with the reader.
        """
        self._signal_group(signal.SIGTERM)
        try:
            self.proc.wait(KILL_GRACE)
        except subprocess.TimeoutExpired:
            pass
        self._signal_group(signal.SIGKILL)
        self.proc.wait()


def default_transport(host, script):
    """Runs `script` on a host through `transport_command`; yields stdout as it comes."""
    return _Process(transport_command(host), script)


def host_deadline(chosen):
    """The wall-clock limit of one host session: the probe timeouts plus slack, capped."""
    return min(sum(p.timeout for p in chosen) + DEADLINE_SLACK, DEADLINE_CAP)


class Interrupted(BaseException):
    """SIGINT or SIGTERM arrived during a run; `signum` names it."""

    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum


_LIVE, _LIVE_LOCK = set(), threading.Lock()  # host sessions running now


def _close_live():
    """Closes every running host session (TERM, a grace, KILL, reap); used on a signal."""
    with _LIVE_LOCK:
        live = list(_LIVE)
    for source in live:
        try:
            getattr(source, 'close', lambda: None)()
        except (ValueError, OSError):
            pass  # a generator still running, or a process already gone


def _receive(transport, host, script, deadline):
    """Reads a transport until it ends or the deadline passes.

    Returns:
        (raw bytes, state): state is `ok`, `unreachable` (OSError, nothing read) or `cut`
        (OSError after some output, or the deadline passed and the transport was closed).
    """
    try:
        source = iter(transport(host, script))
    except OSError:
        return b'', 'unreachable'
    with _LIVE_LOCK:
        _LIVE.add(source)
    try:
        return _read(source, deadline)
    finally:
        with _LIVE_LOCK:
            _LIVE.discard(source)


def _read(source, deadline):
    chunks, box = [], {}

    def pump():
        try:
            for chunk in source:
                chunks.append(chunk)
        except OSError:
            box['oserror'] = True
        except BaseException as exc:  # re-raised in the caller's thread
            box['error'] = exc

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    reader.join(deadline)
    expired = reader.is_alive()
    if expired:
        try:
            getattr(source, 'close', lambda: None)()
        except ValueError:
            pass  # a generator still running in the reader: left to end on its own
        reader.join(5)
    if 'error' in box:
        raise box['error']
    # A reader still alive may append; list() takes a snapshot (atomic under the GIL).
    raw = b''.join(list(chunks))
    if box.get('oserror'):
        return raw, 'cut' if raw else 'unreachable'
    return raw, 'cut' if expired else 'ok'


def _demux(raw):
    """Streams of a raw output; a last record cut mid-way is dropped."""
    recs = stream.records(raw)
    try:
        return stream.demux(recs)
    except stream.StreamError:
        return stream.demux(recs[:-1])


def _expected(streams, nonce, host_ids, container_ids):
    """Targets named by `stream` markers, each with its probe ids, and whether all are done."""
    expected, opened, done = {'host': host_ids}, set(), set()
    for tag, lines in streams.items():
        for line in lines:
            match = STREAM_LINE.match(line)
            if not match or match[1].decode() != nonce or match[3].decode() != tag:
                continue
            if match[2] == b'done':
                done.add(tag)
            elif match[4] is not None:
                opened.add(tag)
                name = match[4].decode()
                expected[name] = host_ids if name == 'host' else container_ids
    return expected, 'S0' in opened and opened <= done


def _collect_host(host, chosen, nonce, doc, run, transport):
    """Collects one host and writes its bundle; returns its result record."""
    start = time.monotonic()
    host_ids = [p.id for p in chosen if p.scope in ('host', 'both')]
    container_ids = [p.id for p in chosen if p.scope in ('container', 'both')]
    script = stream.build_bootstrap(
        chosen, nonce=nonce, exclude=doc.get('exclude', []),
        blackout=doc.get('heavy_blackout', []),
        db_files=target.db_files_text(doc.get('db_credentials', [])))
    raw, state = _receive(transport, host, script, host_deadline(chosen))
    result = {'id': host['id'], 'reachable': state != 'unreachable', 'privilege': None,
              'gzip': None, 'state': state, 'sections': [], 'expected': {'host': host_ids}}
    if state != 'unreachable':
        try:
            result['gzip'], result['privilege'] = stream.header(raw)
            streams = _demux(raw)
        except stream.StreamError:
            streams, result['state'] = {}, 'cut'
        result['expected'], complete = _expected(streams, nonce, host_ids, container_ids)
        if not complete:
            result['state'] = 'cut'
        bundle.write_bundle(run / 'bundle' / f'{host["id"]}.txt.gz', streams, nonce)
        result['sections'] = bundle.parse_streams(streams, nonce)
    result['elapsed_s'] = round(time.monotonic() - start, 1)
    return result


def _write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        out.write(text)


def _write_json(path, value):
    _write_private(path, json.dumps(value, indent=2) + '\n')


def _supplied(doc, folder):
    """`{id, sha256, bytes}` for each supplied file; raises ValueError for a missing one."""
    out = []
    for i, item in enumerate(doc.get('supplied', [])):
        if 'file' not in item:
            continue
        path = folder / item['file']
        if not path.is_file():
            raise ValueError(f'supplied[{i}].file: no such file')
        data = path.read_bytes()
        out.append({'id': item['id'], 'sha256': hashlib.sha256(data).hexdigest(),
                    'bytes': len(data)})
    return out


def _fail(message):
    print(message, file=sys.stderr)
    return EXIT_BAD


def _hosts(doc, only_host):
    """The hosts with a transport, or the one named; raises ValueError for a bad name."""
    hosts = [h for h in doc['hosts'] if 'ssh' in h or 'local' in h]
    if only_host is None:
        return hosts
    named = [h for h in doc['hosts'] if h['id'] == only_host]
    if not named:
        raise ValueError(f'host: no host "{only_host}" in the target file')
    if named[0] not in hosts:
        raise ValueError(f'host: "{only_host}" has no ssh or local entry')
    return named


def _summary(results):
    """The summary table: one row per host, statuses counted from coverage."""
    rows = [('host', 'state', *bundle.STATUSES, 'seconds')]
    for res in results:
        counts = dict.fromkeys(bundle.STATUSES, 0)
        for probes_ in res['coverage'].values():
            for value in probes_.values():
                counts[value['status']] += 1
        rows.append((res['id'], res['state'], *(str(counts[s]) for s in bundle.STATUSES),
                     f'{res["elapsed_s"]:.1f}'))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return '\n'.join('  '.join(cell.ljust(w) if i < 2 else cell.rjust(w)
                               for i, (cell, w) in enumerate(zip(row, widths)))
                     for row in rows)


def collect(target_dir, *, profile=None, only=None, host=None, outside=True, dry_run=False,
            transport=None):
    """Collects a target: every host with a transport, in parallel, at most four at once.

    Args:
        target_dir: The folder holding `target.json`; the run goes to `runs/<stamp>`.
        profile: `quick` or `deep`; None takes the target file's, else `quick`.
        only: One probe id to run alone; it skips the outside probes.
        host: One host id to collect alone.
        outside: Run the outside probes (`net/outside.json`) over the names of every host,
            or of the one named by `host`.
        dry_run: Print each host's bootstrap and contact nothing.
        transport: `transport(host, script) -> Iterator[bytes]`, raising OSError when the
            host cannot be reached; None runs `ssh` or `sh` (see `transport_command`).

    Returns:
        The exit code: 0, 2, 3 or 4 (see the module docstring).
    """
    folder = Path(target_dir)
    try:
        doc = target.load_target(folder / 'target.json')
    except target.TargetError as exc:
        return _fail('\n'.join(exc.errors))
    profile = profile or doc.get('profile', 'quick')
    try:
        chosen = probes.select(available_probes(), profile=profile, only=only)
        hosts = _hosts(doc, host)
        supplied = _supplied(doc, folder)
        scripts = {h['id']: stream.build_bootstrap(
            chosen, nonce=secrets.token_hex(8), exclude=doc.get('exclude', []),
            blackout=doc.get('heavy_blackout', []),
            db_files=target.db_files_text(doc.get('db_credentials', [])))
            for h in hosts} if dry_run else {}
    except probes.ProbeError as exc:
        return _fail('\n'.join(exc.errors))
    except ValueError as exc:
        return _fail(str(exc))
    if dry_run:
        for hid, script in scripts.items():
            print(f'# host: {hid}\n{script}')
        return EXIT_OK
    try:
        run = target.new_run(folder, datetime.now(timezone.utc))
    except FileExistsError:
        return _fail('a run with the same stamp exists; retry in a second')
    meta = {'schema': 1, 'stamp': run.name, 'target': doc['id'], 'profile': profile,
            'only': only, 'hosts': [], 'elapsed_s': None, 'rules': None, 'scanner': None,
            'supplied': supplied, 'quarantined': True, 'quarantine_reason': 'pending'}
    # Refused by read_run until a clean scan removes it, so a crash leaves it refused too.
    _write_private(run / 'QUARANTINED', 'pending: the second check has not passed\n')
    # `only` runs that one probe and nothing else: no public name is contacted.
    outside = outside and only is None
    outside_doc = (doc if host is None else {**doc, 'hosts': hosts}) if outside else None
    try:
        with _signals_interrupt():
            return _run(run, meta, doc, hosts, chosen, transport or default_transport,
                        outside_doc)
    except Interrupted as exc:  # every session is closed; the run stays refused
        _fail_closed(run, meta, exc, reason='interrupted')
        return 128 + exc.signum
    except Exception as exc:  # fail closed: any error after the marker quarantines the run
        return _fail_closed(run, meta, exc)


@contextlib.contextmanager
def _signals_interrupt():
    """SIGINT and SIGTERM raise Interrupted in the main thread; the old handlers come back.

    Host sessions run in their own process group, so a terminal's Ctrl-C reaches only
    this process: the run closes them itself.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    seen = []

    def handler(signum, frame):
        if not seen:  # a second Ctrl-C must not cut the closing of the sessions short
            seen.append(signum)
            raise Interrupted(signum)
    old = {s: signal.signal(s, handler) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for sig, previous in old.items():
            signal.signal(sig, previous)


def _fail_closed(run, meta, exc, reason=None):
    """Leaves the run quarantined after an error; names the error type, never its text."""
    reason = reason or f'error: {type(exc).__name__}'
    try:
        _write_private(run / 'QUARANTINED', f'{reason}: the second check did not complete\n')
        _write_json(run / 'run.json', {**meta, 'quarantined': True,
                                       'quarantine_reason': reason})
    except OSError:
        pass  # the pending marker written first still refuses the run
    print(f'QUARANTINED: {reason}; the run must not be read or reported')
    print(f'run: {run}')
    return EXIT_QUARANTINED


def _probe_outside(doc):
    """The outside probes' result; an error becomes `{error: class}` with empty parts."""
    try:
        return outside_probes.probe_target(doc)
    except Exception as exc:  # noqa: BLE001 (the outside probes must not fail the host run)
        return {'error': type(exc).__name__, 'tools': {}, 'names': {}, 'not_probed': [],
                'elapsed_s': None}


def _outside(run, result):
    """Writes the outside probes' result to `net/outside.json` and scans it as one section.

    Returns:
        (`outside`, hit) pairs; a hit names the file's line, never a value.
    """
    text = json.dumps(result, indent=2) + '\n'
    _write_private(run / 'net' / 'outside.json', text)
    print(f'outside: {len(result["names"])} names probed, '
          f'{len(result["not_probed"])} not probed')
    # `named`: hashes, fingerprints and DKIM keys are public, not random-token hits.
    section = bundle.Section('outside', 'net', 'named', 'ok', '-', None, None, text.encode())
    return [('outside', hit) for hit in scan.scan_sections([section], workdir=run)]


def _collect_hosts(run, meta, doc, hosts, chosen, transport, nonce):
    """Collects every host in parallel, writes coverage and scans each bundle.

    Returns:
        (results in host order, (host id, hit) pairs).
    """
    pool = ThreadPoolExecutor(max_workers=max(1, min(MAX_HOSTS, len(hosts))))
    try:
        results = list(pool.map(
            lambda h: _collect_host(h, chosen, nonce, doc, run, transport), hosts))
    except BaseException:
        _close_live()  # each reader then ends, so the pool's threads finish
        raise
    finally:
        pool.shutdown(wait=True)
    cover, summary = {}, dict.fromkeys(bundle.STATUSES, 0)
    for res in results:
        got = bundle.coverage(res['sections'], res['expected'])
        res['coverage'] = cover[res['id']] = got['targets']
        for status, count in got['summary'].items():
            summary[status] += count
    _write_json(run / 'coverage.json', {'hosts': cover, 'summary': summary})
    meta['hosts'] = [{k: res[k] for k in ('id', 'reachable', 'elapsed_s', 'privilege', 'gzip')}
                     for res in results]
    meta['rules'] = {'params': hashlib.sha256(mask.PARAMS.read_bytes()).hexdigest(),
                     'tokens': hashlib.sha256(mask.TOKENS.read_bytes()).hexdigest()}
    meta['scanner'] = scan.external_scanner()
    hits = [(res['id'], hit) for res in results if res['reachable']
            for hit in scan.scan_bundle(run / 'bundle' / f'{res["id"]}.txt.gz', workdir=run)]
    return results, hits


def _inside(doc, results, result):
    """Adds `inside_ports` to the outside result; an error leaves it empty with its class."""
    try:
        result['inside_ports'] = inside_ports.probe(doc, results, result)
    except Exception as exc:  # noqa: BLE001 (the pass must not fail the host run)
        result['inside_ports'], result['inside_ports_error'] = {}, type(exc).__name__


def _keep_outside(run, side, later, doc=None, results=None):
    """Waits for the outside probes, then writes and scans their result; [] when not run.

    With the hosts' `results`, the inside-found ports are tested first (`inside_ports`).
    """
    if later is None:
        return []
    side.join()  # bounded by the outside probes' own deadline
    if results is not None:
        _inside(doc, results, later['out'])
    return _outside(run, later['out'])


def _run(run, meta, doc, hosts, chosen, transport, outside_doc):
    start, nonce = time.monotonic(), secrets.token_hex(8)
    # The outside probes run beside the host streams, under their own deadline. A daemon
    # thread: after a signal the run returns at once and the process may exit.
    later = side = None
    if outside_doc is not None:
        later = {}
        side = threading.Thread(target=lambda: later.update(out=_probe_outside(outside_doc)),
                                daemon=True)
        side.start()
    try:
        results, hits = _collect_hosts(run, meta, doc, hosts, chosen, transport, nonce)
    except Exception:
        # The caller quarantines the run; the outside probes' result is still kept.
        _keep_outside(run, side, later)
        raise
    hits += _keep_outside(run, side, later, outside_doc, results)
    meta['elapsed_s'] = round(time.monotonic() - start, 1)
    meta['quarantined'], meta['quarantine_reason'] = bool(hits), 'hits' if hits else None
    if hits:
        _write_private(run / 'QUARANTINED', ''.join(
            f'{hid}: {h.probe} {h.target} line {h.line} {h.rule}\n' for hid, h in hits))
    _write_json(run / 'run.json', meta)
    if not hits:
        (run / 'QUARANTINED').unlink()
    print(_summary(results))
    print(f'run: {run}')
    if hits:
        print(f'QUARANTINED: {len(hits)} hits; the run must not be read or reported')
        for hid, h in hits:
            print(f'  {hid}: {h.probe} {h.target} line {h.line} {h.rule}')
        return EXIT_QUARANTINED
    return EXIT_PARTIAL if any(res['state'] != 'ok' for res in results) else EXIT_OK


def main(argv=None):
    """Command line entry point; returns the exit code."""
    parser = argparse.ArgumentParser(prog='collect.py')
    parser.add_argument('target_dir')
    parser.add_argument('--profile', choices=('quick', 'deep'))
    parser.add_argument('--only', metavar='ID',
                        help='run this one probe alone; skips the outside probes')
    parser.add_argument('--host')
    parser.add_argument('--no-outside', action='store_true',
                        help='skip the outside probes (DNS, TLS, HTTP, ports of public names)')
    parser.add_argument('--dry-run', action='store_true')
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_BAD
    return collect(Path(args.target_dir), profile=args.profile, only=args.only,
                   host=args.host, outside=not args.no_outside, dry_run=args.dry_run)


if __name__ == '__main__':
    sys.exit(main())
