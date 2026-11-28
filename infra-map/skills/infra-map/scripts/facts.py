"""Facts: turns a run folder into `facts.json` (schema 1), the parsers' shared core.

CLI: `python3 -I facts.py RUN_DIR [--lookups] [--refresh] [--previous STAMP] [--strict]`.
Exit codes: 0 done; 2 bad arguments, an unreadable run or a quarantined one (nothing
written); 5 parse errors recorded (facts still written). The contract is
`references/facts.md`. `facts.json` is secret: errors here never hold a value.
"""
import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))  # python3 -I drops the script folder

import bundle  # noqa: E402
import changes  # noqa: E402
import parsers  # noqa: E402
import target as target_file  # noqa: E402

SCHEMA = 1
EXIT_OK, EXIT_BAD, EXIT_PARSE = 0, 2, 5
# Type to key arity (scoped, unscoped); None: that form is not allowed.
TYPES = {
    'host': (0, None), 'container': (1, None), 'image': (1, None), 'volume': (1, None),
    'network': (1, None), 'docker': (0, None), 'interface': (1, None),
    'listener': (2, None), 'connection': (4, None), 'firewall': (3, None),
    'package': (1, None), 'pkg_history': (0, None), 'user': (1, None), 'sudoers': (0, None),
    'key': (2, None), 'sshd': (0, None), 'login': (3, None), 'log_summary': (1, None),
    'sessions': (0, None), 'history': (1, None), 'job': (2, None), 'unit': (2, None),
    'process': (2, None), 'metric': (1, None), 'disk': (1, None), 'array': (1, None),
    'lvm': (1, None), 'mount': (1, None), 'filesystem': (1, None), 'dir_size': (1, None),
    'file_summary': (0, None), 'nginx': (0, None), 'vhost': (1, None),
    'certificate': (1, 2), 'php': (0, None), 'mysql': (0, None), 'rabbitmq': (0, None),
    'vpn': (1, None), 'rsyncd': (0, None), 'check': (1, None), 'webroot': (1, None),
    'coverage': (1, None), 'hostname': (None, 1), 'dns': (None, 2), 'http': (None, 3),
    'port': (None, 3), 'supplied': (None, 1), 'vuln': (2, None), 'support': (1, None),
    'ct_name': (None, 1), 'whois': (None, 1), 'geo': (None, 1), 'db_remote': (2, None),
    'postgres': (0, None),
    'redis': (0, None),
}
LOOKUPS = ('osv', 'endoflife', 'crtsh', 'whois', 'geoip')
SAFE = '._~:@+=,-'  # kept as is in key segments, with A-Za-z0-9
SCOPE = re.compile(r'^[A-Za-z0-9][\w.-]*(/[A-Za-z0-9][\w.-]*)?\Z')
NOTE = re.compile(r'unsupported|not read|not queried|skipped')
HEADER = re.compile(rb'^## (.*)$', re.M)
FIRST = ('base.identity', 'base.listeners')  # identity gives the clock; connections need ports
MONTHS = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')
SYSLOG = re.compile(r'^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d\d):(\d\d):(\d\d)\Z')
# Probes run after base.identity read the clock: allow stamps up to a day past it.
SYSLOG_SLACK = timedelta(days=1)
CLOCK = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)([+-]\d{4})?(?: (\S+))?\Z')
CLOCK_UTC = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z\Z')
TOP_KEYS = ('schema', 'target', 'run', 'collected', 'profile', 'hosts', 'facts', 'errors',
            'lookups')
SRC_KEYS = ('host', 'target', 'probes', 'outside', 'lookup', 'supplied')
ERROR_KEYS = ('host', 'target', 'probe', 'line', 'error')
PRIVILEGES = ('root', 'sudo', 'none', None)
COLLECTED = re.compile(r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z')


class ParseError(Exception):
    """A parser met output it cannot read; `what` is fixed text, never a value."""

    def __init__(self, line, what):
        super().__init__(f'line {line}: {what}')
        self.line = line
        self.what = what


class FactConflict(Exception):
    """A fact was added twice, or one data key got two values (a programmer error)."""


class RunError(Exception):
    """A run folder input is missing or unreadable."""


@dataclass(frozen=True)
class Part:
    """One `## ` part of a section: header text, its lines, the header's 1-based line."""
    title: str
    lines: list[str]
    line: int


def parts(text):
    """Splits a section's text on `## ` header lines.

    Args:
        text: The section bytes; decoded as utf-8 with replacement.

    Returns:
        The parts in order. Lines before the first header form a part titled '' at line 0,
        present only when there are such lines.
    """
    lines = text.decode('utf-8', errors='replace').split('\n')
    if lines[-1] == '':
        lines.pop()
    out, title, start, body = [], '', 0, []
    for number, line in enumerate(lines, 1):
        if line.startswith('## '):
            if start or body:
                out.append(Part(title, body, start))
            title, start, body = line[3:], number, []
        else:
            body.append(line)
    if start or body:
        out.append(Part(title, body, start))
    return out


def fact_id(ftype, scope, *key):
    """The id of a fact: `<type>:<scope>/<key segments>`.

    Args:
        ftype: A type of `TYPES`.
        scope: `<host>` or `<host>/<container>`; None for a type without a host.
        *key: The key segments (str or int), as many as the type takes. Each is
            percent-encoded except `A-Za-z0-9._~:@+=,-`; a final absolute path is kept.

    Returns:
        The id.

    Raises:
        ValueError: An unknown type, a wrong arity, a bad scope or an empty segment.
        TypeError: A segment that is neither str nor int.
    """
    if ftype not in TYPES:
        raise ValueError(f'fact_id: unknown type {ftype}')
    want = TYPES[ftype][0 if scope is not None else 1]
    if want is None or len(key) != want:
        raise ValueError(f'fact_id: {ftype} takes {want} key segments with this scope')
    segments = []
    if scope is not None:
        if not isinstance(scope, str) or not SCOPE.match(scope):
            raise ValueError(f'fact_id: {ftype}: bad scope')
        segments.append(scope)
    for i, seg in enumerate(key):
        if isinstance(seg, bool) or not isinstance(seg, (str, int)):
            raise TypeError(f'fact_id: {ftype}: key segment {i} is not str or int')
        seg = str(seg)
        if not seg:
            raise ValueError(f'fact_id: {ftype}: key segment {i} is empty')
        final_path = i == len(key) - 1 and seg.startswith('/')
        segments.append(seg if final_path else quote(seg, safe=SAFE))
    return f'{ftype}:' + '/'.join(segments)


def scope_of(host, target):
    """The scope of a target: `web` for (`web`, `host`), `web/app` for `container:app`.

    Raises:
        ValueError: The target is neither `host` nor `container:<name>`.
    """
    if target == 'host':
        return host
    if target.startswith('container:') and len(target) > len('container:'):
        return f'{host}/{target[len("container:"):]}'
    raise ValueError('scope_of: unknown target form')


def _copy_dicts(value):
    """Copies nested dicts, the values `merge` may later change in place."""
    if isinstance(value, dict):
        return {k: _copy_dicts(v) for k, v in value.items()}
    return value


def _merge_data(dst, src, ftype, top):
    for key, value in src.items():
        if key not in dst:
            dst[key] = _copy_dicts(value)
        elif isinstance(dst[key], dict) and isinstance(value, dict):
            _merge_data(dst[key], value, ftype, top or key)
        elif dst[key] != value:
            raise FactConflict(f'{ftype}: data key {top or key} set to two values')


class FactSet:
    """The facts of a run, id to `{type, src, data}`, and the parse errors.

    `facts` and `errors` are public: the driver writes them into `facts.json`.
    """

    def __init__(self):
        self.facts = {}
        self.errors = []

    def add(self, ftype, scope, key, data, src):
        """Adds a new fact.

        Args:
            ftype: The type.
            scope: The scope, or None (see `fact_id`).
            key: The key segments, a tuple.
            data: The data; nested dicts are copied, lists are kept.
            src: Where it came from: `{host, target, probes, outside, lookup, supplied}`.

        Returns:
            The fact id.

        Raises:
            FactConflict: The fact exists.
        """
        fid = fact_id(ftype, scope, *key)
        if fid in self.facts:
            raise FactConflict(f'{ftype}: fact added twice')
        src = dict(src)
        if 'probes' in src:
            src['probes'] = list(src['probes'])
        self.facts[fid] = {'type': ftype, 'src': src, 'data': _copy_dicts(dict(data))}
        return fid

    def merge(self, ftype, scope, key, data, src):
        """Adds a fact or sets more data keys on it; nested dicts merge key by key.

        Args:
            ftype: The type.
            scope: The scope, or None.
            key: The key segments, a tuple.
            data: The data keys to set; a key already set must hold an equal value.
            src: Its probes are appended to `src.probes`; other keys are set when absent.

        Returns:
            The fact id.

        Raises:
            FactConflict: A key already holds a different value.
        """
        fid = fact_id(ftype, scope, *key)
        fact = self.facts.get(fid)
        if fact is None:
            return self.add(ftype, scope, key, data, src)
        _merge_data(fact['data'], data, ftype, None)
        for name, value in src.items():
            if name == 'probes':
                have = fact['src'].setdefault('probes', [])
                have.extend(p for p in value if p not in have)
            else:
                fact['src'].setdefault(name, value)
        return fid

    def get(self, fid):
        """The fact `{type, src, data}` of an id (live, not a copy), or None."""
        return self.facts.get(fid)

    def of_type(self, ftype):
        """The `(id, fact)` pairs of one type, sorted by id."""
        return sorted((fid, f) for fid, f in self.facts.items() if f['type'] == ftype)


def _zone(lines):
    for line in lines:
        line = line.strip()
        if line:
            return line.split('zoneinfo/', 1)[1] if 'zoneinfo/' in line else line
    return ''


@dataclass(frozen=True)
class HostClock:
    """A target's clock as `base.identity` read it."""
    local: datetime  # naive, host-local
    utc_offset: str  # '+0100'
    zone: str

    @classmethod
    def from_identity(cls, text):
        """Reads the `## clock` and `## zone` parts of a `base.identity` section.

        Args:
            text: The section bytes. `## clock` holds `%Y-%m-%dT%H:%M:%S%z %Z`, then the
                UTC time; with no offset printed, it is taken from the UTC line.

        Returns:
            The clock, or None when the clock part is absent or unreadable.
        """
        by_title = {p.title: p.lines for p in parts(text)}
        lines = [line.strip() for line in by_title.get('clock', [])]
        match = CLOCK.match(lines[0]) if lines else None
        if match is None:
            return None
        local = datetime.strptime(match[1], '%Y-%m-%dT%H:%M:%S')
        offset = match[2]
        if offset is None:
            utc = CLOCK_UTC.match(lines[1]) if len(lines) > 1 else None
            if utc is None:
                return None
            diff = local - datetime.strptime(utc[1], '%Y-%m-%dT%H:%M:%S')
            minutes = round(diff.total_seconds() / 900) * 15
            sign = '+' if minutes >= 0 else '-'
            offset = f'{sign}{abs(minutes) // 60:02d}{abs(minutes) % 60:02d}'
        return cls(local, offset, _zone(by_title.get('zone', [])) or match[3] or '')

    def syslog_time(self, stamp):
        """The ISO local time of a syslog stamp without a year.

        Args:
            stamp: `Mmm dd HH:MM:SS`, the day padded with a space or not.

        Returns:
            `YYYY-MM-DDTHH:MM:SS` in the latest year that does not put the stamp more than
            `SYSLOG_SLACK` after the clock.

        Raises:
            ParseError: The stamp is not a syslog time.
        """
        match = SYSLOG.match(stamp)
        if match is None or match[1] not in MONTHS:
            raise ParseError(None, 'bad syslog time')
        month = MONTHS.index(match[1]) + 1
        day, hour, minute, second = (int(match[i]) for i in range(2, 6))
        limit = self.local + SYSLOG_SLACK
        for year in range(self.local.year + 1, self.local.year - 8, -1):
            try:
                when = datetime(year, month, day, hour, minute, second)
            except ValueError:
                continue
            if when <= limit:
                return when.isoformat()
        raise ParseError(None, 'bad syslog time')


@dataclass
class Ctx:
    """What a parser gets beside its section; facts it adds carry this probe as source."""
    host: str
    target: str
    scope: str
    probe: str
    facts: FactSet
    clock: HostClock | None
    targets: frozenset[str] = frozenset()  # every target of this host in the run
    notes: list[str] = field(default_factory=list)

    @property
    def src(self):
        """A new `src` naming this host, target and probe, for `facts.add` elsewhere."""
        return {'host': self.host, 'target': self.target, 'probes': [self.probe]}

    def add(self, ftype, key, data):
        """Adds a fact in this target's scope; see `FactSet.add`."""
        return self.facts.add(ftype, self.scope, tuple(key), data, self.src)

    def merge(self, ftype, key, data):
        """Merges a fact in this target's scope; see `FactSet.merge`."""
        return self.facts.merge(ftype, self.scope, tuple(key), data, self.src)

    def note(self, text):
        """Appends fixed text to this probe's coverage `notes`."""
        self.notes.append(text)


def _error(host, target, probe, line, error):
    return {'host': host, 'target': target, 'probe': probe, 'line': line, 'error': error}


def _parse_section(fs, host, scope, sec, clock, targets, strict):
    fn = parsers.PARSERS.get(sec.probe)
    ctx = Ctx(host, sec.target, scope, sec.probe, fs, clock, targets)
    parsed = 'none'
    if fn is not None and (sec.text or sec.status == 'ok'):
        try:
            fn(sec, ctx)
            parsed = 'ok'
        except ParseError as exc:
            if strict:
                raise
            parsed = 'error'
            fs.errors.append(_error(host, sec.target, sec.probe, exc.line, exc.what))
        except Exception as exc:  # recorded by class only: its text may hold a value
            if strict:
                raise
            parsed = 'error'
            fs.errors.append(_error(host, sec.target, sec.probe, None, type(exc).__name__))
    notes = [m[1].decode('utf-8', errors='replace') for m in HEADER.finditer(sec.text)]
    fs.add('coverage', scope, (sec.probe,), {
        'status': sec.status, 'reason': sec.reason, 'rc': sec.rc, 'ms': sec.ms,
        'bytes': len(sec.text), 'parsed': parsed,
        'partial': sec.reason == 'cut' or sec.status == 'timeout' or sec.rc is None,
        'notes': [n for n in notes if NOTE.search(n)] + ctx.notes}, ctx.src)


def _order(sec):
    return (FIRST.index(sec.probe) if sec.probe in FIRST else len(FIRST), sec.probe)


def parse_host(host, sections, *, strict=False, facts=None):
    """Runs the registered parsers over one host's sections, in driver order.

    The `host` target first, then containers by name; per target `base.identity` (which
    sets the clock), `base.listeners`, then the rest by id. A section with a status other
    than `ok` is parsed when it has text. Each section gets a `coverage:` fact.

    Args:
        host: The host id.
        sections: The host's `bundle.Section`s.
        strict: Re-raise parser exceptions instead of recording them.
        facts: The `FactSet` to add to; None makes a new one.

    Returns:
        The `FactSet`; parse errors are in its `errors`.
    """
    parsers.load_all()
    fs = FactSet() if facts is None else facts
    targets = frozenset(sec.target for sec in sections)
    host_clock = None
    for target in sorted(targets, key=lambda t: (t != 'host', t)):
        secs = sorted((s for s in sections if s.target == target), key=_order)
        try:
            scope = scope_of(host, target)
        except ValueError:
            fs.errors.extend(_error(host, None, s.probe, None, 'unknown target') for s in secs)
            continue
        own = next((HostClock.from_identity(s.text) for s in secs
                    if s.probe == 'base.identity'), None)
        clock = own or (host_clock if target != 'host' else None)
        if target == 'host':
            host_clock = clock
        seen = set()
        for sec in secs:
            if sec.probe in seen:
                fs.errors.append(_error(host, target, sec.probe, None, 'duplicate section'))
                continue
            seen.add(sec.probe)
            _parse_section(fs, host, scope, sec, clock, targets, strict)
    for target in targets:
        if target.startswith('container:'):
            fact = fs.get(fact_id('container', host, target[len('container:'):]))
            if fact is not None:
                fact['data'].setdefault('streamed', True)
    return fs


def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise RunError(f'{Path(path).name}: {type(exc).__name__}') from exc


def _inputs(run_dir):
    """The run's bundles, run.json, target.json and coverage.json; raises RunError."""
    try:
        by_host = bundle.read_run(run_dir)
    except (OSError, EOFError, bundle.BundleError) as exc:
        raise RunError(f'bundle: {type(exc).__name__}') from exc
    meta = _read_json(run_dir / 'run.json')
    try:
        doc = target_file.load_target(run_dir.parent.parent / 'target.json')
    except target_file.TargetError as exc:
        raise RunError('target.json: ' + '; '.join(exc.errors)) from exc
    cover = (_read_json(run_dir / 'coverage.json')
             if (run_dir / 'coverage.json').exists() else {})
    return by_host, meta, doc, cover


def _coverage_only(fs, cover):
    """Coverage facts for probes `coverage.json` lists with no section (never ran)."""
    for host, targets in cover.get('hosts', {}).items():
        for target, results in targets.items():
            try:
                scope = scope_of(host, target)
            except ValueError:
                continue
            for probe, res in results.items():
                if fs.get(fact_id('coverage', scope, probe)) is None:
                    fs.add('coverage', scope, (probe,), {
                        'status': res.get('status'), 'reason': res.get('reason'),
                        'rc': res.get('rc'), 'ms': res.get('ms'), 'bytes': res.get('bytes', 0),
                        'parsed': 'none', 'partial': False, 'notes': []},
                        {'host': host, 'target': target, 'probes': [probe]})


def _supplied(fs, doc, meta):
    hashed = {item['id']: item for item in meta.get('supplied') or []}
    items = {item['id']: item for item in doc.get('supplied', [])}
    for sid in sorted(set(items) | set(hashed)):
        item, got = items.get(sid, {}), hashed.get(sid, {})
        fs.add('supplied', None, (sid,), {
            'statement': item.get('statement'), 'note': item.get('note'),
            'file': item.get('file'), 'sha256': got.get('sha256'), 'bytes': got.get('bytes')},
            {'supplied': True})


def parse_run(run_dir, *, strict=False):
    """Builds the facts document of a run folder (`TARGET_DIR/runs/<stamp>`).

    Args:
        run_dir: The run folder; `target.json` is read from two levels up.
        strict: Re-raise parser exceptions, and raise when `check_facts` finds a problem.

    Returns:
        The `facts.json` document.

    Raises:
        bundle.Quarantined: The run holds a `QUARANTINED` marker.
        RunError: An input is missing or unreadable.
    """
    run_dir = Path(run_dir)
    by_host, meta, doc, cover = _inputs(run_dir)
    stamp = meta.get('stamp') or run_dir.name
    try:
        collected = datetime.strptime(stamp, '%Y%m%dT%H%M%SZ').strftime('%Y-%m-%dT%H:%M:%SZ')
    except (TypeError, ValueError) as exc:
        raise RunError('run.json: bad stamp') from exc
    fs, hosts = FactSet(), {}
    run_hosts = {h.get('id'): h for h in meta.get('hosts') or []}
    for host in doc['hosts']:
        got = run_hosts.get(host['id'], {})
        reached = got.get('reachable') is True
        hosts[host['id']] = {'reached': reached, 'privilege': got.get('privilege')}
        fs.add('host', host['id'], (), {'reached': reached, 'names': list(host.get('names', [])),
                                        'addresses': list(host.get('addresses', []))},
               {'host': host['id']})
    for host in sorted(by_host):
        parse_host(host, by_host[host], strict=strict, facts=fs)
    _coverage_only(fs, cover)
    outside = run_dir / 'net' / 'outside.json'
    if outside.exists():
        try:
            parsers.parse_outside(_read_json(outside), doc, fs)
        except Exception as exc:  # recorded by class only, as for a probe parser
            if strict:
                raise
            fs.errors.append(_error(None, None, 'outside', None, type(exc).__name__))
    _supplied(fs, doc, meta)
    out = {'schema': SCHEMA, 'target': meta.get('target') or doc['id'], 'run': stamp,
           'collected': collected, 'profile': meta.get('profile'), 'hosts': hosts,
           'facts': fs.facts, 'errors': fs.errors,
           'lookups': {name: {'status': 'off', 'fetched': None, 'error': None, 'queries': 0}
                       for name in LOOKUPS}}
    if strict:
        problems = check_facts(out)
        if problems:
            raise ValueError('check_facts: ' + '; '.join(problems))
    return out


def _keys(value, keys, path, problems):
    for key in keys:
        if key not in value:
            problems.append(f'{path}: missing key "{key}"')
    if any(key not in keys for key in value):
        problems.append(f'{path}: unknown key')


def _check_fact(i, fid, fact, problems):
    path = f'facts[{i}]'
    if not isinstance(fact, dict):
        problems.append(f'{path}: expected an object')
        return
    _keys(fact, ('type', 'src', 'data'), path, problems)
    ftype = fact.get('type')
    if ftype not in TYPES:
        problems.append(f'{path}: unknown type')
    elif not (isinstance(fid, str) and fid.startswith(f'{ftype}:')):
        problems.append(f'{path}: id prefix does not match type {ftype}')
    if not isinstance(fact.get('data'), dict):
        problems.append(f'{path}.data: expected an object')
    src = fact.get('src')
    if not isinstance(src, dict):
        problems.append(f'{path}.src: expected an object')
    elif any(key not in SRC_KEYS for key in src):
        problems.append(f'{path}.src: unknown key')


def _check_errors(errors, problems):
    if not isinstance(errors, list):
        problems.append('errors: expected a list')
        return
    for i, err in enumerate(errors):
        if not isinstance(err, dict):
            problems.append(f'errors[{i}]: expected an object')
            continue
        _keys(err, ERROR_KEYS, f'errors[{i}]', problems)
        line = err.get('line')
        if line is not None and (isinstance(line, bool) or not isinstance(line, int)):
            problems.append(f'errors[{i}].line: expected an integer or null')
        if not isinstance(err.get('error'), str):
            problems.append(f'errors[{i}].error: expected a string')


def _check_lookups(lookups, problems):
    if not isinstance(lookups, dict):
        problems.append('lookups: expected an object')
        return
    _keys(lookups, LOOKUPS, 'lookups', problems)
    for name in LOOKUPS:
        entry = lookups.get(name)
        if not isinstance(entry, dict):
            continue
        _keys(entry, ('status', 'fetched', 'error', 'queries'), f'lookups.{name}', problems)
        if entry.get('status') not in ('ok', 'cached', 'error', 'off'):
            problems.append(f'lookups.{name}.status: expected ok, cached, error or off')


def check_facts(doc):
    """Checks a facts document's shape.

    Args:
        doc: The parsed `facts.json`.

    Returns:
        One `<path>: <problem>` line per problem, empty when valid. Facts are named by
        their index in id order, never by id: ids can hold values.
    """
    if not isinstance(doc, dict):
        return ['(root): expected an object']
    problems = []
    _keys(doc, TOP_KEYS, '(root)', problems)
    if doc.get('schema') != SCHEMA or isinstance(doc.get('schema'), bool):
        problems.append(f'schema: expected {SCHEMA}')
    for key in ('target', 'run'):
        if not isinstance(doc.get(key), str):
            problems.append(f'{key}: expected a string')
    if not (isinstance(doc.get('collected'), str) and COLLECTED.match(doc['collected'])):
        problems.append('collected: expected YYYY-MM-DDTHH:MM:SSZ')
    hosts = doc.get('hosts')
    if not isinstance(hosts, dict):
        problems.append('hosts: expected an object')
    else:
        for hid, host in sorted(hosts.items()):
            if not (isinstance(host, dict) and isinstance(host.get('reached'), bool)
                    and host.get('privilege') in PRIVILEGES and len(host) == 2):
                problems.append(f'hosts.{hid}: expected {{reached, privilege}}')
    fact_map = doc.get('facts')
    if not isinstance(fact_map, dict):
        problems.append('facts: expected an object')
    else:
        for i, (fid, fact) in enumerate(sorted(fact_map.items())):
            _check_fact(i, fid, fact, problems)
    _check_errors(doc.get('errors'), problems)
    _check_lookups(doc.get('lookups'), problems)
    return problems


def _write_private(path, text):
    """Writes a file mode 0600 through a temporary name, then renames it."""
    tmp = path.with_name(path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        out.write(text)
    os.replace(tmp, path)


def main(argv=None):
    """Command line entry point; returns the exit code."""
    cli = argparse.ArgumentParser(prog='facts.py')
    cli.add_argument('run_dir')
    cli.add_argument('--lookups', action='store_true', help='run the enabled lookups')
    cli.add_argument('--refresh', action='store_true', help='ignore cached lookup answers')
    cli.add_argument('--previous', metavar='STAMP', help='the run to compare against')
    cli.add_argument('--strict', action='store_true', help='re-raise parser exceptions')
    try:
        args = cli.parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_BAD
    run_dir = Path(args.run_dir)
    if not run_dir.is_dir():
        print('facts: no such run folder', file=sys.stderr)
        return EXIT_BAD
    try:
        previous = changes.pick_previous(run_dir, args.previous, SCHEMA)
    except changes.PreviousError as exc:
        print(f'facts: {exc}; nothing written', file=sys.stderr)
        return EXIT_BAD
    try:
        doc = parse_run(run_dir, strict=args.strict)
    except bundle.Quarantined:
        print('facts: the run is quarantined; nothing written', file=sys.stderr)
        return EXIT_BAD
    except RunError as exc:
        print(f'facts: {exc}', file=sys.stderr)
        return EXIT_BAD
    if args.lookups:
        import lookups  # imports this module: loaded only once `facts` is registered
        target = target_file.load_target(run_dir.parent.parent / 'target.json')
        lookups.run_lookups(doc, target, run_dir, refresh=args.refresh)
    _write_private(run_dir / 'facts.json', json.dumps(doc, sort_keys=True, indent=1) + '\n')
    old = changes.read_facts(previous, SCHEMA) if previous else None
    diff = changes.diff(old, doc)
    _write_private(run_dir / 'changes.json', json.dumps(diff, sort_keys=True, indent=1) + '\n')
    print(f'facts: {len(doc["facts"])} facts, {len(doc["errors"])} parse errors')
    print(f'changes: {len(diff["added"])} added, {len(diff["removed"])} removed, '
          f'{len(diff["changed"])} changed')
    print(f'written: {run_dir / "facts.json"}, {run_dir / "changes.json"}')
    return EXIT_PARSE if doc['errors'] else EXIT_OK


if __name__ == '__main__':
    sys.modules['facts'] = sys.modules[__name__]  # parser modules import this one copy
    sys.exit(main())
