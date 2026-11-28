"""Changes: what was added, removed or changed in `facts.json` since the previous run.

`facts.py` writes `changes.json` (schema 1) beside `facts.json`; the contract is
`references/facts.md`. Both are secret: errors here never hold a value.
"""
import json
import re
from collections import Counter
from pathlib import Path

SCHEMA = 1
LIST_CAP = 50
STAMP_RE = re.compile(r'\d{8}T\d{6}Z\Z')
# Type to the data paths left out of the diff; None leaves out the whole type.
NOISE = {
    'metric': None, 'connection': None,
    'host': {'uptime_s', 'load', 'clock', 'mem_bytes'},
    'container': {'cpu_pct', 'mem_bytes', 'size_rw'},
    'interface': {'rx_bytes', 'tx_bytes'},
    'process': {'count', 'cpu_pct', 'mem_bytes'},
    'log_summary': {'bytes', 'last', 'lines', 'traffic'},
    'filesystem': {'used', 'avail', 'inodes_used'},
    'disk': {'smart.power_on_hours', 'smart.temperature'},
}
# Type to the only data paths compared; its facts still count as added or removed.
ONLY = {'coverage': {'status'}}


class PreviousError(Exception):
    """The run named by `--previous` is missing, quarantined or of another schema."""


def _noisy(ftype, path):
    if ftype in ONLY:
        return path not in ONLY[ftype]
    rule = NOISE.get(ftype, set())
    return rule is None or path in rule


def _key(item):
    return json.dumps(item, sort_keys=True)


def _list_change(path, old, new):
    old_n, new_n = Counter(map(_key, old)), Counter(map(_key, new))
    if old_n == new_n:
        return None
    plus, minus = new_n - old_n, old_n - new_n
    added, removed = [], []
    for items, extra, out in ((new, plus, added), (old, minus, removed)):
        left = Counter(extra)
        for item in items:
            key = _key(item)
            if left[key] > 0:
                left[key] -= 1
                if len(out) < LIST_CAP:
                    out.append(item)
    return {'path': path, 'added': added, 'removed': removed,
            'added_count': sum(plus.values()), 'removed_count': sum(minus.values())}


def _fields(ftype, old, new, prefix, out):
    """Appends the differences of two data dicts to `out`, skipping noise paths."""
    for name in sorted(set(old) | set(new)):
        path = prefix + name
        if _noisy(ftype, path):
            continue
        a, b = old.get(name), new.get(name)
        if isinstance(a, dict) or isinstance(b, dict):
            if (a is None or isinstance(a, dict)) and (b is None or isinstance(b, dict)):
                _fields(ftype, a or {}, b or {}, path + '.', out)
                continue
        elif isinstance(a, list) or isinstance(b, list):
            if (a is None or isinstance(a, list)) and (b is None or isinstance(b, list)):
                change = _list_change(path, a or [], b or [])
                if change:
                    out.append(change)
                continue
        if a != b:
            out.append({'path': path, 'old': a, 'new': b})


def diff(old, new):
    """Lists what changed between two `facts.json` documents.

    Args:
        old: The previous run's facts document, or None when there is none.
        new: This run's facts document.

    Returns:
        The `changes.json` document; with no `old`, every list is empty.
    """
    out = {'schema': SCHEMA, 'run': new['run'], 'previous': None,
           'added': [], 'removed': [], 'changed': []}
    if old is None:
        return out
    out['previous'] = old['run']
    a, b = old['facts'], new['facts']
    keep = {fid for fid in set(a) | set(b)
            if NOISE.get(fid.split(':', 1)[0], set()) is not None}
    out['added'] = sorted(fid for fid in keep if fid not in a)
    out['removed'] = sorted(fid for fid in keep if fid not in b)
    for fid in sorted(keep & set(a) & set(b)):
        fields = []
        _fields(b[fid]['type'], a[fid]['data'], b[fid]['data'], '', fields)
        if fields:
            out['changed'].append({'id': fid, 'fields': fields})
    return out


def read_facts(run, schema=1):
    """The run's facts document, or None unless it is usable as a previous run.

    Args:
        run: A run folder.
        schema: The facts schema it must have.

    Returns:
        The document, or None when the run is quarantined, has no readable `facts.json`
        or has another schema.
    """
    run = Path(run)
    if (run / 'QUARANTINED').exists():
        return None
    try:
        doc = json.loads((run / 'facts.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get('schema') != schema:
        return None
    return doc


def previous_run(runs_dir, stamp, schema=1):
    """The latest usable run earlier than `stamp`.

    Args:
        runs_dir: The `runs` folder of a target.
        stamp: This run's stamp; only folders named by an earlier stamp count.
        schema: The facts schema a previous run must have.

    Returns:
        The run folder, or None when there is none.
    """
    runs_dir = Path(runs_dir)
    if not runs_dir.is_dir():
        return None
    names = sorted((p.name for p in runs_dir.iterdir()
                    if STAMP_RE.match(p.name) and p.name < stamp), reverse=True)
    for name in names:
        if read_facts(runs_dir / name, schema) is not None:
            return runs_dir / name
    return None


def pick_previous(run_dir, stamp, schema=1):
    """The run to compare `run_dir` against.

    Args:
        run_dir: This run's folder.
        stamp: The `--previous` stamp, or None for the latest usable earlier run.
        schema: The facts schema the previous run must have.

    Returns:
        The previous run folder, or None.

    Raises:
        PreviousError: `stamp` is not a stamp or names an unusable run.
    """
    run_dir = Path(run_dir)
    if stamp is None:
        return previous_run(run_dir.parent, run_dir.name, schema)
    if not STAMP_RE.match(stamp) or read_facts(run_dir.parent / stamp, schema) is None:
        raise PreviousError('the previous run is missing, quarantined or of another schema')
    return run_dir.parent / stamp
