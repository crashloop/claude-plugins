"""Expect: checks hand-written expectations against a `facts.json` document.

CLI: `python3 -I expect.py FACTS_JSON EXPECT_JSON [--json OUT]`. Exit codes: 0 checked;
1 an item is `missing`; 2 bad arguments, an unreadable file or a malformed spec. The format
is `references/facts.md` § "Expectations". Facts are secret: the table never shows a found
value; `--json` writes them to a file the caller keeps under `runs/`.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))  # python3 -I drops the script folder

from facts import scope_of  # noqa: E402

SCHEMA = 1
EXIT_OK, EXIT_MISSING, EXIT_BAD = 0, 1, 2
MATCHES = ('equal', 'prefix', 'contains', 'at_least', 'count_equal', 'count_at_least')
COUNTS = ('count_equal', 'count_at_least')
STATUSES = ('matched', 'drifted', 'missing', 'out of reach')
TOP_KEYS = {'schema', 'baseline', 'items'}
ITEM_KEYS = {'id', 'label', 'fact', 'select', 'field', 'expect', 'match', 'reach', 'reason'}
SELECT_KEYS = {'type', 'scope', 'where'}
SLUG_RE = re.compile(r'[a-z0-9][a-z0-9._-]*\Z')
DATE_RE = re.compile(r'\d{4}-\d{2}-\d{2}\Z')
_ABSENT = object()


class SpecError(Exception):
    """A malformed expectation spec; `problems` holds `<item id>: <problem>` lines."""

    def __init__(self, problems):
        super().__init__('malformed expectation spec')
        self.problems = problems


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _item_problems(item):
    """The problems of one item, without its name prefix."""
    out = [] if isinstance(item.get('label'), str) else ['label must be a string']
    if set(item) - ITEM_KEYS:
        out.append('unknown key')
    if 'reach' in item:
        return out + ([] if item['reach'] == 'out' else ['reach must be out'])
    if ('fact' in item) == ('select' in item):
        out.append('needs exactly one of fact or select')
    if 'fact' in item and not isinstance(item['fact'], str):
        out.append('fact must be a string')
    select = item.get('select')
    if 'select' in item:
        if not isinstance(select, dict):
            out.append('select must be an object')
        else:
            if set(select) - SELECT_KEYS:
                out.append('unknown select key')
            if not isinstance(select.get('type'), str):
                out.append('select needs a type')
            if 'scope' in select and not isinstance(select['scope'], str):
                out.append('select scope must be a string')
            if 'where' in select and not isinstance(select['where'], dict):
                out.append('select where must be an object')
    if 'field' in item and not isinstance(item['field'], str):
        out.append('field must be a string')
    if 'expect' not in item:
        return out + ['needs expect']
    match = item.get('match', 'equal')
    if match not in MATCHES:
        out.append('unknown match')
    elif 'field' not in item and match not in ('equal', 'at_least'):
        out.append('match needs a field')
    elif 'field' not in item and not _is_number(item['expect']):
        out.append('a count needs a number expect')
    elif match in ('at_least',) + COUNTS and not _is_number(item['expect']):
        out.append(f'{match} needs a number expect')
    elif match == 'prefix' and not isinstance(item['expect'], str):
        out.append('prefix needs a string expect')
    if 'field' in item and item['expect'] is None:
        out.append('expect must not be null')
    return out


def validate(spec):
    """Lists the problems of an expectation spec.

    Args:
        spec: The parsed expectation document.

    Returns:
        `<item id>: <problem>` lines (`items[N]` for an item without a usable id, `spec` for
        the document itself); empty when the spec is well formed.
    """
    if not isinstance(spec, dict):
        return ['spec: not an object']
    out = []
    if set(spec) - TOP_KEYS:
        out.append('spec: unknown key')
    if spec.get('schema') != SCHEMA or isinstance(spec.get('schema'), bool):
        out.append('spec: schema must be 1')
    if not (isinstance(spec.get('baseline'), str) and DATE_RE.match(spec['baseline'])):
        out.append('spec: baseline must be YYYY-MM-DD')
    items = spec.get('items')
    if not isinstance(items, list):
        return out + ['spec: items must be a list']
    seen = set()
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            out.append(f'items[{index}]: not an object')
            continue
        iid = item.get('id')
        if not (isinstance(iid, str) and SLUG_RE.match(iid)):
            out.append(f'items[{index}]: id must be a slug')
            name = f'items[{index}]'
        else:
            name = iid
            if iid in seen:
                out.append(f'{iid}: duplicate id')
            seen.add(iid)
        out += [f'{name}: {problem}' for problem in _item_problems(item)]
    return out


def _path(data, dotted):
    """The value at a dotted path into nested objects, or `_ABSENT`."""
    value = data
    for key in dotted.split('.'):
        if not isinstance(value, dict) or key not in value:
            return _ABSENT
        value = value[key]
    return value


def _equal(a, b):
    """Equality that keeps booleans apart from numbers (`True != 1`)."""
    return a == b and isinstance(a, bool) == isinstance(b, bool)


def _matches(match, found, wanted):
    if match == 'equal':
        return _equal(found, wanted)
    if match == 'prefix':
        return isinstance(found, str) and found.startswith(wanted)
    if match == 'contains':
        if isinstance(found, list):
            return any(_equal(element, wanted) for element in found)
        return isinstance(found, str) and isinstance(wanted, str) and wanted in found
    if match == 'count_equal':
        return isinstance(found, list) and len(found) == wanted
    if match == 'count_at_least':
        return isinstance(found, list) and len(found) >= wanted
    return _is_number(found) and found >= wanted


def _scope(fact):
    """The scope of a fact from its `src`, or None for one without a host."""
    src = fact.get('src') or {}
    if 'host' not in src:
        return None
    try:
        return scope_of(src['host'], src.get('target', 'host'))
    except ValueError:
        return None


def _selected(facts, select):
    """The (id, fact) pairs a `select` names, in id order."""
    out = []
    where = select.get('where', {})
    for fid in sorted(facts):
        fact = facts[fid]
        if fact.get('type') != select['type']:
            continue
        if 'scope' in select and _scope(fact) != select['scope']:
            continue
        data = fact.get('data') or {}
        if all(_equal(_path(data, key), value) for key, value in where.items()):
            out.append((fid, fact))
    return out


def _check_item(facts, item):
    """Status and found value of one well-formed, in-reach item."""
    if 'fact' in item:
        chosen = [(item['fact'], facts[item['fact']])] if item['fact'] in facts else []
    else:
        chosen = _selected(facts, item['select'])
    match, wanted = item.get('match', 'equal'), item['expect']
    if 'field' not in item:
        count = len(chosen)
        if count == 0 and wanted > 0:
            return 'missing', count
        return ('matched' if _matches(match, count, wanted) else 'drifted'), count
    values = [_path(fact.get('data') or {}, item['field']) for _, fact in chosen]
    values = [_ABSENT if v is None else v for v in values]  # null: nothing backs the value
    shown = [None if v is _ABSENT else len(v) if match in COUNTS and isinstance(v, list)
             else v for v in values]
    found = (shown[0] if shown else None) if 'fact' in item else shown
    if not values or any(v is _ABSENT for v in values):
        return 'missing', found
    ok = all(_matches(match, v, wanted) for v in values)
    return ('matched' if ok else 'drifted'), found


def check(doc, spec):
    """Checks every expectation of a spec against a facts document.

    Args:
        doc: A `facts.json` document (needs its `facts` object).
        spec: An expectation document (`references/facts.md` § "Expectations").

    Returns:
        One `{id, label, status, found, expect}` per item, in spec order; status is
        `matched`, `drifted`, `missing` or `out of reach`.

    Raises:
        SpecError: The spec is malformed; nothing is checked.
    """
    problems = validate(spec)
    if problems:
        raise SpecError(problems)
    facts = doc.get('facts') or {}
    out = []
    for item in spec['items']:
        if item.get('reach') == 'out':
            status, found, wanted = 'out of reach', None, None
        else:
            (status, found), wanted = _check_item(facts, item), item['expect']
        out.append({'id': item['id'], 'label': item['label'], 'status': status,
                    'found': found, 'expect': wanted})
    return out


def _table(results, spec):
    """The printed table: status, id and label (reason when out of reach), then counts."""
    reasons = {item['id']: item.get('reason') for item in spec['items']}
    rows = [(r['status'], r['id'], r['label'] + (
        f' ({reasons[r["id"]]})' if r['status'] == 'out of reach' and reasons[r['id']]
        else '')) for r in results]
    width = [max([len(h)] + [len(row[i]) for row in rows]) for i, h in enumerate(
        ('STATUS', 'ID'))]
    lines = [f'{"STATUS":<{width[0]}}  {"ID":<{width[1]}}  LABEL']
    lines += [f'{s:<{width[0]}}  {i:<{width[1]}}  {label}' for s, i, label in rows]
    counts = [f'{sum(r["status"] == s for r in results)} {s}' for s in STATUSES]
    return '\n'.join(lines + [', '.join(counts)]) + '\n'


def _load(path, name):
    """Reads one JSON file; None when it is unreadable."""
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        print(f'{name}: unreadable', file=sys.stderr)
        return None


def main(argv=None):
    """Runs the checker CLI.

    Args:
        argv: Arguments after the program name; `sys.argv[1:]` when None.

    Returns:
        The exit code: 0 checked, 1 an item is missing, 2 bad input.
    """
    ap = argparse.ArgumentParser(description='Check expectations against facts.json.')
    ap.add_argument('facts')
    ap.add_argument('spec')
    ap.add_argument('--json', dest='out', help='write the results (secret) to this file')
    try:
        args = ap.parse_args(argv)
    except SystemExit:
        return EXIT_BAD
    doc = _load(args.facts, 'facts')
    if doc is None:
        return EXIT_BAD
    if not isinstance(doc, dict) or not isinstance(doc.get('facts'), dict):
        print('facts: not a facts document', file=sys.stderr)
        return EXIT_BAD
    spec = _load(args.spec, 'spec')
    if spec is None:
        return EXIT_BAD
    try:
        results = check(doc, spec)
    except SpecError as err:
        print('\n'.join(err.problems), file=sys.stderr)
        return EXIT_BAD
    if args.out:
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(results, handle, sort_keys=True, indent=1)
            handle.write('\n')
        os.chmod(args.out, 0o600)
    sys.stdout.write(_table(results, spec))
    missing = any(r['status'] == 'missing' for r in results)
    return EXIT_MISSING if missing else EXIT_OK


if __name__ == '__main__':
    sys.exit(main())
