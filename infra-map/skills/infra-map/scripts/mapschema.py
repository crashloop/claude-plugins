"""Validator for the infra-map `map.json` contract (schema 1).

Run as `python3 -I mapschema.py MAP_JSON`: prints one error per line, exit status 1 if any.
The shape is a spec table (below); cross-references are checked once the shape is clean.
"""
import json
import math
import re
import sys
from datetime import date

NODE_KINDS = ('region', 'group', 'actor', 'service', 'dead', 'risk', 'offsite')
SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Unrated')
PRIORITIES = ('Urgent', 'P0', 'P1', 'P2', 'P3')
COLOR_TOKENS = ('f1', 'f2', 'f3', 'f4', 'f5', 'ok', 'crit', 'high', 'med', 'low', 'unr',
                'nogo', 'dead')
SECTION_TYPES = ('heading', 'text', 'list', 'legend', 'tiles', 'columns', 'bars', 'stackbar',
                 'meters', 'note', 'flows', 'findings', 'explorer')

# \Z, not $: a trailing newline must not pass.
SLUG = re.compile(r'^[a-z0-9][a-z0-9-]*\Z')
SIDE = re.compile(r'^[lrtb](:-?\d+(\.\d+)?)?\Z')
DATE = re.compile(r'^\d{4}-\d{2}-\d{2}\Z')

# Spec language. A spec is a primitive name or a tuple:
#   ('enum', values) | ('list', item) | ('tuple', n, item) | ('null', spec)
#   ('obj', fields)  | ('oneof', picker, {name: spec}) | ('section',)
# In an object, a key ending in "?" is optional; all others are required.
TONES = ('ok', 'soon', 'expired')
COLUMN_REF = 'str'


def _obj(fields):
    return ('obj', fields)


def _list(item):
    return ('list', item)


POINT = ('tuple', 2, 'num')
RECT = ('tuple', 4, 'num')
EDGE_FIELDS = {'a': 'str', 'b': 'str', 'sa': 'side', 'sb': 'side',
               'via?': _list(POINT), 'lb?': 'str', 'lp?': POINT}
TOP = _obj({
    'schema': ('enum', (1,)),
    'meta': _obj({'id': 'slug', 'title': 'str', 'subtitle': 'str', 'mapLabel': 'str',
                  'generated': 'date', 'sources': _list('str')}),
    'map': _obj({
        'viewBox': RECT,
        'nodes': _list(_obj({
            'id': 'str', 'kind': ('enum', NODE_KINDS), 'x': 'num', 'y': 'num', 'w': 'num',
            'h': 'num', 'label?': 'str', 'sub?': 'str', 't?': 'str', 's?': _list('str'),
            'facts?': _list('str'), 'src?': 'str',
            'table?': _obj({'title': 'str', 'head': _list('str'),
                            'rows': _list(_list('str')), 'note': 'str'}),
            'link?': _obj({'tab': 'str', 'label': 'str'})})),
        'edges': _list(_obj(EDGE_FIELDS)),
        'flows': _list(_obj({
            'id': 'slug', 'name': 'str', 'color': 'color', 'desc': 'str',
            'steps': _list(_obj(dict(EDGE_FIELDS, tx='str')))})),
        'findings': _list(_obj({
            'id': 'str', 'sev': ('enum', SEVERITIES), 'p': ('enum', PRIORITIES),
            'l?': 'str', 'b?': 'str', 't': 'str', 'n': _list('str'), 'fix': 'str',
            'src': 'str'})),
        'tour': _list(_obj({
            't': 'str', 'x': 'str', 'view': RECT, 'hl?': _list('str'), 'tab?': 'str',
            'flow?': 'str', 'prio?': ('enum', PRIORITIES)})),
    }),
    'tabs': _list(_obj({
        'id': 'slug', 'title': 'str', 'mode?': ('enum', ('topology', 'flows', 'risks')),
        'width?': 'int', 'sections': _list(('section',))})),
})

LEGEND_ITEM = ('oneof', lambda v: 'color' if 'color' in v else 'swatch', {
    'swatch': _obj({'label': 'str',
                    'swatch': ('enum', ('box', 'dead', 'actor', 'offsite', 'risk'))}),
    'color': _obj({'label': 'str', 'color': 'color'})})
STATUS_REF = ('enum', TONES)
VIEW_COLUMN = _obj({'key': 'str', 'label': 'str', 'mono?': 'bool',
                    'mark?': ('enum', ('filled',)), 'hidden?': 'bool'})
GROUP_COLUMN = _obj({'key': 'str', 'label': 'str',
                     'agg': ('enum', ('key', 'rows', 'filled', 'status')),
                     'of?': 'str', 'is?': STATUS_REF})
EXPLORER_TILE = ('oneof', lambda v: 'view' if 'view' in v else 'static', {
    'static': _obj({'label': 'str', 'value': 'str'}),
    'view': _obj({'label': 'str', 'view': 'str',
                  'count': ('enum', ('rows', 'distinct', 'filled', 'status')),
                  'key?': 'str', 'is?': STATUS_REF, 'tone?': STATUS_REF})})
EXPLORER_VIEW = ('oneof', lambda v: 'groupOf' if 'groupOf' in v else 'data', {
    'data': _obj({'id': 'slug', 'label': 'str', 'columns': _list(VIEW_COLUMN),
                  'rows': ('null', _list(_list('cell'))), 'max?': 'int', 'maxNote?': 'bool',
                  'countBy?': 'str', 'private?': 'str'}),
    'groupOf': _obj({'id': 'slug', 'label': 'str', 'groupOf': 'str', 'by': 'str',
                     'sort?': _obj({'key': 'str', 'dir': ('enum', (1, -1))}),
                     'columns': _list(GROUP_COLUMN)})})
SECTIONS = {
    'heading': {'text': 'str', 'level?': ('enum', (2, 3))},
    'text': {'text': 'str', 'dim?': 'bool'},
    'list': {'items': _list('str')},
    'legend': {'items': _list(LEGEND_ITEM)},
    'tiles': {'items': _list(_obj({'value': 'str', 'label': 'str', 'tone?': STATUS_REF}))},
    'columns': {
        'title': 'str', 'aria': 'str', 'legend?': 'bool', 'max?': 'num', 'height?': 'num',
        'valueLabels?': 'bool', 'tickEvery?': 'int', 'gap?': 'num', 'pad?': POINT,
        'series': _list(_obj({'label': 'str', 'color': 'color'})),
        'data': _list(_obj({'x': 'str', 'values': _list('num'), 'muted?': 'bool',
                            'tip?': 'str'}))},
    'bars': {'title': 'str', 'aria': 'str', 'color': 'color', 'max?': 'num',
             'data': _list(_obj({'label': 'str', 'value': 'num', 'color?': 'color'}))},
    'stackbar': {'title': 'str', 'aria': 'str',
                 'parts': _list(_obj({'label': 'str', 'value': 'num', 'color': 'color'}))},
    'meters': {'items': _list(_obj({'label': 'str', 'percent': 'num', 'color': 'color',
                                    'note': 'str'}))},
    'note': {'text': 'str'},
    'flows': {'title': 'str', 'intro': 'str'},
    'findings': {'title': 'str', 'intro': 'str', 'note': 'str'},
    'explorer': {
        'id': 'slug', 'title': 'str', 'sensitive?': 'bool', 'search': 'str', 'missing': 'str',
        'note': 'str',
        'status?': _obj({'key': 'str', 'rule': ('enum', ('expiry',)), 'soonDays': 'int',
                         'label': 'str',
                         'names': _obj({'ok': 'str', 'soon': 'str', 'expired': 'str'}),
                         'legend': _obj({'expired': 'str', 'soon': 'str'})}),
        'filters?': _list(_obj({'label': 'str', 'filled': 'str'})),
        'tiles': _list(EXPLORER_TILE), 'views': _list(EXPLORER_VIEW)},
}
assert set(SECTIONS) == set(SECTION_TYPES)


def _is_num(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    return math.isfinite(v)


def _is_date(v):
    if not isinstance(v, str) or not DATE.match(v):
        return False
    try:
        date.fromisoformat(v)
    except ValueError:
        return False
    return True


# name -> (predicate, message). The message is shown with the offending value.
PRIMITIVES = {
    'str': (lambda v: isinstance(v, str), 'expected a string'),
    'num': (_is_num, 'expected a number'),
    'int': (lambda v: isinstance(v, int) and not isinstance(v, bool), 'expected an integer'),
    'bool': (lambda v: isinstance(v, bool), 'expected true or false'),
    'cell': (lambda v: isinstance(v, str) or _is_num(v), 'expected a string or a number'),
    'slug': (lambda v: isinstance(v, str) and bool(SLUG.match(v)),
             'not a slug (lowercase letters, digits and hyphens)'),
    'side': (lambda v: isinstance(v, str) and bool(SIDE.match(v)),
             'invalid side (use l, r, t or b, optionally followed by ":<coordinate>")'),
    'color': (lambda v: v in COLOR_TOKENS if isinstance(v, str) else False,
              'invalid color (use one of: ' + ', '.join(COLOR_TOKENS) + ')'),
    'date': (_is_date, 'expected an ISO date, YYYY-MM-DD'),
}


def _join(path, key):
    if isinstance(key, int):
        return f'{path}[{key}]'
    return f'{path}.{key}' if path else key


def _show(v):
    text = repr(v)
    return text if len(text) <= 40 else text[:40] + ' (truncated)'


def _check(v, spec, path, errs):
    here = path or '$'
    if isinstance(spec, str):
        ok, msg = PRIMITIVES[spec]
        if not ok(v):
            errs.append(f'{here}: {msg}, got {_show(v)}')
        return
    kind = spec[0]
    if kind == 'enum':
        if type(v) not in {type(x) for x in spec[1]} or v not in spec[1]:
            errs.append(f'{here}: invalid value {_show(v)}, expected one of {list(spec[1])}')
    elif kind == 'null':
        if v is not None:
            _check(v, spec[1], path, errs)
    elif kind in ('list', 'tuple'):
        _check_seq(v, spec, path, errs)
    elif kind == 'obj':
        _check_obj(v, spec[1], path, errs)
    elif kind == 'oneof':
        if not isinstance(v, dict):
            errs.append(f'{here}: expected an object, got {_show(v)}')
        else:
            _check(v, spec[2][spec[1](v)], path, errs)
    elif kind == 'section':
        _check_section(v, path, errs)


def _check_seq(v, spec, path, errs):
    here = path or '$'
    if not isinstance(v, list):
        errs.append(f'{here}: expected a list, got {_show(v)}')
        return
    item = spec[2] if spec[0] == 'tuple' else spec[1]
    if spec[0] == 'tuple' and len(v) != spec[1]:
        errs.append(f'{here}: expected {spec[1]} values, got {len(v)}')
        return
    for i, element in enumerate(v):
        _check(element, item, _join(path, i), errs)


def _check_obj(v, fields, path, errs):
    here = path or '$'
    if not isinstance(v, dict):
        errs.append(f'{here}: expected an object, got {_show(v)}')
        return
    names = {k.rstrip('?'): (k, k.endswith('?')) for k in fields}
    for key in v:
        if key not in names:
            errs.append(f'{here}: unknown key {key!r}')
    for name, (raw, optional) in names.items():
        if name not in v:
            if not optional:
                errs.append(f'{here}: missing required key {name!r}')
        else:
            _check(v[name], fields[raw], _join(path, name), errs)


def _check_section(v, path, errs):
    if not isinstance(v, dict):
        errs.append(f'{path}: expected an object, got {_show(v)}')
        return
    kind = v.get('type')
    if kind not in SECTIONS:
        errs.append(f'{path}.type: unknown section type {_show(kind)}')
        return
    _check_obj(v, dict(SECTIONS[kind], type=('enum', (kind,))), path, errs)


def _dupes(items, key, path, label, errs):
    seen = set()
    for i, item in enumerate(items):
        value = item[key]
        if value in seen:
            errs.append(f'{_join(path, i)}.{key}: duplicate id {value!r} in {label}')
        seen.add(value)


def _check_sizes(doc, errs):
    box = doc['map']['viewBox']
    if box[2] <= 0 or box[3] <= 0:
        errs.append('map.viewBox: width and height must be greater than 0')
    for i, n in enumerate(doc['map']['nodes']):
        for key in ('w', 'h'):
            if n[key] <= 0:
                errs.append(f'map.nodes[{i}].{key}: must be greater than 0')
    for i, step in enumerate(doc['map']['tour']):
        if step['view'][2] <= 0 or step['view'][3] <= 0:
            errs.append(f'map.tour[{i}].view: width and height must be greater than 0')


def _check_refs(doc, errs):
    nodes, flows = doc['map']['nodes'], doc['map']['flows']
    tabs = doc['tabs']
    if not tabs:
        errs.append('tabs: at least one tab is required')
    _dupes(nodes, 'id', 'map.nodes', 'nodes', errs)
    _dupes(flows, 'id', 'map.flows', 'flows', errs)
    _dupes(doc['map']['findings'], 'id', 'map.findings', 'findings', errs)
    _dupes(tabs, 'id', 'tabs', 'tabs', errs)
    _check_sizes(doc, errs)
    node_ids = {n['id'] for n in nodes}
    flow_ids = {f['id'] for f in flows}
    tab_ids = {t['id'] for t in tabs}

    def node(ref, path):
        if ref not in node_ids:
            errs.append(f'{path}: unknown node {ref!r}')

    def tab(ref, path):
        if ref not in tab_ids:
            errs.append(f'{path}: unknown tab {ref!r}')

    for i, n in enumerate(nodes):
        if 'link' in n:
            tab(n['link']['tab'], f'map.nodes[{i}].link.tab')
    for i, e in enumerate(doc['map']['edges']):
        node(e['a'], f'map.edges[{i}].a')
        node(e['b'], f'map.edges[{i}].b')
    for i, f in enumerate(flows):
        for j, e in enumerate(f['steps']):
            node(e['a'], f'map.flows[{i}].steps[{j}].a')
            node(e['b'], f'map.flows[{i}].steps[{j}].b')
    for i, f in enumerate(doc['map']['findings']):
        for j, ref in enumerate(f['n']):
            node(ref, f'map.findings[{i}].n[{j}]')
    for i, s in enumerate(doc['map']['tour']):
        for j, ref in enumerate(s.get('hl', [])):
            node(ref, f'map.tour[{i}].hl[{j}]')
        if 'tab' in s:
            tab(s['tab'], f'map.tour[{i}].tab')
        if 'flow' in s and s['flow'] not in flow_ids:
            errs.append(f'map.tour[{i}].flow: unknown flow {s["flow"]!r}')
    seen = {}
    for i, t in enumerate(tabs):
        for j, s in enumerate(t['sections']):
            path = f'tabs[{i}].sections[{j}]'
            if s['type'] == 'explorer':
                if s['id'] in seen:
                    errs.append(f'{path}.id: duplicate id {s["id"]!r} in explorer sections '
                                f'(first at {seen[s["id"]]})')
                seen.setdefault(s['id'], path)
            _check_section_refs(s, t, path, errs)


def _check_section_refs(sec, tab, path, errs):
    needs = {'flows': 'flows', 'findings': 'risks'}
    if sec['type'] in needs and tab.get('mode') != needs[sec['type']]:
        want = needs[sec['type']]
        errs.append(f'{path}: a {sec["type"]} section needs a tab with mode "{want}"')
    if sec['type'] == 'explorer':
        _check_explorer(sec, path, errs)
    if sec['type'] in ('columns', 'bars', 'stackbar', 'meters'):
        _check_chart(sec, path, errs)


def _at_least(value, low, path, errs, strict=False):
    if value < low or (strict and value == low):
        errs.append(f'{path}: must be {"greater than" if strict else "at least"} {low}')


def _check_chart(sec, path, errs):
    for key, low, strict in (('max', 0, False), ('height', 0, True), ('tickEvery', 1, False),
                             ('gap', 0, False)):
        if key in sec:
            _at_least(sec[key], low, f'{path}.{key}', errs, strict)
    for k, v in enumerate(sec.get('pad', [])):
        _at_least(v, 0, f'{path}.pad[{k}]', errs)
    width = len(sec.get('series', []))
    for i, d in enumerate(sec.get('data', [])):
        dp = f'{path}.data[{i}]'
        if 'values' in d and len(d['values']) != width:
            errs.append(f'{dp}.values: expected {width} values, one per series')
        for k, v in enumerate(d.get('values', [])):
            _at_least(v, 0, f'{dp}.values[{k}]', errs)
        if 'value' in d:
            _at_least(d['value'], 0, f'{dp}.value', errs)
    for i, part in enumerate(sec.get('parts', [])):
        _at_least(part['value'], 0, f'{path}.parts[{i}].value', errs)
    for i, item in enumerate(sec.get('items', [])):
        if not 0 <= item['percent'] <= 100:
            errs.append(f'{path}.items[{i}].percent: must be between 0 and 100')


def _check_explorer(ex, path, errs):
    views = {}
    for i, v in enumerate(ex['views']):
        vp = f'{path}.views[{i}]'
        if v['id'] in views:
            errs.append(f'{vp}.id: duplicate id {v["id"]!r} in views')
        views[v['id']] = v
        keys = [c['key'] for c in v['columns']]
        if len(set(keys)) != len(keys):
            errs.append(f'{vp}.columns: duplicate column key')
    if not any('groupOf' not in v for v in ex['views']):
        errs.append(f'{path}.views: at least one data view is required')
    for i, v in enumerate(ex['views']):
        vp = f'{path}.views[{i}]'
        if 'groupOf' in v:
            _check_group_view(v, views, vp, errs)
        else:
            _check_data_view(v, ex['id'], vp, errs)
    for i, t in enumerate(ex['tiles']):
        if 'view' in t:
            _check_tile(t, views, f'{path}.tiles[{i}]', errs)
    # Status and filters apply to the data views holding their key; one must hold it.
    data_keys = {c['key'] for v in ex['views'] if 'groupOf' not in v for c in v['columns']}
    keyed = [(ex['status']['key'], f'{path}.status.key')] if ex.get('status') else []
    keyed += [(f['filled'], f'{path}.filters[{i}].filled')
              for i, f in enumerate(ex.get('filters', []))]
    for key, where in keyed:
        if key not in data_keys:
            errs.append(f'{where}: unknown column {key!r} (no data view has it)')


def _needs(item, kind, value, needs, path, errs):
    for key in needs.get(value, ()):
        if key not in item:
            errs.append(f'{path}: {kind} "{value}" needs {key}')


def _check_tile(t, views, path, errs):
    _needs(t, 'count', t['count'], {'distinct': ('key',), 'filled': ('key',),
                                     'status': ('is',)}, path, errs)
    view = views.get(t['view'])
    if view is None:
        errs.append(f'{path}.view: unknown view {t["view"]!r}')
        return
    # The template reads a tile's key in the rows it counts: a group view's source rows.
    if 'groupOf' in view:
        view = views.get(view['groupOf'])
    if 'key' in t and view is not None and 'groupOf' not in view:
        _column(t['key'], view, f'{path}.key', errs)


def _column(key, view, path, errs):
    if key not in {c['key'] for c in view['columns']}:
        errs.append(f'{path}: unknown column {key!r} in view {view["id"]!r}')


def _check_data_view(v, explorer_id, path, errs):
    if all(c.get('hidden') is True for c in v['columns']):
        errs.append(f'{path}.columns: every column is hidden')
    rows = v['rows']
    if rows is None:
        if v.get('private') != f'{explorer_id}/{v["id"]}':
            errs.append(f'{path}.private: rows are null, expected "{explorer_id}/{v["id"]}"')
    else:
        width = len(v['columns'])
        for j, row in enumerate(rows):
            if len(row) != width:
                errs.append(f'{path}.rows[{j}]: {len(row)} cells, expected {width}')
                break
    if 'countBy' in v:
        _column(v['countBy'], v, f'{path}.countBy', errs)
    if 'max' in v:
        _at_least(v['max'], 1, f'{path}.max', errs)


def _check_group_view(v, views, path, errs):
    source = views.get(v['groupOf'])
    if source is None or 'groupOf' in source:
        errs.append(f'{path}.groupOf: unknown view {v["groupOf"]!r}')
        return
    _column(v['by'], source, f'{path}.by', errs)
    for j, col in enumerate(v['columns']):
        _needs(col, 'agg', col['agg'], {'filled': ('of',), 'status': ('of', 'is')},
               f'{path}.columns[{j}]', errs)
        if 'of' in col:
            _column(col['of'], source, f'{path}.columns[{j}].of', errs)
    if 'sort' in v and v['sort']['key'] not in {c['key'] for c in v['columns']}:
        errs.append(f'{path}.sort.key: unknown column {v["sort"]["key"]!r}')


def validate(doc):
    """Checks a parsed `map.json` against the schema 1 contract.

    Shape errors are returned first; cross-references (node, tab, flow and column
    ids, section and tab modes) are checked only when the shape is clean.

    Args:
        doc: The parsed document.

    Returns:
        A list of errors, each `"<json path>: <problem>"`. Empty means valid.
    """
    errs = []
    _check(doc, TOP, '', errs)
    if not errs:
        _check_refs(doc, errs)
    return errs


def main(argv):
    """Runs the command line: validates the file named in `argv[1]`.

    Args:
        argv: Command line, program name first.

    Returns:
        Exit status: 0 when valid, 1 when invalid or unreadable, 2 on bad usage.
    """
    if len(argv) != 2:
        print('usage: mapschema.py MAP_JSON', file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding='utf-8') as handle:
            doc = json.load(handle)
    except (OSError, ValueError) as err:
        print(f'{argv[1]}: cannot read: {err}')
        return 1
    errs = validate(doc)
    for line in errs:
        print(line)
    return 1 if errs else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
