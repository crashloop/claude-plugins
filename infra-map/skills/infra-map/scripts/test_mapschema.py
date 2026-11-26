"""Tests for mapschema: python3 -m pytest test_mapschema.py."""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

import mapschema
from conftest import explorer, load_demo, tab_with

HERE = Path(__file__).parent
DEMO = HERE / 'fixtures' / 'demo' / 'map.json'


def test_demo_fixture_is_valid():
    assert mapschema.validate(load_demo()) == []


def test_demo_covers_every_kind_and_section_type():
    doc = load_demo()
    assert {n['kind'] for n in doc['map']['nodes']} == set(mapschema.NODE_KINDS)
    used = {s['type'] for t in doc['tabs'] for s in t['sections']}
    assert used == set(mapschema.SECTION_TYPES)


@pytest.mark.parametrize('mutate, needle', [
    (lambda d: d.update(schema=2), 'schema'),
    (lambda d: d['tabs'][0]['sections'].append({'type': 'iframe'}), 'unknown section type'),
    (lambda d: d['map']['flows'][0].update(color='red'), 'color'),
    (lambda d: d['map']['flows'][0].update(color='var(--f1)'), 'color'),
    (lambda d: d['map']['edges'][0].update(a='nope'), 'unknown node'),
    (lambda d: d['map']['findings'][0].update(sev='Severe'), 'sev'),
    (lambda d: d['map']['findings'][0].update(n=['nope']), 'unknown node'),
    (lambda d: d['map']['nodes'].append(dict(d['map']['nodes'][0])), 'duplicate id'),
    (lambda d: d['map']['nodes'][0].update(kind='blob'), 'kind'),
    (lambda d: d['map']['tour'][0].update(tab='nope'), 'unknown tab'),
    (lambda d: d['map']['edges'][0].update(sa='x'), 'side'),
    (lambda d: d['meta'].update(id='Has Space'), 'slug'),
    (lambda d: d['tabs'][0].update(surprise=1), 'unknown key'),
    (lambda d: d['map'].update(viewBox=[0, 0, 10]), 'viewBox'),
    (lambda d: d['map']['tour'][0].update(flow='nope'), 'unknown flow'),
    (lambda d: d['map']['tour'][0].update(hl=['nope']), 'unknown node'),
    (lambda d: d['map']['tour'][0].update(prio='P9'), 'prio'),
    (lambda d: d['map']['nodes'][0].update(x='left'), 'x'),
    (lambda d: d['map']['flows'][0]['steps'][0].update(tx=5), 'tx'),
    (lambda d: d['meta'].update(generated='yesterday'), 'generated'),
    (lambda d: d.pop('tabs'), 'tabs'),
    (lambda d: d['tabs'].append(dict(d['tabs'][0])), 'duplicate id'),
    (lambda d: d.update(schema=1.0), 'schema'),
    (lambda d: d.update(schema=True), 'schema'),
    (lambda d: d['map'].update(viewBox=[0, 0, 0, -5]), 'viewBox'),
    (lambda d: d['map']['nodes'][0].update(w=float('nan')), 'nodes[0].w'),
    (lambda d: d['map']['nodes'][0].update(h=0), 'nodes[0].h'),
    (lambda d: d['map']['nodes'][0].update(x=float('inf')), 'nodes[0].x'),
    (lambda d: d['map']['viewBox'].__setitem__(0, float('nan')), 'viewBox'),
])
def test_invalid_documents_are_rejected(mutate, needle):
    doc = load_demo()
    mutate(doc)
    assert any(needle in e for e in mapschema.validate(doc))


def test_errors_carry_a_json_path():
    doc = load_demo()
    doc['map']['edges'][0]['a'] = 'nope'
    assert any(e.startswith('map.edges[0].a: ') for e in mapschema.validate(doc))


def test_non_dict_document_is_rejected():
    assert mapschema.validate([]) != []


def test_explorer_rows_must_match_columns():
    doc = load_demo()
    view = explorer(doc)['views'][0]
    view['rows'][0] = ['only one cell']
    assert any('cells' in e for e in mapschema.validate(doc))


def test_explorer_group_view_must_reference_existing_view_and_column():
    doc = load_demo()
    group = explorer(doc)['views'][1]
    group['groupOf'] = 'nope'
    assert any('unknown view' in e for e in mapschema.validate(doc))
    doc = load_demo()
    explorer(doc)['views'][1]['by'] = 'nope'
    assert any('unknown column' in e for e in mapschema.validate(doc))


def test_explorer_status_key_must_be_a_column():
    doc = load_demo()
    explorer(doc)['status']['key'] = 'nope'
    assert any('unknown column' in e for e in mapschema.validate(doc))


def test_explorer_filter_key_in_no_view_is_an_error():
    doc = load_demo()
    explorer(doc)['filters'][0]['filled'] = 'nope'
    assert any('unknown column' in e for e in mapschema.validate(doc))


def test_status_and_filters_may_skip_views_without_the_key():
    doc = load_demo()
    explorer(doc)['views'].append({'id': 'extra', 'label': 'Extra',
                                   'columns': [{'key': 'host', 'label': 'Host'}],
                                   'rows': [['a']]})
    assert mapschema.validate(doc) == []


def test_hidden_column_may_be_counted_filtered_and_statused():
    doc = load_demo()
    ex = explorer(doc)
    cols = ex['views'][0]['columns']
    for key in ('team', 'email', 'expires'):
        next(c for c in cols if c['key'] == key)['hidden'] = True
    assert mapschema.validate(doc) == []


def test_hidden_must_be_a_boolean():
    doc = load_demo()
    explorer(doc)['views'][0]['columns'][0]['hidden'] = 'yes'
    assert any('columns[0].hidden' in e for e in mapschema.validate(doc))


def test_a_view_keeps_one_visible_column():
    doc = load_demo()
    for col in explorer(doc)['views'][0]['columns']:
        col['hidden'] = True
    assert any('views[0].columns: every column is hidden' in e
               for e in mapschema.validate(doc))


def test_explorer_tile_view_must_exist():
    doc = load_demo()
    explorer(doc)['tiles'][1]['view'] = 'nope'
    assert any('unknown view' in e for e in mapschema.validate(doc))


def test_rows_may_be_null_when_private():
    doc = load_demo()
    view = explorer(doc)['views'][0]
    view['rows'] = None
    view['private'] = 'people/people'
    assert mapschema.validate(doc) == []


def test_flows_section_needs_a_flows_tab():
    doc = load_demo()
    tab_with(doc, 'flows')['mode'] = 'topology'
    assert any('mode' in e for e in mapschema.validate(doc))


def test_findings_section_needs_a_risks_tab():
    doc = load_demo()
    tab_with(doc, 'findings')['mode'] = 'topology'
    assert any('mode' in e for e in mapschema.validate(doc))


def test_section_color_must_be_a_token():
    doc = load_demo()
    for tab in doc['tabs']:
        for sec in tab['sections']:
            if sec['type'] == 'bars':
                sec['color'] = '#ff0000'
    assert any('color' in e for e in mapschema.validate(doc))


def test_cli_exit_status(tmp_path):
    script = HERE / 'mapschema.py'
    good = subprocess.run([sys.executable, '-I', str(script), str(DEMO)],
                          capture_output=True, text=True)
    assert good.returncode == 0 and good.stdout == ''
    doc = load_demo()
    doc['schema'] = 2
    bad_file = tmp_path / 'map.json'
    bad_file.write_text(json.dumps(doc), encoding='utf-8')
    bad = subprocess.run([sys.executable, '-I', str(script), str(bad_file)],
                         capture_output=True, text=True)
    assert bad.returncode == 1 and 'schema' in bad.stdout


def test_cli_reports_unreadable_file(tmp_path):
    script = HERE / 'mapschema.py'
    missing = subprocess.run([sys.executable, '-I', str(script), str(tmp_path / 'x.json')],
                             capture_output=True, text=True)
    assert missing.returncode == 1 and missing.stdout != ''


def test_explorer_ids_must_be_unique_across_tabs():
    doc = load_demo()
    second = copy.deepcopy(explorer(doc))
    assert doc['tabs'][1] is not tab_with(doc, 'explorer')
    doc['tabs'][1]['sections'].append(second)
    assert any('duplicate id' in e and 'explorer' in e for e in mapschema.validate(doc))


def test_long_values_are_cut_without_an_ellipsis():
    doc = load_demo()
    doc['meta']['id'] = 'X' * 200
    errors = mapschema.validate(doc)
    assert errors and not any('...' in e for e in errors)


def _first(doc, section_type):
    return next(s for s in tab_with(doc, section_type)['sections'] if s['type'] == section_type)


@pytest.mark.parametrize('section_type, change, needle', [
    ('columns', {'gap': 4, 'pad': [10, 20]}, None),
    ('columns', {'gap': -1}, 'gap'),
    ('columns', {'gap': 'wide'}, 'gap'),
    ('columns', {'pad': [10]}, 'pad'),
    ('columns', {'pad': [-1, 4]}, 'pad'),
    ('columns', {'height': 0}, 'height'),
    ('columns', {'max': -5}, 'max'),
    ('columns', {'max': 0}, None),
    ('columns', {'tickEvery': 0}, 'tickEvery'),
    ('bars', {'max': -1}, 'max'),
])
def test_chart_options_are_checked(section_type, change, needle):
    doc = load_demo()
    _first(doc, section_type).update(change)
    errors = mapschema.validate(doc)
    if needle is None:
        assert errors == []
    else:
        assert any(needle in e for e in errors), errors


def test_column_values_must_match_the_series():
    doc = load_demo()
    _first(doc, 'columns')['data'][0]['values'].append(1)
    assert any('values' in e and 'series' in e for e in mapschema.validate(doc))


@pytest.mark.parametrize('section_type, mutate, needle', [
    ('columns', lambda s: s['data'][0]['values'].__setitem__(0, -1), 'values[0]'),
    ('bars', lambda s: s['data'][0].update(value=-1), 'value'),
    ('stackbar', lambda s: s['parts'][0].update(value=-1), 'value'),
    ('meters', lambda s: s['items'][0].update(percent=101), 'percent'),
    ('meters', lambda s: s['items'][0].update(percent=-1), 'percent'),
])
def test_chart_values_stay_in_range(section_type, mutate, needle):
    doc = load_demo()
    mutate(_first(doc, section_type))
    assert any(needle in e for e in mapschema.validate(doc))


def test_charts_may_be_empty():
    doc = load_demo()
    _first(doc, 'columns')['data'] = []
    _first(doc, 'bars')['data'] = []
    _first(doc, 'stackbar')['parts'] = []
    _first(doc, 'meters')['items'] = []
    assert mapschema.validate(doc) == []


def _group_column(doc, key):
    return next(c for c in explorer(doc)['views'][1]['columns'] if c['key'] == key)


@pytest.mark.parametrize('mutate, needle', [
    (lambda d: d.update(tabs=[]), 'tabs: at least one tab'),
    (lambda d: explorer(d).update(views=[]), 'views: at least one data view'),
    (lambda d: explorer(d).update(views=explorer(d)['views'][1:], tiles=[]),
     'views: at least one data view'),
    (lambda d: explorer(d)['tiles'][3].pop('key'), 'tiles[3]: count "distinct" needs key'),
    (lambda d: explorer(d)['tiles'][4].pop('key'), 'tiles[4]: count "filled" needs key'),
    (lambda d: explorer(d)['tiles'][2].pop('is'), 'tiles[2]: count "status" needs is'),
    (lambda d: _group_column(d, 'email').pop('of'), 'columns[2]: agg "filled" needs of'),
    (lambda d: _group_column(d, 'expired').pop('of'), 'columns[3]: agg "status" needs of'),
    (lambda d: _group_column(d, 'expired').pop('is'), 'columns[3]: agg "status" needs is'),
    (lambda d: explorer(d)['tiles'][3].update(view='groups', key='rows'),
     "tiles[3].key: unknown column 'rows' in view 'people'"),
    (lambda d: explorer(d)['views'][0].update(max=0), 'views[0].max: must be at least 1'),
    (lambda d: explorer(d)['views'][0].update(max=-5), 'views[0].max: must be at least 1'),
    (lambda d: d['map']['tour'][0].update(view=[0, 0, 0, 0]),
     'map.tour[0].view: width and height must be greater than 0'),
    (lambda d: d['map']['tour'][1].update(view=[0, 0, 100, -1]),
     'map.tour[1].view: width and height must be greater than 0'),
    (lambda d: d['meta'].update(id='demo\n'), 'meta.id'),
    (lambda d: d['map']['edges'][0].update(sa='l\n'), 'sa'),
])
def test_documents_that_give_a_dead_page_or_a_wrong_number_are_rejected(mutate, needle):
    doc = load_demo()
    mutate(doc)
    errors = mapschema.validate(doc)
    assert any(needle in e for e in errors), errors


@pytest.mark.parametrize('mutate', [
    lambda d: d['map']['findings'][0].update(n=[]),
    lambda d: explorer(d)['tiles'][3].update(view='groups', key='name'),
    lambda d: explorer(d)['views'][0].update(max=1),
])
def test_edge_values_that_render_correctly_are_accepted(mutate):
    doc = load_demo()
    mutate(doc)
    assert mapschema.validate(doc) == []


@pytest.mark.parametrize('value, ok', [(False, True), (True, True), ('no', False), (0, False)])
def test_max_note_is_a_boolean(value, ok):
    doc = load_demo()
    explorer(doc)['views'][0]['maxNote'] = value
    errors = mapschema.validate(doc)
    assert (errors == []) if ok else any('views[0].maxNote' in e for e in errors), errors
