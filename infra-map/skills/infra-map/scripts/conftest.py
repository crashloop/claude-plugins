"""Shared test helpers for the infra-map scripts."""
import copy
import json
from pathlib import Path

HERE = Path(__file__).parent
DEMO = HERE / 'fixtures' / 'demo' / 'map.json'


def load_demo():
    return copy.deepcopy(json.loads(DEMO.read_text(encoding='utf-8')))


def tab_with(doc, section_type):
    for tab in doc['tabs']:
        if any(s['type'] == section_type for s in tab['sections']):
            return tab
    raise AssertionError(section_type)


def explorer(doc):
    for tab in doc['tabs']:
        for sec in tab['sections']:
            if sec['type'] == 'explorer':
                return sec
    raise AssertionError('no explorer')
