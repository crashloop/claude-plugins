"""Tests for build: python3 -m pytest test_build.py."""
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

import build
from conftest import DEMO, explorer, load_demo

HERE = Path(__file__).parent
TEMPLATE_DIR = HERE / 'template'
SECRET_CELL = 'demo-secret-cell-7f3a'
DATA_RE = re.compile(r'<script type="application/json" id="map-data">(.*?)</script>', re.S)


def demo():
    return load_demo()


def template():
    return (TEMPLATE_DIR / 'page.html').read_text(encoding='utf-8')


def page_data(path):
    return json.loads(DATA_RE.search(Path(path).read_text(encoding='utf-8')).group(1))


def test_page_carries_the_data(tmp_path):
    out = tmp_path / 'map.html'
    build.build(demo(), out)
    assert page_data(out)['meta'] == demo()['meta']
    assert '<title>' + demo()['meta']['title'] + '</title>' in out.read_text()


def test_text_cannot_close_the_data_script(tmp_path):
    hostile = '</script><script>alert(1)</script>'
    doc = demo()
    doc['map']['nodes'][3]['facts'] = [hostile]
    out = tmp_path / 'map.html'
    build.build(doc, out)
    html = out.read_text()
    assert hostile not in html
    inserted = 2  # the data element and the private-data tag
    assert html.count('</script>') == template().count('</script>') + inserted
    assert page_data(out)['map']['nodes'][3]['facts'] == doc['map']['nodes'][3]['facts']


def test_sensitive_rows_leave_the_page(tmp_path):
    out = tmp_path / 'map.html'
    files = build.build(demo(), out)
    assert tmp_path / 'map-private.js' in files
    assert SECRET_CELL not in out.read_text()
    assert SECRET_CELL in (tmp_path / 'map-private.js').read_text()
    view = explorer(page_data(out))['views'][0]
    assert view['rows'] is None and view['private'] == 'people/people'
    assert build.build_id(demo()) in (tmp_path / 'map-private.js').read_text()
    assert page_data(out)['build'] == build.build_id(demo())


def test_embed_private_writes_one_file(tmp_path):
    out = tmp_path / 'map.html'
    assert build.build(demo(), out, embed_private=True) == [out]
    assert SECRET_CELL in out.read_text() and 'src="map-private.js"' not in out.read_text()


def test_artifact_has_no_wrapper(tmp_path):
    out = tmp_path / 'a.html'
    build.build(demo(), out, artifact=True)
    html = out.read_text()
    for tag in ('<!doctype', '<html', '<head>', '</head>', '<body>', '</body>', '</html>',
                '<meta charset', '<meta name="viewport"'):
        assert tag not in html.lower()
    assert SECRET_CELL in html


def test_no_sensitive_section_writes_no_private_file(tmp_path):
    doc = demo()
    explorer(doc)['sensitive'] = False
    out = tmp_path / 'map.html'
    assert build.build(doc, out) == [out]
    assert 'map-private' not in out.read_text()


def test_invalid_document_is_refused(tmp_path):
    doc = demo()
    doc['schema'] = 2
    with pytest.raises(ValueError, match='schema'):
        build.build(doc, tmp_path / 'map.html')
    assert not (tmp_path / 'map.html').exists()


def test_build_is_deterministic(tmp_path):
    for name in ('a', 'b'):
        build.build(demo(), tmp_path / name / 'map.html')
    for name in ('map.html', 'map-private.js'):
        assert (tmp_path / 'a' / name).read_bytes() == (tmp_path / 'b' / name).read_bytes()


def test_template_parts_are_inlined(tmp_path):
    out = tmp_path / 'map.html'
    build.build(demo(), out)
    html = out.read_text()
    for marker, name in build.INLINE:
        assert (TEMPLATE_DIR / name).read_text(encoding='utf-8') in html
        assert marker not in html


def test_template_parts_cannot_close_their_element(tmp_path, monkeypatch):
    monkeypatch.setattr(build, 'TEMPLATE_DIR', tmp_path)
    for name in ('page.html', 'page.css'):
        (tmp_path / name).write_text((TEMPLATE_DIR / name).read_text())
    (tmp_path / 'page.js').write_text("const x = '</script>';\n")
    with pytest.raises(ValueError, match='page.js'):
        build.build(demo(), tmp_path / 'map.html')


def test_template_names_no_target():
    text = ''.join(p.read_text() for p in TEMPLATE_DIR.rglob('*') if p.is_file())
    # Names are split so the literals stay out of the repository.
    target = ['hd' + 'ds\\w*', 'up' + '6']
    names = r'\b(' + '|'.join(target) + r'|hetzner|cloudflare|players?|licen[cs]es?|serials?)\b'
    assert not re.search(names, text, re.I)


def test_build_speed(tmp_path):
    start = time.perf_counter()
    build.build(demo(), tmp_path / 'map.html')
    assert time.perf_counter() - start < 2


def test_command_line_default_output(tmp_path):
    src = tmp_path / 'map.json'
    src.write_text(DEMO.read_text(encoding='utf-8'), encoding='utf-8')
    run = subprocess.run([sys.executable, '-I', str(HERE / 'build.py'), str(src)],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert (tmp_path / 'map.html').exists() and (tmp_path / 'map-private.js').exists()
