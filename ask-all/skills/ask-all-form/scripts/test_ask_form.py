"""Self-check: python test_ask_form.py"""
from ask_form import RECEIVED, parse_answers, render

SPEC = {"title": "T", "questions": [
    {"id": "tracker", "label": "Tracker?", "type": "single", "options": [{"label": "GitHub", "description": "gh CLI"}, "Linear"],
     "recommended": "GitHub"},
    {"id": "org", "label": "Org", "type": "text", "showWhen": {"id": "tracker", "eq": "GitHub"}},
    {"id": "types", "label": "Types", "type": "multi", "options": ["a", "b"]},
]}

page = render(SPEC)
assert 'value="GitHub" checked' in page and 'gh CLI' in page and 'data-show-id="tracker"' in page
assert parse_answers(SPEC, "tracker=GitHub&org=3Craft&types=a&types=b") == {
    "tracker": "GitHub", "org": "3Craft", "types": ["a", "b"]}
assert parse_answers(SPEC, "tracker=Linear&org=stale") == {"tracker": "Linear"}
d = render({"questions": [
    {"id": "q", "label": "Q", "type": "single", "detail": "why <b>", "options": [
        {"label": "A", "detail": "one\ntwo"}, {"label": "B", "detail": "  "}, "C"]},
    {"id": "t", "label": "T", "type": "text", "detail": "about t"}]})
assert d.count("<details>") == 3
assert "<details><summary>more</summary><div>why &lt;b&gt;</div></details>" in d
assert "</label><details><summary>more</summary><div>one\ntwo</div></details>" in d
assert "<details>" not in page
for bad in (5, ["a"], {"a": 1}):
    assert "<details>" not in render({"questions": [
        {"id": "t", "label": "T", "type": "text", "detail": bad}]})
for doc in (page, RECEIVED):
    assert doc.startswith('<!doctype html><html lang="en">') and '<meta charset="utf-8">' in doc
    assert 'name="viewport" content="width=device-width, initial-scale=1"' in doc
    assert 'name="color-scheme" content="light dark"' in doc
assert '<span class="badge">recommended</span>' in page and page.count('class="badge"') == 1
assert '<span class="desc">gh CLI</span></span></label>' in page
assert page.count('class="opt"') == 4 and page.count('data-testid="question-') == 3
t = render({"questions": [{"id": "t", "label": "T", "type": "text", "hint": "e.g. <x>"}]})
assert '<legend id="q0-label">T</legend>' in t and 'aria-labelledby="q0-label"' in t
assert 'id="q0-hint">e.g. &lt;x&gt;</div>' in t and 'aria-describedby="q0-hint"' in t
assert "aria-describedby" not in page
print("ok")
