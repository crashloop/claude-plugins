"""Self-check: python test_ask_form.py"""
from ask_form import parse_answers, render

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
print("ok")
