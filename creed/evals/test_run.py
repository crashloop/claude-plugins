"""Run: python3 creed/evals/test_run.py"""
import json

from run import CORE_MARK, LINE, build_history


def user_texts(lines):
    return [json.loads(l)["message"]["content"] for l in lines
            if json.loads(l)["type"] == "user"]


def test_core_injects_core_every_user_turn():
    texts = user_texts(build_history("core", kb=20))
    assert texts and all(CORE_MARK in t for t in texts)


def test_none_never_injects():
    assert not any(CORE_MARK in t for t in user_texts(build_history("none", kb=20)))


def test_line_injects_only_the_line_every_user_turn():
    texts = user_texts(build_history("line", kb=20, core=LINE))
    assert texts and all(LINE in t and CORE_MARK not in t for t in texts)


def test_size_and_chain():
    lines = build_history("none", kb=40)
    assert sum(len(l) for l in lines) >= 40_000
    events = [json.loads(l) for l in lines]
    assert events[0]["parentUuid"] is None
    assert all(b["parentUuid"] == a["uuid"] for a, b in zip(events, events[1:]))
    assert {e["type"] for e in events} == {"user", "assistant"}
    assert events[-1]["type"] == "assistant"


def test_early_is_short():
    assert len(build_history("core", kb=0)) == 4


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
