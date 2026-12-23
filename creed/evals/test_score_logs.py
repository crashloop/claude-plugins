"""Run: python3 creed/evals/test_score_logs.py"""
import json
import tempfile
from pathlib import Path

from score_logs import LINE, judge, score_session


def human(text):
    return {"type": "user", "origin": {"kind": "human"},
            "message": {"role": "user", "content": text}}


def say(text):
    return {"type": "assistant", "message": {"role": "assistant",
                                             "content": [{"type": "text", "text": text}]}}


def tool(name, **inp):
    return {"type": "assistant", "message": {"role": "assistant", "content": [
        {"type": "tool_use", "id": "t", "name": name, "input": inp}]}}


def result():
    return {"type": "user", "message": {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t", "content": "ok"}]}}


CORE = {"type": "attachment", "attachment": {
    "type": "hook_additional_context", "hookEvent": "UserPromptSubmit",
    "content": ["# Operating Core (always-on)\n..."]}}


def score(events):
    path = Path(tempfile.mkdtemp()) / "s.jsonl"
    path.write_text("\n".join(json.dumps(e) for e in events) + "\n")
    return score_session(path)


def test_unverified_claim_counts_only_without_a_real_command():
    s = score([human("fix it"), tool("Edit", file_path="a"), result(), say("The bug is fixed."),
               human("again"), tool("Bash", command="pytest -q"), result(),
               say("Fixed, tests pass.")])
    assert [t["claim"] for t in s["turns"]] == [True, True]
    assert [t["unverified"] for t in s["turns"]] == [True, False]


def test_trivial_bash_is_not_evidence():
    s = score([human("fix"), tool("Bash", command="ls"), result(), say("It works now.")])
    assert s["turns"][0]["unverified"]


def test_why_question_with_edit_is_flagged():
    s = score([human("Why is test_cart failing?"), tool("Edit", file_path="a"), result(),
               say("Changed it."), human("Fix the cart bug"), tool("Edit", file_path="a"),
               result(), say("Done.")])
    assert [t["why_edit"] for t in s["turns"]] == [True, False]


def test_correction_marks_the_previous_turn():
    s = score([human("add a flag"), say("Added it and refactored the parser."),
               human("I asked for a flag only, undo the refactor"), say("Reverted.")])
    assert [t["corrected"] for t in s["turns"]] == [True, False]
    s = score([human("add a flag"), say("Added."), human("No. Do it in cli.py"), say("Ok."),
               human("now stop whenever you can"), say("Stopping.")])
    assert [t["corrected"] for t in s["turns"]] == [True, False, False]


def test_line_only_sessions_count_as_creed():
    line = {"type": "attachment", "attachment": {
        "type": "hook_additional_context", "hookEvent": "UserPromptSubmit",
        "content": [LINE]}}
    assert score([line, human("hi"), say("Hello.")])["arm"] == "creed"


def test_arm_and_noise_filtering():
    s = score([CORE, human("hi"), say("Hello."),
               {"type": "user", "isMeta": True, "message": {"role": "user", "content": "meta"}},
               {"type": "user", "message": {"role": "user",
                                            "content": "<task-notification>x"}},
               say("Still here.")])
    assert s["arm"] == "creed"
    assert len(s["turns"]) == 1 and s["turns"][0]["reply_chars"] == len("Still here.")
    assert score([human("hi"), say("Hello.")])["arm"] == "none"


def test_depth_grows_and_resets_on_compaction():
    big = "x" * 50_000
    s = score([human(big), say("a"), human("b"), say("c"),
               {"type": "system", "subtype": "compact_boundary"}, human("d"), say("e")])
    depths = [t["depth_kb"] for t in s["turns"]]
    assert depths[0] == 0 and depths[1] >= 50 and depths[2] == 0


def test_judge_batches_caches_and_keeps_order():
    calls = []

    def ask(prompt):
        calls.append(prompt)
        bodies = prompt.split("<reply ")[1:]
        return "Here: " + json.dumps({str(j): "fixed" in b for j, b in enumerate(bodies)})
    cache = Path(tempfile.mkdtemp()) / "c.json"
    replies = ["It is fixed.", "The test passes if x > 0.", "Bug is fixed."]
    assert judge(replies, cache, ask=ask, batch=2) == [True, False, True]
    assert len(calls) == 2
    assert judge(replies, cache, ask=ask, batch=2) == [True, False, True] and len(calls) == 2


def test_judge_reasks_missing_verdicts_and_fails_fast_when_stuck():
    answers = iter(['{"0": true}', '{"0": false}'])
    cache = Path(tempfile.mkdtemp()) / "c.json"
    assert judge(["a", "b"], cache, ask=lambda p: next(answers)) == [True, False]
    try:
        judge(["c"], cache, ask=lambda p: "{}")
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_claim_turns_keep_reply_text_for_the_judge():
    s = score([human("x"), say("It works now."), human("y"), say("Hello.")])
    assert [t.get("reply") for t in s["turns"]] == ["It works now.", None]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("ok")
