# ask-all Expandable Detail Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a reader open and close longer detail under any ask-all question or option.

**Architecture:** An optional `detail` string joins the shared question spec. The terminal form keeps a set of open fold keys on the current form and draws detail inline; the browser form uses native `<details>`. Two bugs in the terminal form are fixed first, which also sets up its first tests.

**Tech Stack:** Claude Code mod hooks (TypeScript, `h()` calls, no build), `claude plugin test`, Python 3.10+ standard library.

**Spec:** `docs/superpowers/specs/2026-12-23-ask-all-detail-fold-design.md`

## Global Constraints

- No new dependencies. Lines at most 100 characters. No em-dashes, en-dashes or ellipses in prose.
- A form without `detail` draws as it does today.
- Folds start closed, open independently, and never change an answer. No hotkeys.
- Toggle labels are exactly `▸ more` and `▾ less`.
- `detail` is plain text, newlines kept, never rendered as markdown.
- Work on branch `ask-all-detail`; include the spec and this plan in the first commit. No attribution lines in commits.
- Timeouts: 60 s for `claude plugin test` (runs in about 1 s), 30 s for `validate`, 20 s for the Python check.

## Review Focus

- `detail` is empty or only whitespace: no toggle. (Task 2)
- `detail` holds `\r` or another control character, which the engine may refuse, blanking the form: strip them. (Task 2)
- A half-typed text answer when a fold is toggled: the draft survives. (Task 2)
- A second form reusing the same ids: its folds start closed. (Task 2)
- `detail` containing HTML in the browser form: shown as text. (Task 3)

---

### Task 1: Terminal tests, hidden answers and `/clear`

**Files:**
- Create: `ask-all/tests/ask-all.test.ts`
- Modify: `ask-all/hooks/register.ts` (`isShown`, `submit`, the `rows` filter, a new `session.end` hook)

**Interfaces:**
- Produces: `shownQuestions(f: Form): Question[]` in `register.ts`; `world(on): string[]` (texts submitted) and `open($, questions): Promise<mount handle>` in the test file.

- [ ] **Step 1: Write the harness and failing tests**

```ts
import { expect, test } from 'claude-code/testing'

const BAND = {
  plugin: 'ask-all', component: 'AbovePrompt', requestId: 'band', surface: 'terminal',
  viewport: { columns: 100, rows: 40 },
  props: { hasSurvey: false, isWorking: false, maxRows: 20, bodyColumns: 90,
    scroll: { offset: 0, bodyRows: 19 }, view: {} },
} as const

function world(on) {
  const sent: string[] = []
  on('session.start', () => ({ cwd: '/work' }))
  on('tool.register', () => ({ value: undefined }))
  on('session.end', ($, e) => ({ sessionId: e.sessionId ?? 'x' }))
  on('prompt.submit', ($, e) => { sent.push(e.text); return { text: e.text } })
  on('ui.render', () => ({ type: 'Text', props: {}, children: ['engine'] }))
  return sent
}

async function open($, questions) {
  await $.session.start({ surface: 'terminal', isInteractive: true, cwd: '/work' })
  await $.tool.call({ tool: 'mcp__ask-all__ask', title: 'T', questions })
  return $.ui.mount(BAND)
}

const CHAIN = [
  { id: 's', label: 'S?', type: 'single', options: ['A', 'B'], recommended: 'A' },
  { id: 'c', label: 'C?', type: 'single', options: ['X'], recommended: 'X',
    showWhen: { id: 's', eq: 'A' } },
  { id: 'g', label: 'G?', type: 'single', options: ['Y'], recommended: 'Y',
    showWhen: { id: 'c', eq: 'X' } },
]
```

Tests:
- `submits every shown answer`: open `CHAIN`, press `submit`; `sent[0]` contains `"s": "A"`, `"c": "X"` and `"g": "Y"`.
- `drops hidden answers, grandchildren included`: press `s:B`; `find({ key: 'c:X' })` and `find({ key: 'g:Y' })` are undefined; press `submit`; `sent[0]` contains `"s": "B"` and neither `"c"` nor `"g"`.
- `/clear discards the form` (and the same for `resume`): `await $.session.end({ reason })`, unmount, mount again; `find({ key: 'submit' })` is undefined.
- `another end reason keeps the form`: reason `other`; `submit` is still found.

- [ ] **Step 2: Run and see the right failures**

Run: `timeout 60 claude plugin test ./ask-all`
Expected: the hidden-answer, `clear` and `resume` tests FAIL; the other two PASS.

- [ ] **Step 3: Implement**

`shownQuestions(f)` walks questions in order and keeps one when it has no `showWhen`, or when its parent was already kept and holds the `eq` answer. It replaces `isShown`. Rendering uses it, and `submit` sends only the answers of the questions it returns. The `session.end` hook awaits `next(e)`, then for `clear` or `resume` sets `form = null` and invalidates `ui.render`, and returns the awaited result.

- [ ] **Step 4: Run again.** Same command. Expected: all PASS.

- [ ] **Step 5: Commit** `fix(ask-all): drop hidden answers and clear the form on /clear`

---

### Task 2: Folds in the terminal form

**Files:**
- Modify: `ask-all/hooks/register.ts` (`Option`, `Question`, `Form`, `SPEC`, `optionRows`, `rows`)
- Test: `ask-all/tests/ask-all.test.ts`

**Interfaces:**
- Consumes: `world`, `open`, `shownQuestions` from Task 1.
- Produces: `detail?: string` on `Option` and `Question`; `openFolds: Set<string>` on `Form`; Button keys `detail/<question id>` and `detail/<question id>/<option label>`.

- [ ] **Step 1: Write the failing tests**

```ts
const DETAILED = [
  { id: 's', label: 'S?', type: 'single', recommended: 'A', detail: 'about the question',
    options: [{ label: 'A', description: 'short', detail: 'line one\nline two' },
      { label: 'B', detail: 'about B' }, 'C'] },
  { id: 't', label: 'T?', type: 'text', detail: 'about the text' },
]
```

- `no toggle without detail`: `find({ key: 'detail/s/C' })` is undefined, and so are the toggles for details `''` and `'  \n'`.
- `opens and closes`, for `detail/s`, `detail/s/A` and `detail/t`: the toggle's `props.label` is `▸ more` and the detail Text is absent; after a press, `▾ less` and present; after a second press, as at first.
- `folds are independent`: open `detail/s/A` and `detail/s/B`; both texts are found.
- `toggling keeps answers`: input `draft` into `t` with `kind: 'change'`, press `detail/s/B` and `detail/t`, then `submit`; `sent[0]` contains `"s": "A"` and `"t": "draft"`.
- `strips control characters`: detail `'a\r\nb\u001b[31mc'` opens as a Text of `'a\nb[31mc'`.
- `a new form starts closed`: open a fold, call the tool again with `DETAILED`; the label is `▸ more`.

- [ ] **Step 2: Run.** `timeout 60 claude plugin test ./ask-all`. Expected: the new tests FAIL except `no toggle without detail`; Task 1's PASS.

- [ ] **Step 3: Implement**

- Clean a detail by removing control characters other than `\n` and `\t`; treat a result that trims to empty as absent.
- The toggle is a `Button` with `plain: true, dimColor: true`, last in the question's label row or the option's row. A press flips its key in `openFolds` and redraws.
- An open detail is a wrapped `Text` in a `Box` with `paddingLeft: 4`, directly under its row.
- Add `detail: { type: 'string' }` to both schemas, and to the tool description, exactly: `detail (question or option: longer plain text the user can expand; add it only when the one-line trade-off is not enough to decide, and do not repeat the description)`.

- [ ] **Step 4: Run again.** Expected: all PASS.

- [ ] **Step 5: Commit** `feat(ask-all): expandable detail in the terminal form`

---

### Task 3: Browser form, docs and live check

**Files:**
- Modify: `ask-all/skills/ask-all-form/scripts/ask_form.py` (`STYLE`, `_field`, `render`, module docstring)
- Modify: `ask-all/README.md`, `ask-all/skills/ask-all-form/SKILL.md`, `ask-all/.claude-plugin/plugin.json`
- Test: `ask-all/skills/ask-all-form/scripts/test_ask_form.py`

**Interfaces:**
- Consumes: the `detail` field as defined in Task 2.
- Produces: `_detail(item: dict) -> str`, the `<details>` markup, or `""` when `detail` is absent or blank.

- [ ] **Step 1: Write the failing assertions**

```python
d = render({"questions": [
    {"id": "q", "label": "Q", "type": "single", "detail": "why <b>", "options": [
        {"label": "A", "detail": "one\ntwo"}, {"label": "B", "detail": "  "}, "C"]},
    {"id": "t", "label": "T", "type": "text", "detail": "about t"}]})
assert d.count("<details>") == 3
assert "<details><summary>more</summary><div>why &lt;b&gt;</div></details>" in d
assert "</label><details><summary>more</summary><div>one\ntwo</div></details>" in d
assert "<details>" not in page
```

- [ ] **Step 2: Run.** `timeout 20 python3 ask-all/skills/ask-all-form/scripts/test_ask_form.py`. Expected: AssertionError on the count.

- [ ] **Step 3: Implement.** A question's block follows its hint; an option's block follows its `</label>`. Style `details div` with `white-space: pre-wrap` and a left indent.

- [ ] **Step 4: Run again.** Expected: `ok`.

- [ ] **Step 5: Document.** Add `detail` to the example spec in both files, to SKILL.md's field table, and one sentence to README's "What it does" on opening it by click, or Tab and Enter once the form has focus. Say in SKILL.md that a `showWhen` parent must come before its follow-ups. Add the `claude plugin test ./ask-all` command to README's Develop section. Set the version to `0.2.0`.

- [ ] **Step 6: Verify everything, in parallel**

Run `timeout 60 claude plugin test ./ask-all`, `timeout 30 claude plugin validate ./ask-all` and the Python check. Expected: 0 fail, `Validation passed`, `ok`.

- [ ] **Step 7: Live check, with the user**

In `claude --plugin-dir ./ask-all`, ask for a form of 5 questions, each with 3 options that have both a long description and a `detail`. Check that toggles stay visible beside wrapped descriptions, a form taller than the band scrolls, and Tab then Enter opens a fold. Then run `/clear` and check that the form goes away.

- [ ] **Step 8: Commit** `feat(ask-all): detail in the browser form, docs, 0.2.0`
