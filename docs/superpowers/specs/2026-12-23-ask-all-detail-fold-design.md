# ask-all: expandable detail

Status: approved 2026-12-23; the "other mods' bands" fix was dropped afterwards (see Fixes)

## Why

A decision line sometimes says too little to decide on. The spec has no place for more: an
option carries only a one-line `description`. The reader should open the reasoning where the
choice is made, and close it again.

## Goals

- Questions and options accept an optional `detail` string, written upfront by Claude.
- A form without `detail` draws as it does today.
- Two existing bugs are fixed (below).

Non-goals: asking Claude for more from inside the form, a side pane, folds that survive a hot
reload. Anti-goal: `detail` on self-explanatory options.

## Approaches

| Approach | Trade-off |
|---|---|
| **A. Fold in place (chosen)** | Read beside the choice, several open at once; the form grows |
| B. One shared detail area | Stable height; one detail at a time, possibly far from its option |
| C. Side pane | Most room; the largest change, more than the problem needs |

## Terminal form (`hooks/register.ts`)

    Where should state live?  ▸ more
    (*) Store (recommended)  survives restarts  ▾ less
        Writes go to disk per project. A reload keeps answers,
        but old entries need cleanup.
    ( ) Memory  simplest, lost on reload  ▸ more

- The toggle is a plain, dim Button, drawn only where `detail` is a non-empty string.
- Folds start closed and open independently. Toggling never changes an answer.
- Works by click, or by Tab and Enter once the band has focus. No hotkeys.
- `detail` is wrapped, indented plain text; newlines are kept.
- The tool description tells Claude to add `detail` wherever a choice relies on context the user
  may not have in mind, and never to repeat the `description`. (0.2.1; the first wording, "only
  when the one-line trade-off is not enough", produced no detail in a real 24-option form.)

## Browser form (`ask_form.py`)

The same field in a native `<details><summary>more</summary>`, HTML-escaped, newlines kept. An
option's block sits outside its `<label>`, so opening it does not pick the option.

## Fixes

1. **Hidden answers.** Submit drops the answer to any question not shown, including one whose
   parent is itself hidden. Rendering uses the same rule. As in the browser form, a parent
   must come before its follow-ups.
2. **`/clear`.** `session.end` with reason `clear` or `resume` discards the open form.

Dropped: keeping other mods' bands. A `claude plugin test` probe on 2.1.357 shows the engine
stacks every mod's band itself, whether or not a hook calls `next(e)`. The older docs differ.

## Tests, written first

- `ask-all/tests/ask-all.test.ts`, run by `claude plugin test`: no toggle without `detail`;
  open and close for a question and an option; answers unchanged by a toggle; one test per fix.
- `test_ask_form.py`: `detail` rendered, escaped, outside the label, absent when not given.
- `claude plugin validate ./ask-all`, then one live check with a long form.

## Left to the builder

Exact spacing and element keys. Document `detail` in `README.md` and `SKILL.md` and
bump the version to 0.2.0.
