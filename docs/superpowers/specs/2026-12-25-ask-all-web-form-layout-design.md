# ask-all: responsive, readable browser form

Status: approved 2026-12-25

## Why

The browser form is a fixed 720px strip on wide screens and has no viewport tag, so phones shrink
a desktop layout. Descriptions run on from option names and are hard to compare.

## Approaches

| Approach | Trade-off |
|---|---|
| **A. Question left, options right (chosen)** | Uses the width; options stay in one comparable list |
| B. Options as a card grid | Fills more width; zigzag reading, uneven cards when "more" opens |
| C. Wider single column | Smallest change; long lines hurt reading |

## Design

- Page up to about 1200px, text lines capped near 70 characters, one column on narrow screens.
- Each option is a full-width clickable row: name, "recommended" badge, description on its own
  line, "more" beneath. The selected row is highlighted.
- Larger text, stronger contrast, system dark mode, visible focus, Submit always in view.
- Builder's call: a text question's `hint` is visible text, not a placeholder that vanishes.

Constraints: plain HTML and CSS in `ask_form.py`; the spec and the answer JSON do not change.

## Verification

Markup tests in `test_ask_form.py`, then a browser check at 390, 768 and 1920px, light and dark:
no horizontal overflow, hidden follow-ups stay hidden, submitted answers unchanged.
