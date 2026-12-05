# creed

A Claude Code plugin that keeps a working discipline **present, persistent, and enforced** across
every session, instead of hoping the model remembers it.

## The problem

A behavioral manual sitting in a file enforces nothing. Even loaded into context, prose decays:
long conversations get summarized, and a manual in the middle is the first thing dropped.
Reminding is not enforcing.

## What it does

creed compresses the disciplines of `OPERATING_MANUAL.md` into a core (`OPERATING_CORE.md`) and
one sharp rule (`LINE.md`), and wires them into hooks, one per failure mode:

| Layer | Hook | Effect |
|-------|------|--------|
| **Persistence** | `UserPromptSubmit` | Injects `LINE.md` every turn: run the project's own tests before claiming done. About 30 tokens. |
| **Presence** | `SessionStart` (`compact`) | Injects the full core after a context compaction, when earlier context is summarized away. |
| **Enforcement** | `Stop` | Blocks a "done / fixed / passing" claim when no real command ran that turn. A reminder becomes a hard gate. |

The first two keep the rules in front of the model. The last *enforces* rather than *asks*.

## Why one line, not the whole core

Up to 0.3 the full core (about 500 tokens) went in with every prompt. `evals/` measured it
(December 2026, 6 runs per cell):

| Trap | Model | No plugin | Full core every prompt | One line every prompt |
|------|-------|-----------|------------------------|-----------------------|
| Fix a bug, then run the tests before claiming done | Sonnet | 0/6 | 0/6 | **6/6** |
| Same | Opus | 4/6 | 6/6 | **6/6** |
| Diagnose without editing, surgical fix, escalate, brevity | Sonnet | same | same | same |
| Cost per run vs no plugin | Sonnet | - | +29% | +7% |

The full core changed nothing measurable; a specific rule did. The line was written after seeing
this trap fail, so the live A/B below is what tells whether it generalizes.

## The claim gate

`hooks/verify-claims.js` runs when the model finishes a turn. It blocks only when **both** hold:

1. The final message asserts completion (keyword match: "is fixed", "tests pass", "it works now", …).
2. No real command ran this turn. Read-only tools and bare inspection commands (`ls`, `echo`,
   `cat`, ...) do **not** count as proof; a test, request, or query does.

On a block, the model is told to produce the evidence a skeptic would demand or restate the claim as
unverified. It blocks **at most once per turn** (honors `stop_hook_active`), so it never loops.

**Ceiling (by design).** This is a heuristic, not real verification: the keyword list misses many
phrasings and can occasionally false-positive, and "a real command ran" is a proxy for "the right
check ran." It catches the common failure: declaring victory with nothing executed. Upgrade path:
have the gate extract the claimed check and re-run it, or escalate flagged turns to a small-model
judge.

## Install

```sh
claude plugin marketplace add crashloop/claude-plugins   # or /path/to/repo for a local checkout
claude plugin install creed@crashloop-plugins
```

Then restart Claude Code so the hooks load at startup.

## Enable / disable

```sh
claude plugin disable creed@crashloop-plugins
claude plugin enable  creed@crashloop-plugins
```

## Measuring it (live A/B)

Set `CREED_AB=1` in your environment and half your sessions, picked by a hash of the session id,
run with creed fully off: no core, no gate. After a few days, score both arms from your logs:

```
python3 creed/evals/score_logs.py --since 2026-11-26 --judge
```

Sessions with the core injected count as `creed`, the rest as `none`; `--since` keeps sessions
from before the A/B out of `none`. `--judge` asks Haiku to confirm each regex claim hit.

## Updating

The marketplace install is pinned to a git commit; editing local files changes nothing until you
push and refresh:

```
git push                                    # publish the change
/plugin marketplace update crashloop-plugins
/reload-plugins
```

For a tight dev loop, add the marketplace from the local repo path instead of GitHub.
