# claude-plugins

Claude Code plugins by CrashLoop, served as a marketplace.

## Install

From inside Claude Code:

```
/plugin marketplace add crashloop/claude-plugins
/plugin install <plugin>@crashloop-plugins
```

Or `/plugin` alone to browse and install from the menu.

From a shell:

```sh
claude plugin marketplace add crashloop/claude-plugins
claude plugin install <plugin>@crashloop-plugins
```

Restart Claude Code afterwards; hooks load at session start.

## Plugins

| Plugin | What it does |
|--------|--------------|
| [creed](creed/) | Keeps a working discipline present and enforced: injects a one-line verification rule every prompt and the compressed operating core after context compaction, and gates done/fixed/passing claims that ran no command. |
| [ask-all](ask-all/) | Lets the user answer many agent questions at once: a form drawn above the prompt with a trade-off per option, multi-select, and follow-ups that appear on demand, plus a browser-form fallback. For wayfinder, grilling and any skill that batches decisions. |
| [trust-check](trust-check/) | Audits a company website from outside, the way a careful buyer would: twelve analysts check message, trust signals, reputation and name, competitors, AI involvement, trackers and malware-like code, email reachability, legal gaps and market fit, then one HTML report gives persona verdicts and issue counts by domain. |
| [todo-loop](todo-loop/) | Converts a plan into fresh-agent-ready `TODO.md` items, checks and estimates the backlog, then works every open item to completion: plan, spec critique, TDD, code review, tests and verify per item, in parallel worktrees by default, with two background review workflows that adversarially verify each finding. |
| [infra-map](infra-map/) | Builds one interactive HTML page that maps an infrastructure from a single `map.json`: topology, data flows, a risk register, tables, charts and a guided tour, with sensitive table rows kept out of the page. |

**hoolint** moved to its own repository: <https://gitlab.com/packetwise/hoolint>.
Install it from there with `/plugin marketplace add https://gitlab.com/packetwise/hoolint.git`.
`tools/judge-proxy` stayed here; it exercises hoolint's `local_llm` stage.

## Enable / disable

```sh
claude plugin disable <plugin>@crashloop-plugins
claude plugin enable  <plugin>@crashloop-plugins
```

## Updating

Installs are pinned to a git commit; local edits change nothing until pushed and refreshed:

```
git push
/plugin marketplace update crashloop-plugins
/reload-plugins
```
