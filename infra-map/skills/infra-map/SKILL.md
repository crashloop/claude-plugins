---
name: infra-map
description: Build an interactive infrastructure map page (topology, data flows, risks, tables, charts, guided tour) from one map.json. Use when the user wants to map, diagram or document an infrastructure, network or estate as a shareable HTML page, or to rebuild an existing map after editing its map.json, or to collect read-only, masked facts from its hosts over SSH first.
argument-hint: <path to map.json>
---

# infra-map

Turns a `map.json` into one HTML page. The contract for `map.json` is in
`references/map-json.md`; validate with `scripts/mapschema.py`.

## Build

```sh
python3 -I scripts/build.py MAP_JSON [-o OUT.html] [--embed-private] [--artifact]
```

`--artifact` writes a single file without the html, head and body wrapper tags, and embeds
private rows. `--embed-private` alone embeds them in the normal page. Without either flag, rows of
a `sensitive` section go to `map-private.js` beside the page.

## Collect

`scripts/collect.py` gathers the facts behind a map from the hosts listed in
`TARGET_DIR/target.json`. Contract and probe format: `references/collect.md`.

```sh
python3 -I scripts/target.py check TARGET_DIR/target.json
python3 -I scripts/collect.py TARGET_DIR --dry-run   # print each bootstrap, contact nothing
python3 -I scripts/collect.py TARGET_DIR [--only ID] [--host ID] [--no-outside]
```

- Before a target's first collection, ask the user whether heavy probes must avoid a time
  window (`heavy_blackout`). No answer or no window: leave the key out; heavy probes run any time.
- Probes are read-only: no write, state change, service control, fetch, or binary found on
  the target. `scripts/probelint.py` enforces it. Paths in `exclude` are never read.
- Under a sudo login each root probe (and each docker call) is one `sudo -n` call, which sudo
  logs in the host's auth log with the command; nothing else is written. Tell the user.
- Every byte is masked on the host, then checked again on the workstation. Still, never quote
  a bundle or anything under `runs/`, and keep `runs/` git-ignored.
- To mask a new form, add a row with a made-up sample to `scripts/mask/params.tsv` or
  `tokens.tsv` (`references/secret-mask.md`) and rerun the mask tests.
- Exit 3 means quarantined: a `QUARANTINED` file in the run folder, readers refuse it. Report
  only the probe, target, line and rule of each hit, never a value; fix the rule, collect
  again, then delete the quarantined folder. Exit 130 or 143: interrupted, every host
  session closed, the run quarantined (`interrupted`).

## Parse

`scripts/facts.py` turns a run folder into `RUN_DIR/facts.json`: host, container, package,
service, coverage and other facts. Contract: `references/facts.md`.

```sh
python3 -I scripts/facts.py TARGET_DIR/runs/STAMP [--strict]
```

- Exit 0 done; 2 bad arguments, an unreadable run or a quarantined run (nothing written);
  5 parse errors recorded (the facts are still written). Errors name a host, target, probe
  and line, never a value.
- `facts.json` is as secret as the bundles: never quote it.

## Private data rule

`map.json`, `map-private.js` and any embedded build can hold customer data. Never commit them,
paste them into a shared place or publish them without the owner's say.
