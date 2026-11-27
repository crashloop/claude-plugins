# infra-map

Builds one self-contained, interactive HTML page that maps an infrastructure from a single
`map.json`: topology, data flows, a risk register, tables and charts, and a guided tour.

- The page is a fixed template; only `map.json` changes between maps.
- Every text field is escaped. Only `**bold**` and `` `code` `` are rendered. Colours are
  tokens from a closed list, never CSS.
- Sections marked `sensitive: true` keep their table rows out of the page. The rows go to
  `map-private.js` beside it, and the page ignores a file from another build.
- Python standard library only.

## Use

```sh
python3 -I skills/infra-map/scripts/mapschema.py map.json     # validate only
python3 -I skills/infra-map/scripts/build.py map.json         # write map.html beside it
```

Flags: `-o OUT` sets the output path, `--embed-private` puts sensitive rows inside the page,
and `--artifact` writes one self-contained file without the `html`, `head` and `body` wrapper
tags, for a host that adds them. `--artifact` implies `--embed-private`.

## What works today

Topology map, data flows, risk register, usage charts, a searchable table explorer and a
guided tour, in light and dark, on desktop and phone. The page has been checked pixel for pixel
against a hand-built page of the same content.

## Private data

Rows of a `sensitive` section never enter the page by default. They go to `map-private.js`
beside it. Keep that file and any `--embed-private` or `--artifact` output out of version
control and out of shared folders: they hold the sensitive rows in clear text.

The `map.json` contract is in `skills/infra-map/references/map-json.md`.

## Collecting

`collect.py` gathers the facts a map is built from. It reads `TARGET_DIR/target.json`, runs
read-only shell probes on each host over SSH, masks every byte on the host and writes a run
folder `TARGET_DIR/runs/<stamp>/`: one bundle per host, a coverage summary and `run.json`.

```sh
python3 -I skills/infra-map/scripts/target.py check TARGET_DIR/target.json   # validate
python3 -I skills/infra-map/scripts/collect.py TARGET_DIR --dry-run   # print, contact nothing
python3 -I skills/infra-map/scripts/collect.py TARGET_DIR             # collect
```

`--only ID` runs one probe, `--host ID` one host, `--no-outside` skips the DNS, TLS, HTTP and
port probes of public names, and `--profile deep` adds the heavy probes.

- **Read-only.** Probes write nothing on a host, change no state, start or stop no service,
  fetch nothing and run no binary found there. `probelint.py` refuses any body that could, and
  every probe passes it before it is sent. Paths in `exclude` are never read.
- **sudo logins.** Under a login that reaches root through sudo, each root probe and each
  docker call is one `sudo -n` call, which sudo logs in the host's auth log with the
  command. Nothing else is written. A root login adds no such entries.
- **Secrets.** The mask runs on the host before any byte leaves: a secret becomes `SECRET:`
  plus 12 hex digits of a salted hash, a blanked value `REDACTED`. The workstation then checks
  the run a second time. Run folders stay secret anyway: keep `runs/` git-ignored and never
  quote a bundle.
- **Adding a mask rule.** Add a row with a made-up sample to `scripts/mask/params.tsv` or
  `scripts/mask/tokens.tsv` and rerun the mask tests; see
  `skills/infra-map/references/secret-mask.md`.
- **Quarantined run.** Every run folder gets a `QUARANTINED` file before any host is
  contacted, and loses it only after a clean second check. A secret found, an error or an
  interrupt leaves it, with `quarantined: true` and a `quarantine_reason` in `run.json`.
  Readers refuse such a run. Do not open or report it: fix the rule, collect again, then
  delete the quarantined folder.
- **Stopping a run.** Ctrl-C or SIGTERM closes every host session and leaves the run
  quarantined, reason `interrupted`.

Exit codes: 0 done, 2 bad target or arguments, 3 quarantined, 4 a host was unreachable or its
stream was cut, 130 or 143 interrupted. The target file, probe format, stream protocol, run
folder and `outside.json` are in `skills/infra-map/references/collect.md`.

## Test

```sh
(cd skills/infra-map/scripts && python3 -m pytest -q)
(cd tests && npm install && node --test)   # every *.test.mjs, in headless Chrome
```

The browser tests launch Chrome from `INFRA_MAP_CHROME`, default `/usr/bin/google-chrome`:
`INFRA_MAP_CHROME=/path/to/chrome node --test`.
