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

## Test

```sh
(cd skills/infra-map/scripts && python3 -m pytest -q)
(cd tests && npm install && node --test)   # every *.test.mjs, in headless Chrome
```

The browser tests launch Chrome from `INFRA_MAP_CHROME`, default `/usr/bin/google-chrome`:
`INFRA_MAP_CHROME=/path/to/chrome node --test`.
