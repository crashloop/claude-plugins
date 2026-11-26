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

The `map.json` contract is in `skills/infra-map/references/map-json.md`.

## Test

```sh
(cd skills/infra-map/scripts && python3 -m pytest -q)
(cd tests && npm install && node --test render.test.mjs)   # browser, system Chrome
```
