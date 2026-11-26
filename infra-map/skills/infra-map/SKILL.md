---
name: infra-map
description: Build an interactive infrastructure map page (topology, data flows, risks, tables, charts, guided tour) from one map.json. Use when the user wants to map, diagram or document an infrastructure, network or estate as a shareable HTML page, or to rebuild an existing map after editing its map.json.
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

## Private data rule

`map.json`, `map-private.js` and any embedded build can hold customer data. Never commit them,
paste them into a shared place or publish them without the owner's say.
