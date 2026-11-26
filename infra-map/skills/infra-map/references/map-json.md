# map.json contract (schema 1)

`scripts/mapschema.py` implements this contract. `python3 -I mapschema.py MAP_JSON` prints one
error per line (`<json path>: <problem>`) and exits 1 if there are any. Unknown keys are
errors. Cross-references (node, tab, flow and column ids) are checked once the shape is clean.

`text` means a string rendered escaped with two inline marks: `**bold**` and `` `code` ``.
No HTML, CSS or script is ever accepted.

```
top      {schema: 1, meta, map, tabs: [tab]}
meta     {id: slug, title, subtitle, mapLabel, generated: ISO date, sources: [string]}
map      {viewBox: [x, y, w, h], nodes: [node], edges: [edge], flows: [flow],
          findings: [finding], tour: [step]}
node     {id, kind, x, y, w, h,
          label?, sub?            (region, group)
          t?, s?: [string]        (every other kind: title and subtitle lines)
          facts?: [text], src?: text,
          table?: {title, head: [string], rows: [[string]], note: text},
          link?: {tab: tab id, label}}
edge     {a: node id, b: node id, sa, sb, via?: [[x, y]], lb?: string, lp?: [x, y]}
          sa, sb: "l" | "r" | "t" | "b", optionally followed by ":<coordinate>"
flow     {id, name, color: token, desc, steps: [edge fields + {tx: text}]}
finding  {id, sev, p, l?, b?, t, n: [node id], fix: text, src: text}
step     {t, x: text, view: [x, y, w, h], hl?: [node id], tab?: tab id, flow?: flow id,
          prio?: priority}
tab      {id: slug, title, mode?: "topology" | "flows" | "risks", width?: integer,
          sections: [section]}
```

A slug is lowercase letters, digits and hyphens, starting with a letter or digit.
`generated` is `YYYY-MM-DD`. Node, flow, finding and tab ids are unique within their list.
Explorer section ids are unique across all tabs. `tabs` holds at least one tab. `viewBox`,
node `w` and `h`, and the width and height of a tour step's `view` must be greater than 0;
numbers must be finite. A slug, side or date followed by a newline is rejected.
A finding's `n` may be empty: clicking it then neither focuses nor zooms the map.
`finding.l` and `finding.b` are optional short strings; the template defines how they are
shown.

## Closed lists

Exported by `mapschema.py` as tuples of strings.

- `NODE_KINDS`: region, group, actor, service, dead, risk, offsite
- `SEVERITIES`: Critical, High, Medium, Low, Unrated
- `PRIORITIES`: Urgent, P0, P1, P2, P3
- `COLOR_TOKENS`: f1, f2, f3, f4, f5, ok, crit, high, med, low, unr, nogo, dead (each maps to
  the CSS variable of the same name in the template)
- `SECTION_TYPES`: heading, text, list, legend, tiles, columns, bars, stackbar, meters, note,
  flows, findings, explorer

## Sections

Every section has `type`; optional keys are marked `?`.

```
heading   {text: string, level?: 2 | 3}
text      {text, dim?: boolean}
list      {items: [text]}
legend    {items: [{label, swatch: "box"|"dead"|"actor"|"offsite"|"risk"} | {label, color}]}
tiles     {items: [{value: string, label: string, tone?: "ok"|"soon"|"expired"}]}
columns   {title, aria, series: [{label, color}], legend?: boolean,
           data: [{x: string, values: [number], muted?: boolean, tip?: string}],
           max?: number, height?: number, valueLabels?: boolean, tickEvery?: integer,
           gap?: number, pad?: [top, bottom]}
bars      {title, aria, color, max?: number, data: [{label, value: number, color?}]}
stackbar  {title, aria, parts: [{label, value: number, color}]}
meters    {items: [{label, percent: number, color, note: text}]}
note      {text}
flows     {title, intro: text}                 lists map.flows; needs a tab with mode "flows"
findings  {title, intro: text, note: text}     lists map.findings; needs mode "risks"
explorer  see below
```

## Charts

Charts are inline SVG, 360 units wide, scaled to the panel width. Each has `role="img"` with
`aria` as its label; each mark has a tooltip.

- `columns` draws one column per datum. Its `values` hold one number per series and stack
  with the last series at the bottom. A muted datum is drawn grey. Single-series columns have
  rounded corners; stacked columns do not.
  - `max` (default: the largest column total) is the value of a full-height column, `height`
    (default 150) its height in chart units.
  - `valueLabels` prints each column's total above it; `tickEvery: n` prints the `x` label of
    every n-th column (default 1).
  - `gap` (default 6) is the space between two columns; `pad` (default `[14, 18]` with value
    labels, `[6, 18]` without) is the space above and below the plot.
  - `tip` is the tooltip of every mark in the column, default `"<x>: <value>"`, or
    `"<x> <series label>: <value>"` when stacked. `legend: true` lists the series.
- `bars` draws one labelled bar per datum, coloured `color` unless the datum has its own;
  `max` (default: the largest value) is the value of a full bar.
- `stackbar` splits one bar among its `parts` by value and lists them as "label: value".
- `meters` draws a percentage bar per item, with its label, percent and `note`.
- The validator rejects negative values and options, a `height` of 0, `tickEvery` below 1,
  a `values` list whose length differs from `series`, and a `percent` outside 0 to 100.
  A `max` of 0 draws empty marks.
- A level 2 `heading` that is not the first section of its tab gets extra space above it.

## Explorer

```
explorer  {id: slug, title, sensitive?: boolean, search: string (placeholder),
           missing: text, note: text,
           status?: {key, rule: "expiry", soonDays: integer, label: string,
                     names: {ok, soon, expired}, legend: {expired, soon}},
           filters?: [{label, filled: column key}],
           tiles: [{label, value: string}
                 | {label, view: view id, count: "rows"|"distinct"|"filled"|"status",
                    key?: column key, is?: "ok"|"soon"|"expired", tone?}],
           views: [{id, label, columns: [{key, label, mono?: boolean, mark?: "filled",
                                          hidden?: boolean}],
                    rows: [[cell]], max?: integer, maxNote?: boolean, countBy?: column key}
                 | {id, label, groupOf: view id, by: column key, sort?: {key, dir: 1 | -1},
                    columns: [{key, label, agg: "key"|"rows"|"filled"|"status",
                               of?: column key, is?}]}]}
```

- A row is an array aligned with its view's `columns`. `cell` is a string, a number or `""`.
- A `hidden` column is not drawn and is left out of search and sort, but `countBy`,
  `filters[].filled` and `status.key` may name it; a data view keeps one visible column.
- `status` adds a computed status per row (`ok`, `soon`, `expired`, `none`) from the date in
  column `key`, worked out when the page opens: expired once the date has passed, soon within
  `soonDays`. It adds the status chips, row tinting and the `status` counts.
- `status.key` and each `filters[].filled` must be a column of at least one data view; status
  and filters apply only to the data views holding that column, others stay unfiltered.
- A `groupOf` view aggregates another view's filtered rows by column `by`; clicking a group
  puts its key in the search box and switches to the source view.
- `countBy` prints one summary line above the table: each distinct value of that column and
  its count.
- How the template shows an explorer:
  - Search matches any cell of a row, ignoring case. Cells render as plain text, without the
    inline marks.
  - Above a data view's table, a line says `N matches`; a `countBy` view shows its counts
    line instead. Either is followed by `, first <max> shown` when more rows match than
    `max`. `maxNote: false` (default true) drops that note, for a page that must match one
    without it; the table is still cut. Without `max`, every row is drawn.
  - Above a `groupOf` view's table: `N <label>; click one to list its <source label>`, both
    labels lower-cased, the final `s` of the first dropped when N is 1.
  - A header click sorts ascending; `rows`, `filled` and `status` columns start descending.
    Empty cells sort last either way; numbers compare as numbers. A view without `sort`
    keeps its row order; groups with equal values keep the order of their keys.
  - A status cell that is not a parsable date has status `none`.
  - Tile counts are worked out over all rows of the view, before any search or filter; only
    `rows` counts get digit grouping (`1,422`).
  - If any data view's rows are neither inline nor in a private file of this build, the
    explorer shows its title and `missing` text only.
- `tone` of a tile is one of `ok`, `soon`, `expired`.
- Validation rules:
  - An explorer has at least one data view (a view without `groupOf`).
  - A data view's `max` is at least 1.
  - A tile with `count: "distinct"` or `"filled"` needs `key`; `count: "status"` needs `is`.
    A tile's `key` is a column of the rows it counts: its view's, or for a `groupOf` view the
    source view's.
  - A group column with `agg: "filled"` needs `of`; `agg: "status"` needs `of` and `is`.
- In a data view, `rows` may be `null` only together with `private: "<section id>/<view id>"`,
  which the build writes (see Private data).

## Storage and links

- Storage keys are `infra-map:<meta.id>:theme`, `:panel` and `:colw`.
- Hash links: `#<tab id>`, `#flows=<flow id>`, `#tour=<n>`.

## Private data

When a section has `sensitive: true`, the build moves every `rows` array of its views out of
the page: the view keeps `"rows": null` and gains `"private": "<section id>/<view id>"`.
Unless embedding is requested, the rows go to `map-private.js` beside the page as
`window.INFRA_MAP_PRIVATE = {"build": "<id>", "rows": {"<key>": <rows array>}};` where
`<key>` is `<section id>/<view id>`, for example `people/people`; the page loads it with a plain
script tag. `<id>` is the first 12 hex digits of the SHA-256 of the canonical
JSON of the whole document; the page data carries the same `build` value and the template
ignores a private file whose id differs.
