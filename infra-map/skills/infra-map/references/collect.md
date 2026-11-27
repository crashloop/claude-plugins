# Collecting: target file, probes, stream and run folder

`scripts/collect.py TARGET_DIR` reads `TARGET_DIR/target.json`, runs the probes on each host
over SSH (or locally), masks every byte on the host, checks the result a second time on the
workstation and writes `TARGET_DIR/runs/<stamp>/`. SSH runs with agent, X11 and port
forwarding off. The outside probes (DNS, TLS, HTTP, ports of public names) run beside the
host streams, up to 8 names at once, under one 90 s deadline: a part still open then reads
`timeout`, and `net/outside.json` is always written. An HTTP read stops at the deadline
(or 60 s after it began) however slowly the peer sends.

## `target.json` (schema 1)

```
{schema: 1, id: slug,
 hosts: [{id: slug, ssh?: alias, local?: true, names?: [hostname], addresses?: [ip]}],
 domains?: [domain], profile?: "quick" | "deep",
 exclude?: [absolute path], heavy_blackout?: ["HH:MM-HH:MM"],
 outside?: {resolver?: ip (default "1.1.1.1"), ports?: [integer] (default [22, 80, 443])},
 lookups?: {osv?, crtsh?, whois?, endoflife?: boolean, geoip_db?: path},
 supplied?: [{id: slug, file?: path, statement?: string, note?: string}],
 packs?: [path]}
```

A host has exactly one of `ssh` or `local`, or neither (probed from outside only).
`lookups` and `packs` are validated and recorded, not used yet. Check a file with
`python3 -I scripts/target.py check TARGET_DIR/target.json` (no output and exit 0 when valid).

```json
{"schema": 1, "id": "lab",
 "hosts": [{"id": "web", "ssh": "web1", "names": ["www.example.org"],
            "addresses": ["192.0.2.10"]}],
 "domains": ["example.org"], "profile": "quick", "exclude": ["/home/guest"],
 "heavy_blackout": ["08:00-18:00"]}
```

`exclude` paths are never read: tree walkers prune them and file probes skip them.
Heavy probes do not start inside a `heavy_blackout` window (host local time).

## Probe file

`scripts/probes/<pack>/<name>.sh`. Header lines `# key: value`, ended by a blank line:

| Key | Values | Default |
|---|---|---|
| `id` | `<pack>.<name>`, `[a-z0-9_]+` each side, unique | required |
| `about` | one line, at most 90 characters | required |
| `scope` | `host`, `container`, `both` | required |
| `root` | `yes` (skipped without privilege), `prefer`, `no` | `no` |
| `cost` | `light`, `heavy` | `light` |
| `timeout` | seconds: 1 to 30 for light, 1 to 900 for heavy | 10, 300 |
| `mask` | `full`, `named` | `full` |
| `needs` | commands that must all exist, else `missing` | none |
| `limit` | output cap in KB, at most 1048576 | 256, 65536 |
| `sidecar` | a file in the same folder, given to the body as `$IM_SIDECAR` | none |
| `whole` | `yes` (prints whole files, logs included), `no` | `no` |

The body is POSIX `sh`. It must exit 0 on success (`|| true` after a `grep` that may find
nothing) and may exit 127 itself to report `missing`. It can use `$IM_EXCLUDE` (newline
separated paths), `$IM_PRUNE` (a ready `find` fragment, `-path X -prune -o` per path) and
`im_skip PATH` (true when PATH is under an excluded path).

`scripts/probelint.py` checks every body: no write, no state change, no network, no binary
found on the target. A log read must sit in a pipeline with an aggregator (`awk`,
`sort | uniq -c`, `wc`, `grep -c`, `head`, `tail`) and, in a light probe, a limit of at most
256 KB. `whole: yes` lifts only that log rule, for a probe that must print whole files: it
needs a stated `limit` of at most 65536 KB and `mask: full`, and every other rule still
applies.

## Stream protocol 1

`N` is a 16 hex digit nonce per run. Marker lines stand alone on a line:

```
@@IM1 N stream <tag> <target>                 target: host | container:<name>
@@IM1 N begin <probe id> <mask>
@@IM1 N end <probe id> <status> <rc> <ms> <reason>
@@IM1 N done <tag>
```

- `status`: `ok` (rc 0), `timeout` (rc 124 or 137), `missing` (a `needs` command is absent, or
  rc 126 or 127), `skipped`, `error` (any other rc).
- `reason`: `-`, `priv` (no privilege), `blackout`, `cut` (output reached `limit`).
- On the wire every record is `<tag><c>\t<data>\n`, at most 4,000 bytes, where `<c>` is `.`
  for a whole line or its last piece and `+` when more pieces follow. Tags are `S0` (host),
  `S1` and up (containers, in `docker ps` order). The merged stream is gzip-compressed when
  `pigz` or `gzip` exists on the host; the first line is the plain text `IM1 gzip` or
  `IM1 plain`.

## Run folder

```
runs/<stamp>/             stamp: UTC, YYYYMMDDTHHMMSSZ
  bundle/<host id>.txt.gz  the host's streams, marker lines kept, mux tags removed
  net/outside.json         outside probes
  coverage.json            {hosts: {<host>: {<target>: {<probe>: {status, reason, rc, ms,
                           bytes}}}}, summary: {ok, skipped, missing, timeout, error}}
  run.json                 {schema: 1, stamp, target, profile, only, hosts: [{id, reachable,
                           elapsed_s, privilege: "root" | "sudo" | "none", gzip}],
                           elapsed_s, rules: {params, tokens: sha256}, scanner, supplied:
                           [{id, sha256, bytes}], quarantined: boolean}
  QUARANTINED              present only after a hit: one line per hit
```

Everything under `runs/` is secret: keep it git-ignored and never quote it.
