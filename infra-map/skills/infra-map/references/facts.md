# facts.json contract

`scripts/facts.py RUN_DIR` reads a run folder (`references/collect.md`) and writes
`RUN_DIR/facts.json`, mode 0600. It is secret like the bundles: never quote it.

```sh
python3 -I scripts/facts.py RUN_DIR [--lookups] [--refresh] [--previous STAMP] [--strict]
```

Exit 0 done; 2 bad arguments, an unreadable run or a quarantined run (nothing written);
5 parse errors recorded (facts still written). `--strict` re-raises parser exceptions.
`--lookups` runs the lookups `target.json` enables (§ "Lookups"); `--refresh` ignores their
cached answers. Without `--lookups` every `lookups` entry is `off`.
After `facts.json` it writes `RUN_DIR/changes.json` (§ "changes.json"), mode 0600.

## changes.json (schema 1)

`scripts/changes.py`; `sort_keys`, `indent=1`, secret like `facts.json`:

```
{schema: 1, run: stamp, previous: stamp|null, added: [id], removed: [id],
 changed: [{id, fields: [{path, old, new} | {path, added, removed, added_count,
                                             removed_count}]}]}
```

- The previous run is the `--previous STAMP` folder beside `RUN_DIR`, else the latest
  folder named by an earlier stamp (`YYYYMMDDTHHMMSSZ`) with a readable `facts.json` of the
  same schema and no `QUARANTINED`. A `--previous` stamp naming no such run exits 2 with
  nothing written. With no previous run, `previous` is null and every list is empty.
- Ids sorted; only `data` is compared, never `src`. `path` is dotted under `data`
  (`smart.health`); objects are walked key by key, a missing or null object counts as `{}`.
- A list field is compared as a multiset (order alone is no change): `added` in the new
  list's order, `removed` in the old one's, at most 50 each; the counts are exact. A missing
  or null list counts as `[]`. Any other difference is `{path, old, new}` (absent is null).
- `NOISE` (counters, not changes): types `metric` and `connection` entirely; `coverage`
  compares only `status` (`ONLY`) but its facts still count as added or removed; fields
  `host.uptime_s`, `host.load`, `host.clock`, `host.mem_bytes`, `container.cpu_pct`,
  `container.mem_bytes`, `container.size_rw`, `interface.rx_bytes`, `interface.tx_bytes`,
  `process.count`, `process.cpu_pct`, `process.mem_bytes`, `log_summary.bytes`,
  `log_summary.last`, `log_summary.lines`, `log_summary.traffic`, `filesystem.used`,
  `filesystem.avail`, `filesystem.inodes_used`, `disk.smart.power_on_hours`,
  `disk.smart.temperature`. Lookup facts compare like others.

## Expectations (schema 1)

`scripts/expect.py` checks a hand-written list, kept with the target, against `facts.json`:

```sh
python3 -I scripts/expect.py FACTS_JSON EXPECT_JSON [--json OUT]
```

```
{schema: 1, baseline: "YYYY-MM-DD", items: [{id: slug, label, fact?: fact id |
 select?: {type, scope?, where?: {data path: value}}, field?: dotted data path, expect,
 match?: "equal" (default) | "prefix" | "contains" | "at_least" | "count_equal" |
 "count_at_least", reach?: "out", reason?}]}
```

- Each item has exactly one of `fact` or `select`, except `reach: "out"` (never checked,
  reported `out of reach`). Ids are unique slugs `[a-z0-9][a-z0-9._-]*`; `expect` is
  required unless out of reach. Paths are dotted through objects only (`os.version_id`).
- `select.scope` is compared with the scope of each fact's `src.host` and `src.target`
  (`web`, `web/app`); a fact without `src.host` has none. `where` values are equal.
- Without `field` the compared value is the number of selected facts (`equal` or
  `at_least`, number `expect`); 0 selected with `expect` above 0 is `missing`.
- With `field`: nothing selected, or a selected fact without the field or with it null,
  is `missing`; every selected value matching is `matched`; any other is `drifted`.
  `expect` must not be null. `prefix` needs a string `expect` and a string value;
  `contains` holds an equal element (list) or a substring (string); `at_least` compares
  numbers; `count_equal` and `count_at_least` compare the length of a list value with a
  number `expect` (any other value drifts). Booleans never equal numbers.
- Result per item `{id, label, status, found, expect}`, status `matched`, `drifted`,
  `missing` or `out of reach`; `found` is the value (`fact`), the list of values in id
  order (`select`), the count (no `field`) or null; a count match shows list lengths.
- The printed table shows status, id and label (and the reason when out of reach), then
  counts per status; never `found`. `--json OUT` writes the results, mode 0600: secret,
  keep it under `runs/`. Exit 0 checked; 1 an item is `missing`; 2 bad arguments, an
  unreadable file or a malformed spec (one `<item id>: <problem>` line each on stderr,
  `items[N]` for an item without a usable id, `spec` for the document; nothing checked).

## Document (schema 1)

`sort_keys`, `indent=1`:

```
{schema: 1, target: id, run: stamp, collected: "YYYY-MM-DDTHH:MM:SSZ", profile,
 hosts: {<host id>: {reached: boolean, privilege: "root"|"sudo"|"none"|null}},
 facts: {<fact id>: {type, src, data: {...}}},
 errors: [{host, target, probe, line: integer|null, error: string}],
 lookups: {<osv|endoflife|crtsh|whois|geoip>: {status: "ok"|"cached"|"error"|"off",
           fetched: ISO|null, error: string|null, queries: integer}}}
src: {host?, target?: "host"|"container:<name>", probes?: [probe id],
      outside?: true, lookup?: name, supplied?: true}
```

- `collected` is the run's stamp; all probes of a run share it. Per-probe durations are in
  the `coverage:` facts.
- `error` is an exception class name or a parser's fixed text, never a value. `host` and
  `target` are null for an error of the outside pass.
- `target.json` is read from `RUN_DIR/../../target.json` (runs live at
  `TARGET_DIR/runs/<stamp>/`).

## Ids

`<type>:<scope>/<key segments>`. Scope is `<host>` or `<host>/<container>`; types without a
host start at the key. Key segments are percent-encoded except `A-Za-z0-9._~:@+=,-`; a final
absolute path is kept as written: `mount:web/app//var/www`. Each type has a fixed number of
key segments (`facts.TYPES`); `fact_id` raises on another number. A probe reading a set of
files is keyed by its main file (`log_summary:S//var/log/auth.log`).

## Driver

- Hosts by id; per host the `host` target first, then containers by name; per target
  `base.identity` first (the clock), then `base.listeners`, then the other probes by id.
  `net/outside.json` (when present) and supplied inputs after all hosts.
- A section whose status is not `ok` is still parsed when it has text. Its coverage fact has
  `partial: true` when reason is `cut`, status `timeout`, or the stream ended inside it.
- Merging: several probes may feed one fact. `merge` sets data keys (nested objects key by
  key) and appends the probe to `src.probes`; one key set to two values raises.
- A parser raises `ParseError(line, what)` with fixed text; any other exception is recorded
  by class name. The section's facts added before it stay.
- Log times are host-local `YYYY-MM-DDTHH:MM:SS` without offset. `HostClock.syslog_time`
  gives a syslog stamp the latest year that does not put it more than a day after the
  clock that `base.identity` read (later probes run after it). A container uses its own
  identity clock, else the host's.
- After a host's targets are parsed, each `container:H/C` fact whose `container:C` target
  exists and has no `streamed` key gets `streamed: true`.

## Facts the core writes

- `host:H`: reached (`run.json`), names, addresses (`target.json`); for every host of
  `target.json`, outside-only too
- `coverage:S/<probe>`: status, reason, rc, ms, bytes, parsed (`ok`, `none`, `error`),
  partial, notes; for each section and each `coverage.json` entry
- `supplied:<id>`: statement, note, file (`target.json`), sha256, bytes (`run.json`); null
  when absent

`notes` holds every part header containing `unsupported`, `not read`, `not queried` or
`skipped`, then each `ctx.note(text)` of the parser.

## Record types

`S` is the scope. Fields are the minimum; each parser module lists what it fills below.

- `host:H`: reached, names, addresses, hostname, os {id, version_id, pretty}, kernel
  {release, version, machine}, boot, uptime_s, cores, mem_bytes, swap_bytes, load [3], zone,
  utc_offset, clock, tools {name: path or null}, sysctl {}, nameservers, default_route
- `container:H/C`: name, image, image_id, state, created, started, restart, networks {name:
  ip}, ports [{host_ip, host_port, port, proto}], mounts [{type, source, destination, rw}],
  env_names, size_rw, cpu_pct, mem_bytes, os, streamed
- `image:H/<12 hex>`: tags, size, created (always null), containers
- `volume:H/<name>`: size, links
- `network:H/<name>`: driver, subnet, gateway, containers
- `docker:H`: client, server, components {}, daemon {}
- `interface:S/<name>`: addresses [cidr], state, rx_bytes, tx_bytes
- `listener:S/<proto>/<port>`: proto, port, addresses [], process, user
- `connection:S/<process>/<peer>/<side>/<port>`: process, peer, side, port, count
- `firewall:S/<tool>/<table>/<chain>`: tool, table, chain, policy, rules [text]
- `package:S/<name>`: version, source, source_version, status, manager
- `pkg_history:S`: events [{start, end, command, install, upgrade, remove}]
- `user:S/<name>`: uid, gid, home, shell, can_login, groups [], empty_password
- `sudoers:S`: rules [{file, line}], changed {file: time}
- `key:S/<fingerprint or ->/<file#line>`: file, owner_uid, user, type, bits, fingerprint,
  options
- `sshd:S`: running, settings {}
- `login:S/<user>/<method>/<source>`: user, method, source, count
- `log_summary:S//<path>`: kind, files, bytes, first, last, lines, counts {}, traffic {}
- `sessions:S`: files [{path, bytes, modified}], logins [{user, tty, source, start, end}],
  current []
- `history:S//<path>`: owner_uid, bytes, modified, lines []
- `job:S/<kind>/<12 hex of sha256 of source and line>`: kind (cron, timer, at, anacron),
  schedule, user, command, file
- `unit:S/<manager>/<name>`: manager, state, enabled, command, user, packaged
- `process:S/<user>/<command>`: user, command, count, cpu_pct, mem_bytes
- `metric:S/<name>`: name, values {}
- `disk:H/<name>`: size, model, serial, rotational, children [], smart {health,
  power_on_hours, reallocated, pending, uncorrectable, temperature, errors, self_test}
- `array:H/<name>`: level, state, size, devices [{name, state}], degraded, sync,
  kernel_lines []
- `lvm:H/<vg>`: size, free, pvs [], lvs [{name, size}]
- `mount:S//<path>`: source, fstype, options
- `filesystem:S//<path>`: source, fstype, size, used, avail, inodes, inodes_used
- `dir_size:S//<path>`: bytes
- `file_summary:S`: files, bytes, by_folder {}, largest [], newest []
- `nginx:S`: version, configure [], files []
- `vhost:S/<12 hex of file and line>`: file, listen [], names [], root, ssl,
  ssl_certificate, ssl_certificate_key, proxy_pass [], fastcgi_pass [], locations [],
  includes []
- `certificate:S//<path>`; outside `certificate:<name>/<address>`: subject, issuer,
  not_before, not_after, names, sha256, key_mode, key_owner
- `php:S`: version, modules [], settings {}, pools [{name, listen, user}]
- `mysql:S`: version, schemas {name: bytes}, total_bytes, engines {}, largest [],
  remote_accounts [], counters {}, credentials_needed; through the `db.pl` sidecar also
  tables_no_pk [], myisam [], accounts [], replica [], digests [], endpoint, identity,
  credential {kind, file}, failed_logins, not_queried
- `rabbitmq:S`: version, vhosts [], users, queried, reason, user_list [{name, tags}],
  queues [], queues_total, nodes [], connections, endpoint, identity {cluster_name, node},
  credential {kind, file}, failed_logins
- `redis:S`: version, run_id, role, used_memory, used_memory_peak, maxmemory,
  maxmemory_policy, persistence {}, keyspace {db: {keys, expires}}, connected_clients,
  slowlog_len, config {}, requirepass_set, endpoint, identity (run_id), credential,
  failed_logins
- `postgres:S`: the socket or loopback PostgreSQL server (`svc.postgres`): version, databases
  [], total_bytes, largest [], tables_no_pk [], roles [], hba, settings {}, activity {},
  replication_slots [], statements, plus endpoint, identity, credential and failed_logins
- `db_remote:S/<engine>/<host>:<port>`: a database or broker reached over a docker network
  (any `## endpoint` of the `db.pl` sidecar that is not a socket or loopback address; those
  fill `<engine>:S`). The engine's data fields, plus endpoint, identity, credential
  {kind, file} (never the secret) and failed_logins. Key rule, the same for every engine
  (`services._db_remote_key`): `<host>` is the host the config wrote for that endpoint
  (`db`, so a container restart on a new address keeps the id), else the address's host
  (IPv6 in brackets); a second local server keyed by its address, a socket by its path;
  a second address under one key is a coverage note, not a second fact
- `vpn:S//<config path>`: proto, port, dev, server, options {}, hooks {}, status, clients,
  bytes_received, bytes_sent, running
- `rsyncd:S`: log_file, modules [{name, path, read_only, auth, hosts_allow}], secrets
  [{path, mode}]
- `check:S/<probe id>`: items [], count
- `webroot:S//<path>`: php_files, php_recent, php_in_upload, hashes {path: sha256}
- `coverage:S/<probe id>`: status, reason, rc, ms, bytes, parsed, partial, notes []
- `hostname:<name>`: zone, addresses [], allowed, not_probed
- `dns:<name>/<type>`: values [], resolver, nameserver, agree
- `http:<name>/<address>/<scheme>`: status, location, server, title, hsts, cookies [],
  body_bytes, body_sha256
- `port:<address>/<proto>/<port>`: state, source ("listed", "inside")
- `supplied:<id>`: statement, note, file, sha256, bytes
- `vuln:S/<source package>/<vuln id>`: package, version, id, aliases [], summary, severity,
  priority, fixed, fixed_pro, published, ecosystems
- `support:S/<product>`: product, version, cycle, lts, eol, eol_from, eoas_from, eoes_from,
  latest, reason
- `ct_name:<name>`: wildcard, first_seen, last_seen, certificates, in_target
- `whois:<address or domain>`: kind ("address", "domain"), netname, org, country, cidr, asn,
  registrar, expires, nameservers []
- `geo:<address>`: country, subdivision, city

`check:` items: each printed row is `{part: <part title>, text: <line>}`, plus named fields
where the row has a fixed shape; a part holding one number (`## count`, `## total`) becomes
`values {<part title>: int}` of the check fact instead of an item.

## Writing a parser

A module `scripts/parsers/<name>.py` registers one function per probe id; exactly one
module registers each id:

```python
from facts import ParseError, parts
from parsers import parser


@parser('base.example')
def example(section, ctx):
    for part in parts(section.text):
        ...
        ctx.add('metric', (name,), {'name': name, 'values': values})
```

Tests: `scripts/test_parse_<name>.py`, fixtures `scripts/fixtures/sections/<probe
id>[.<variant>].txt` (made-up data in the probe's output shape), with the conftest helpers
`section`, `fixture_text`, `parse_sections` and `make_run`.

## Parser modules

One line per module: the probes it registers and the fields it fills.

- `outside` (no probe; `net/outside.json` via `parse_outside`): `hostname` zone {name,
  server, address}, addresses, allowed, not_probed, skipped, timeout, error?; `dns` values,
  resolver, nameserver, agree; `certificate:<name>/<address>` the TLS fields with key_mode
  and key_owner null, or {error}; `http` every `outside.json` field, or {error}; `port`
  state or error, source `listed` (outside probes) or `inside` (`inside_ports`, any proto,
  state may be `not tested`); `coverage:outside/outside` notes hold timeouts by part, a
  whole-run error class and an inside-port pass error class.
- `jobs`: `base.cron` → `job:S/cron/<12 hex of file and line>` (kind, schedule verbatim,
  user, command, file, copies), `check:S/base.cron` items (variables: file, name; unread
  lines: file; listings: mode, uid, bytes, modified, path; access: uid, mode, bytes, path);
  `base.timers` → `job:S/timer/<12 hex of unit>` (kind, schedule, user, command, file all
  null but kind; next, last, unit, activates), `job:S/at/-` (count; absent without atq),
  `job:S/anacron/<12 hex of line>` (kind, schedule, delay, name, user, command, file,
  copies), `check:S/base.timers` items (anacron variables: name); `base.units` →
  `unit:S/systemd/<name>` (manager, state, active, load, description, enabled);
  `base.unowned_units` → `unit:S/systemd|sysv/<name>` (manager, packaged false, file,
  modified), `check:S/base.unowned_units` items (other files: path, modified; rc.local);
  `svc.supervisor` → `unit:S/supervisor/<program>` (manager, command, user, autostart,
  file, state, processes), `check:S/svc.supervisor` items (file, section).
- `parsers/docker.py`: `docker.containers` (container name, image, state, streamed),
  `docker.inspect` (image_id, created, started, restart, networks, ports, mounts; note
  `inspect line dropped`), `docker.layers` (size_rw), `docker.stats` (cpu_pct, mem_bytes),
  `docker.env` (env_names, never values), `docker.df` (image tags, size, created null,
  containers; volume size, links), `docker.networks` (network driver, subnet, gateway,
  containers), `docker.version` (docker client, server, components, daemon; notes
  `daemon.json not read`, `daemon.json not JSON`). A container key is absent when its probe
  did not report that container. `published_ports(facts, host)` gives `(host_ip, proto,
  host_port)` of running containers.
- `storage` (base.mounts, base.blockdev, storage.smart, storage.mdstat, storage.md_detail,
  storage.lvm, storage.swap, deep.du): `mount` source, fstype, options (a path mounted
  twice keeps the last); `filesystem` source, fstype, size, used, avail, inodes,
  inodes_used (df KB to bytes, `-` to null); `disk` size, model, serial, rotational,
  children [{name, type, size, fstype, mountpoint, parent}] (lsblk JSON only), smart
  {state (`read`, `standby`, `unavailable`), health (`passed`, `failed`), power_on_hours,
  reallocated, pending, uncorrectable, temperature, errors, self_test, NVMe media_errors};
  `array` level, state, size, devices [{name, state}], degraded, sync (mdstat), detail
  {state, raid_devices, active_devices, working_devices, failed_devices, spare_devices,
  uuid, members [{number, raid_device, state, device}]}, kernel_lines (md_detail);
  `check:S/storage.md_detail` kernel lines of no listed array; `lvm` size, free, pvs
  [{name, size, free}], lvs [{name, size, attr}]; `metric:S/swap` values {total_bytes,
  free_bytes, devices [{name, size, used}], fstab []}; `host.swap_bytes`; `dir_size`
  bytes (the deeper start wins a shared path)
- `system`: `base.identity` → `host:H` hostname, hostname_file, os {id, version_id, pretty},
  kernel {release, version, machine}, boot, uptime_s, cores, zone, utc_offset, clock (in a
  container `container:H/C` hostname, os, zone, utc_offset, clock); `base.tools` → tools;
  `base.sysctl` → sysctl {dotted /proc/sys path: value, tcp_sockets}; `base.cpu_mem` → load,
  mem_bytes (container: mem_total_bytes), `metric:S/top` {by_cpu, by_mem: [{pid, user, cpu,
  mem, rss_bytes, command}]}; `base.proc_census` → `process:S/<user>/<command>` {user,
  user_kind, command, count}, `metric:S/processes` {total}; `base.net_counters` →
  `interface:S/<name>` rx_bytes, rx_packets, tx_bytes, tx_packets; `base.monitoring` →
  `metric:S/time_sync` {services, synchronized, sources}, `metric:S/vnstat` (JSON),
  `check:S/base.monitoring` items (+ name, running, path); `base.logs` →
  `log_summary:S//<folder>` {kind folder, files, bytes, first, last (UTC)},
  `metric:S/logrotate` {rotate, frequency, compress, files}, `metric:S/journald` {key: value};
  `base.modules`, `pam`, `preload`, `startup`, `local_bin` (+ path), `tmp` (+ path),
  `deleted_exe` (+ pid, exe, args), `hidden_pids` (+ pid), `empty_pw` (+ user) →
  `check:S/<probe id>` {items, count, values}; `base.empty_pw` → `user:S/<name>`
  empty_password.
- `network`: `base.addresses` → `interface` {addresses [cidr], state (null from /proc)},
  `nameservers` and `default_route` {gateway, dev} on `host:H` (host) or `container:H/C`;
  `base.listeners` → `listener` {proto, port, addresses, process, user (always null)}
  (also reads ss rows with Netid and State glued, `tcpLISTEN`);
  `base.connections` → `connection` {process (null when unknown, key `-`), peer, side,
  port, count}; `base.firewall` → `firewall` {tool, table, chain, policy, rules}, ufw adds
  `active` (chain null, key `ufw/status/-`); counters are stripped from iptables and nft
  text. `listener_ports(facts, scope)` gives sorted `(address, proto, port)` binds.
- `services` (`svc.nginx`, `svc.weblogs`, `svc.tls_files`, `svc.php`, `svc.mysql`,
  `svc.rabbitmq`, `svc.openvpn`, `svc.rsyncd`; reads nginx text with `nginxconf`):
  `nginx` product, version, configure, files; `vhost` file, line (within the file's
  printed text), listen, names, root, ssl, ssl_certificate, ssl_certificate_key,
  proxy_pass, fastcgi_pass, locations, includes; `log_summary` (kind `web`) files [{path,
  bytes, modified}], bytes, first, last, lines (null), counts {}, traffic {};
  `certificate` subject, issuer, not_before, not_after (UTC `Z`), names ([] on disk), and
  from `svc.tls_files` also sha256 (hex, lower case), link, key_file, key_mode (`0600`),
  key_owner and key_group (ids), key_state (listed, excluded, absent, unreadable), or
  key_only true on a key no vhost pairs; `php` version, modules, settings {cli, <ini
  file>: {}}, cli_ini, pools [{name, listen, user, ini, file}]; `mysql` version, schemas,
  total_bytes, engines {engine: tables}, largest [{schema, table, engine, rows,
  data_bytes, index_bytes}], remote_accounts [{user, host}], counters, settings,
  credentials_needed, credential_files {path: state} (queried fields null when
  credentials are needed); through the `db.pl` sidecar (the first socket or loopback
  server; every other server fills `db_remote:S/mysql/<host>:<port>` with the same fields but
  credential_files) largest (200) adds free_bytes, collation, created, updated (server
  time, no offset), plus tables_no_pk [{schema, table, engine}], myisam [{schema, table}],
  accounts [{user, host, plugin, locked, password_expired, empty_password, super, grant,
  file}] (remote_accounts derived), replica [{source_host, source_port, io_running,
  sql_running, last_errno, seconds_behind}] ([] when not a replica, null when not read),
  digests [{schema, text, calls, total_ms, mean_ms}] (top 20), endpoint, identity
  (`server_uuid`, MariaDB `server_uid`), credential {kind, file}, failed_logins and
  not_queried (the sidecar's reason); fields a server did not answer stay null;
  `rabbitmq` (and `db_remote:S/rabbitmq/<host>:<port>` for a server
  that is not local) from the `db.pl` management API output: queried (an API reply was
  read), reason (the `not queried` reason), version, vhosts [name], users (count),
  user_list [{name, tags []}], queues [{name, vhost, messages, consumers, durable, state,
  memory}] (top 500 by messages), queues_total, nodes [{name, running, mem_used,
  mem_limit, mem_alarm, fd_used, fd_total, disk_free, disk_free_limit, disk_free_alarm,
  uptime}], connections (count), endpoint, identity {cluster_name, node}, credential
  {kind, file} or null, failed_logins; a field is null when its part was not read
  (`## users not read: http 403`), and no fact is made when RabbitMQ is absent; `vpn`
  proto, port,
  dev, server, options {client-to-client, duplicate-cn, topology}, hooks {directive:
  script}, status, certificates, clients, bytes_received, bytes_sent, running (null
  without pgrep); `rsyncd` log_file, modules [{name, path, read_only, auth, hosts_allow,
  secrets_file, file}], secrets [{path, mode, state}].
  `svc.postgres` (the `db.pl` sidecar's query output) → `postgres:S` for the socket or
  loopback server (the first queried one; other local ones in other_endpoints) and
  `db_remote:S/postgres/<host>:<port>` for each other one: endpoint, identity
  (`system_identifier`), credential {kind, file}, failed_logins, queried, reason (the
  `not queried` text), partial (cut by a timeout), not_tried [{kind, file, reason}],
  other_endpoints [{endpoint, queried, reason, failed_logins}], notes (fixed texts such as
  `role passwords not read`, `pg_hba not read`, `statements not read`, `<part>: client
  error`), scrubbed, version (`16.4`), databases [{name, bytes (null without CONNECT),
  allow_connections, template}], total_bytes, roles [{name, superuser, login, replication,
  password_set (null when not read)}], hba [{line, type, databases, users, address,
  netmask, method, error}], settings {name: {setting, unit}}, activity {state or `none`:
  count}, replication_slots [{name, type, active, database}], statements (top 20 by total
  time) [{calls, total_ms, mean_ms, query}], schemas [{database, schema, tables, bytes}],
  largest (200) [{database, schema, table, bytes, live_rows, dead_rows, seq_scan,
  idx_scan, last_autovacuum, last_analyze (UTC `Z`)}], tables_no_pk (200) [{database,
  schema, table}], databases_not_read [{name, reason}]; `db_remote` adds engine and name.
  A field the sidecar did not print is null.
  `svc.redis` (db.pl output) → `redis:S` for the first socket or loopback server, else
  `db_remote:S/redis/<host>:<port>` (+ engine, local): endpoint, name (as a config wrote it),
  queried, reason (of `redis not queried`), identity (run_id), credential {kind, file},
  failed_logins, requirepass_set (true after `-NOAUTH`, false when `none` worked, null when
  unknown), version, run_id, mode, role, uptime_s, config_file, connected_clients,
  used_memory, used_memory_peak, maxmemory, maxmemory_policy, persistence {save,
  appendonly, aof_enabled, rdb_last_save (host-local), rdb_last_bgsave_status,
  rdb_changes_since_last_save, aof_last_write_status}, keyspace {db: {keys, expires}},
  stats {blocked_clients, connected_slaves, evicted_keys, expired_keys, keyspace_hits,
  keyspace_misses, rejected_connections, total_connections_received}, slowlog_len, config
  {the 8 CONFIG GET keys; null when `config not read`}, not_tried [{kind, file, reason}],
  scrubbed. Unread fields are null.
- `packages`: `base.packages` → `package:S/<name>` (arch suffix kept) {version, source,
  source_version, status, manager (`dpkg`, `apk`)}, a row the mask cut skipped with a
  note; `base.pkg_history` → `pkg_history:S`
  {files, events [{start, end (null when cut), command, requested_by, install, upgrade,
  remove, purge, downgrade, reinstall (entry counts), error (bool)}]}.
- `access`: `base.accounts` → `user:S/<name>` {uid, gid, home, shell, can_login, groups
  (printed groups by member or primary gid)} (shell and can_login null, with a note, when
  the mask replaced the shell), `empty_password` only from `base.empty_pw`;
  `base.sudoers` → `sudoers:S` {rules [{file, line (rule text)}], changed {file: time},
  modes {file: {uid, gid, mode}}}; `base.ssh_keys` → `key:S/<fingerprint or ->/<file#line>`
  {file, line, owner_uid, user, type, bits, fingerprint, options} (note `unknown key
  line`); `base.sshd` → `sshd:S` {installed, running (null without pgrep), settings
  (lowercase keys, repeated keys as lists)} (note `unread sshd -T line`); `base.auth_log` →
  `login:S/<user>/<method>/<source>` {user, method, source, count},
  `log_summary:S//var/log/auth.log` {kind `auth`, files and bytes null, first, last,
  first_format and last_format (`syslog`, `raw`), lines, counts {failed {"<result>
  <method>": n}, sources, top_sources [{source, count}], top_users [{user, count}]},
  traffic {}}; `base.sessions` → `sessions:S` {files [{path, bytes, modified}], logins
  [{user, tty, source, start, end, end_state}], current [{user, tty, start, idle, pid,
  source}]} (notes `no last`, `unread last line`, `unread who line`); `base.histories` →
  `history:S//<path>` {owner_uid, bytes, modified, lines}.
- `deep`: `deep.filelist` → `file_summary:S` {files, bytes (regular files), rows, entries
  and errors (trailer; null and note `no END trailer: the list was cut` without it), types
  {row type: n}, by_folder {"/a/b": {files, bytes}}, largest and newest (200 each,
  [{path as printed, size, modify (UTC, seconds), uid}])}; `deep.suid` →
  `check:S/deep.suid` items {owner, perm, uid, gid, size, path} and `pruned` [path];
  `deep.caps` → `check:S/deep.caps` items {path, caps}; `deep.pkg_verify` →
  `check:S/deep.pkg_verify` items {flags, conffile, path}; `deep.web_traffic` →
  `log_summary:S//<path>` {kind `web`, traffic {requests, bytes, unparsed, withheld, by_day
  {date: {requests, bytes}}, clients_by_day {date: n}, by_hour {"date HH": {requests,
  bytes}}, status {code: n}, segments [{segment, requests, bytes}]}} (merged with
  `svc.weblogs`); `deep.rsync_traffic` → `metric:S/rsync` values {logs, transfers, bytes,
  unparsed, by_day and by_hour {when: {transfers, bytes}}} summed over logs;
  `deep.web_php` → `webroot:S//<root>` {php_files, php_recent, php_recent_paths,
  php_in_upload, php_in_upload_paths} (at most 20 paths each); `deep.web_hash` → the same
  fact's hashes {path: sha256}; `deep.cpu_sample` → `metric:S/vmstat` values {columns,
  since_boot {column: n}, samples [{column: n}]}. `bench_facts.py` holds the parse budget.

## Lookups

`scripts/lookups.py` `run_lookups(doc, target, run_dir, *, refresh, fetch, run, now)` runs
each registered lookup that `target.json` enables, in registration order. Raw answers are
cached in `RUN_DIR/lookups/<name>.json` (`{fetched, answers}`, mode 0600, secret) and reused
unless `refresh`; only what is missing from the cache is fetched. Each request has a 30 s
timeout and two tries unless noted. Lookup facts have `src {host, target, lookup}`, or
`src {lookup}` for facts without a scope (`ct_name`, `whois`, `geo`).

- Entry: `status` `cached` (cache used, nothing fetched), `ok`, `error` (the first
  exception class, or fixed text), `off` (not enabled); `queries` = requests sent this run;
  `fetched` = this run's time when a request was answered, else the cache's, else null.
- `osv` (`lookups.osv`): ecosystem from the scope's `os` (Ubuntu LTS `NN.04` with even `NN`
  → `Ubuntu:<v>:LTS` and `Ubuntu:Pro:<v>:LTS`, other Ubuntu `Ubuntu:<v>`, Debian
  `Debian:<major>`, Alpine `Alpine:v<major.minor>`); else the note `unsupported ecosystem`
  in `coverage:S/base.packages`, and status `error` only when no scope was queried. One
  querybatch query per (ecosystem, source package, source version), 1000 per request, page
  tokens followed; details once per id, 16 at once. A failed request adds no `vuln:` fact.
  `vuln:S/<source>/<id>` {package, version (source version), id, aliases, summary, severity
  [{type, score}], priority (`ubuntu_priority`, `urgency`, `database_specific.severity`),
  fixed (non-Pro ecosystem), fixed_pro (`Ubuntu:Pro:`), published, ecosystems}.
- `endoflife` (`lookups.endoflife`): products per scope from os ids ubuntu, debian, alpine
  (`version_id`), the host kernel (`linux`), source packages by `lookups.PRODUCTS` (highest
  source version), `docker:H.server` (`docker-engine`), and `nginx`, `php`, `mysql`
  (`mariadb` when its version says so) and `rabbitmq` facts for a product no package gave.
  One request per product. The cycle is the longest release name whose dotted parts prefix
  the upstream version (epoch, Debian revision and `+`/`~` suffixes dropped). `support:S/
  <product>` {product, version (as found), cycle, lts, eol, eol_from, eoas_from, eoes_from,
  latest, reason (`no cycle` when none matched, cycle and the rest null)}. A product whose
  request failed gets no fact.
- `crtsh` (`lookups.crtsh`): one request per `domains` entry,
  `https://crt.sh/?q=%25.<domain>&output=json`, 60 s timeout, two tries 10 s apart. Names
  of `name_value` lowercased, kept when equal to or under the domain, `*.` stripped.
  `ct_name:<name>` {wildcard (a certificate names `*.<name>`), first_seen (earliest
  `not_before`), last_seen (latest `not_after`), certificates (distinct entry ids), in_target
  (listed under a host's `names`)}. These names are never contacted. A failed domain gets no
  facts; the others do.
- `whois` (`lookups.whois`): `whois <query>` for each address listed under hosts or
  resolved for an allowed `hostname:` and each `domains` entry; 20 s timeout, 4 at once,
  exit code ignored. Keys case-insensitive, `%`/`#` lines skipped; a key line with no value
  takes the indented lines below it (`Sub: value` gives `value`). Per field the first key
  the answer holds wins, then its first value: `netname` ← netname; `org` ← org-name,
  OrgName, Organization, descr; `country` ← country; `cidr` ← CIDR, inetnum, NetRange (as
  written); `asn` ← origin, OriginAS; `registrar` ← Registrar; `expires` ← Registry Expiry
  Date, Expire Date, Expiration Date, paid-till; `nameservers` ← every Name Server,
  Nameserver and Nameservers value, lowercased, deduplicated. `whois:<query>` {kind
  ("address", "domain"), those fields}. An answer with none of the keys is the error `no
  whois fields` (a rate limit) and is not cached, so it is asked again next run.
- `geoip` (on when `lookups.geoip_db` is set): reads the MaxMind DB with `mmdb.Reader`, no
  network, `queries` 0. Addresses: those whois takes plus every `login:` `source` that is an
  IP address. `geo:<address>` {country (`country.iso_code`), subdivision
  (`subdivisions[0].names.en`), city (`city.names.en`)}; an address the database does not
  hold gets no fact. VPN client addresses are not located (`svc.openvpn` prints totals).
- Only package names, versions, ecosystems, vulnerability ids, product names, the target's
  domains and addresses are sent.

## Measured budgets

First production runs, 2026-11-28 (one host, two containers; workstation parse):

| measure | quick run | deep run |
| --- | --- | --- |
| collect, total | 91 s | 1,118 s |
| collect, on the host | 31 s | 780 s |
| bundle, compressed | 0.2 MB | 68.7 MB |
| `facts.py RUN_DIR` | 0.1 s | 4.5 s |
| `facts.py RUN_DIR --lookups`, fetching | - | 420 s |
| `facts.py RUN_DIR --lookups`, cached | - | 55 s |

- Deep collect budget: 20 minutes (the spec's 15 minutes, raised by the user on
  2026-11-29 after this run). `deep.filelist` takes 509 s over three targets (2,054,911
  rows, 536 MB) and `deep.web_traffic` 165 s on one container.
- `deep.filelist` parses at 1,663,381 rows/s; `test_filelist_throughput` asserts 50% of it
  (`bench_facts.py` `FILELIST_MIN_ROWS_S`; 70% failed on a loaded machine).
- Most of the lookup time is osv: 1,412 queries, 21,617 `vuln` facts. A cached rerun still
  rebuilds them all.
