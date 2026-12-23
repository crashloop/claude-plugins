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
 lookups?: {osv?, crtsh?, whois?, endoflife?: boolean,
           geoip_db?: absolute path to a regular file},
 supplied?: [{id: slug, file?: path, statement?: string, note?: string}],
 packs?: [path],
 db_credentials?: [{engine: "mysql" | "postgres" | "redis" | "rabbitmq",
                    file: absolute path on the target, format: parser name}]}
```

`db_credentials` names files the database sidecar reads for an engine, right after its
admin sources (kind `target-file`); paths only, never a secret. `format` is one of
`app-env`, `wp-config`, `drupal`, `joomla`, `phpmyadmin`, `php-config`, `compose`,
`rabbitmq-conf`, `my-cnf` (a `[client]` option file) or `symfony` (a `parameters.yml`).
Probes get the list as `$IM_DB_FILES`, one `engine<TAB>format<TAB>file` line per entry.

`symfony` reads the direct children of the top-level `parameters:` mapping (`key: value`,
optional quotes; `~`, `null` and an empty value are no value). MySQL or PostgreSQL come
from `database_driver` (`pdo_pgsql` is PostgreSQL, absent or `pdo_mysql` is MySQL, any
other driver none) with `database_host`, `database_port`, `database_name`, `database_user`
and `database_password`. RabbitMQ keys start `rabbitmq_`, `rabbit_` or `amqp_`, Redis keys
`redis_`, and end in `_host`, `_port`, `_user`, `_username`, `_password` or `_pass` (the
shortest key wins; `_vhost` is never a host). A `parameters.yml` is not searched for; only
`db_credentials` names one.

A host has exactly one of `ssh` or `local`, or neither (probed from outside only).
`lookups` switch the lookups `facts.py --lookups` runs (`references/facts.md` § "Lookups");
`packs` are validated and recorded, not used yet. Check a file with
`python3 -I scripts/target.py check TARGET_DIR/target.json` (no output and exit 0 when valid).

```json
{"schema": 1, "id": "lab",
 "hosts": [{"id": "web", "ssh": "web1", "names": ["www.example.org"],
            "addresses": ["192.0.2.10"]}],
 "domains": ["example.org"], "profile": "quick", "exclude": ["/home/guest"],
 "heavy_blackout": ["08:00-18:00"]}
```

`exclude` paths are never read: tree walkers prune them and file probes skip them.
Heavy probes do not start inside a `heavy_blackout` window (host local time). Without the key
they run at any time.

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

Database probes log in (policy change of plan 3a). Other probes never read a credential or
give a password (`svc.mysql`'s fallback still runs `mysql --no-defaults`). The database
probes call the reviewed sidecar `probes/svc/db.pl`: `perl "$IM_SIDECAR" ENGINE
"$IM_EXCLUDE" "$IM_DB_FILES" query NAME...`. It finds the credentials on the target and uses
them there, at most 3 per server in this order: socket and peer auth, `debian.cnf`,
`/root/.my.cnf`, the `.my.cnf` of every `/etc/passwd` home, `guest` on loopback, the
`db_credentials` files, then app configs (`.env`, `wp-config.php`, Drupal, Joomla,
phpMyAdmin, `config.php`, compose files), every `*.conf` of `/etc/rabbitmq/` and
`conf.d/`, and `/proc/1/environ`. App configs are searched under `/var/www`, `/srv`, `/opt`,
`/home/*` and the main process's folder, depth 4, files under 256 KB. On the host, where
`docker` exists, the body pipes each running container's labels and networks
(`docker inspect`) to the sidecar's stdin; it reads the compose file of each
`com.docker.compose.project.working_dir` folder, and a service's `environment:` applies to
that service's container addresses (or to the service a value like `DB_HOST: db` names).
Stdin never reaches output. A config naming `localhost` (MySQL) or a loopback address at a
listener's port is that listener's server, not a new endpoint. A secret never appears in
output, argv, a shell variable or a file: mysql
reads it from an inherited pipe (`--defaults-file=/dev/fd/N`), psql from `PGPASSWORD` in
its own environment, and Redis and RabbitMQ are spoken to directly over a socket. It
connects only to its own target's sockets and loopback and to private on-link addresses,
makes at most 3 login attempts per server and prints how many failed. Sessions are read-only
(MySQL `SET SESSION TRANSACTION READ ONLY`, sent alone first: any reply to it ends the
session; PostgreSQL `default_transaction_read_only`) under a 10 s alarm per client. It
sends only constants listed in `probes/mysql-statements.txt`, `pg-statements.txt`,
`redis-commands.txt` and `rabbitmq-paths.txt`. A name with several listed statements
(MySQL `accounts` and `replica`) sends one, picked from the `## version` row: the sidecar
waits for that name's marker before it sends it and the names after. Its `query` output:
the discovery parts, then per server `## endpoint ENGINE ADDRESS`, `## login` (kind, file, failed logins,
address), an optional `## not tried`, one `## NAME` part per constant (Redis: `## NAME not
read: COMMAND unavailable` when the server refuses one, with no error text) and `## scrubbed`;
or `## ENGINE not queried: REASON`. PostgreSQL logs in to database `postgres`, else (when
that database is refused) to the one the source names. It then opens the 20 largest other
databases, one psql each, none after 15 s and none after 3 failures, and appends their
rows; `## database not read` lists the rest. Guarded reads (`pg_authid`,
`pg_hba_file_rules`, `pg_stat_statements`) use psql `\gset` and `\if` (psql 10 or later),
so a denied relation prints a fixed note and logs no server error.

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
  `S1` and up (running containers only, in `docker ps --filter status=running` order; a
  restarting or paused container is not probed, and `docker.containers` lists its state).
  The merged stream is gzip-compressed when `pigz` or `gzip` exists on the host. The first
  line is plain text: `IM1 <gzip|plain> <root|sudo|none>`, the compression and then the
  privilege the probes ran with.

## Privilege and the host's logs

Probes write nothing on a host. Under a root login nothing else is written either. Under a
login that reaches root through sudo, each `root: yes` or `prefer` probe, and each docker
call, is one `sudo -n` call. sudo logs each call in the host's auth log, the command
included. A quick run then adds dozens of such entries.

## Run folder

```
runs/<stamp>/             stamp: UTC, YYYYMMDDTHHMMSSZ
  bundle/<host id>.txt.gz  the host's streams, marker lines kept, mux tags removed
  net/outside.json         outside probes (below)
  coverage.json            {hosts: {<host>: {<target>: {<probe>: {status, reason, rc, ms,
                           bytes}}}}, summary: {ok, skipped, missing, timeout, error}}
  run.json                 {schema: 1, stamp, target, profile, only, hosts: [{id, reachable,
                           elapsed_s, privilege: "root" | "sudo" | "none" | null,
                           gzip: boolean | null}], elapsed_s, rules: {params, tokens:
                           sha256}, scanner, supplied: [{id, sha256, bytes}],
                           quarantined: boolean, quarantine_reason}
  QUARANTINED              written before any host is contacted; removed only after a
                           clean second check
```

- `privilege` and `gzip` are `null` for a host that was not reached.
- `quarantine_reason`: `null` (clean), `pending` (the run never finished: a crash or a kill),
  `hits` (the second check found secrets), `error: <class>` (an error after the marker was
  written), `interrupted` (SIGINT or SIGTERM: every host session was closed; exit 130 or
  143).
- `QUARANTINED` holds one line: `pending: ...`, `error: <class>: ...` or `interrupted: ...`;
  after hits, one line per hit, `<host>: <probe> <target> line <n> <rule>`, never a value.
  Readers refuse a run while the file exists.

### `net/outside.json`

```
{tools: {dig: boolean, openssl: boolean},
 names: {<name>: {dns: {zone, records: {<type>: {resolver, nameserver, agree}}},
                  tls: {<address>: {subject, issuer, not_before, not_after, names, sha256}
                                   | {error}},
                  http: {<address>: {http | https: {status, location, location_error,
                         server, title, body_bytes, body_sha256, body_capped, hsts,
                         cookies: [{name, secure, httponly, samesite}]} | {error}}},
                  ports: {<address>: {<port>: "open" | "closed" | "filtered"}},
                  skipped: [{address, parts: ["tls" | "http" | "ports"],
                             reason: "not listed"}],
                  timeout?: ["dns" | "tls" | "http" | "ports"]}},
 not_probed: [{name, reason}], elapsed_s, error?,
 inside_ports?: {<address>: {"<proto>/<port>": "open" | "closed" | "filtered"
                             | "not tested" | {error}}},
 inside_ports_error?: class}
```

- `inside_ports`: after the hosts are collected and the outside probes end, the ports each
  reached host listens on (`base.listeners` of the host target, not of containers) or
  publishes through docker are connected to, on that host's listed `addresses` only. A
  bind to `*`, `::` or docker's empty host IP is tested on every listed address, `0.0.0.0`
  on every listed IPv4 address, any other bind only when it is a listed address. Loopback
  and unlisted binds, and ports the outside probes already tested, are left out. Only TCP
  is connected, at most 8 at once, under a 30 s deadline; UDP, and a TCP port not begun by
  the deadline, read `not tested`. Absent with `--only`, `--no-outside`, or when host
  collection failed; `inside_ports_error` names the class when the pass itself failed.

- `timeout` lists the parts still open at the deadline; the parts it does not list are
  whole. A call cut at the deadline reads `{error: "Timeout"}`.
- `skipped`: an address a name resolves to that is not listed under a host gets no port
  probe, and, for a name allowed only by its address, no TLS or HTTP either.
- `not_probed` reasons: `invalid` (not a host name), `not allowed` (a certificate name that
  is not the target's own), `not a probe target` (CNAME, MX and NS targets, redirect
  hosts), `timeout` (its lookup ran out of time). These names were never contacted.
- `error` is present only when the outside probes failed as a whole; `names` is then empty.

Everything under `runs/` is secret: keep it git-ignored and never quote it.
