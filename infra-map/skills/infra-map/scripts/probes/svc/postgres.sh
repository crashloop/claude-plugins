# id: svc.postgres
# about: PostgreSQL databases, table sizes, statistics, roles and settings, via the db sidecar.
# scope: both
# root: prefer
# needs: psql
# sidecar: db.pl
# timeout: 30

# The sidecar logs in with a discovered credential, read-only, and sends only the statements
# of probes/pg-statements.txt: one psql per server, then one per opened database (the 20
# largest, each under a 10 s alarm, none started after 15 s).
if ! command -v perl >/dev/null 2>&1; then
    echo '## postgres not queried: no perl'
    exit 0
fi
# On the host, docker gives each running container's labels and networks; the sidecar keeps
# the compose folder, service and IPv4 addresses, and reads that folder's compose file. Its
# stdin stays on the target and is never printed. In a container docker is absent.
labels=
if command -v docker >/dev/null 2>&1; then
    ids=$(docker ps -q --no-trunc 2>/dev/null)
    if [ -n "$ids" ]; then
        labels=$(docker inspect --type container \
            --format '{{json .Config.Labels}} {{json .NetworkSettings.Networks}}' -- $ids \
            2>/dev/null)
    fi
fi
printf '%s\n' "$labels" | perl "$IM_SIDECAR" postgres "$IM_EXCLUDE" "$IM_DB_FILES" query \
    databases roles role_passwords hba settings activity replication_slots statements schemas \
    tables no_pk
