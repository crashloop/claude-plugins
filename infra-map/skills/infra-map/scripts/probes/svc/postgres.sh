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
perl "$IM_SIDECAR" postgres "$IM_EXCLUDE" query databases roles role_passwords hba settings \
    activity replication_slots statements schemas tables no_pk
