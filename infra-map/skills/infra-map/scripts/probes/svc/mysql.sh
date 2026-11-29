# id: svc.mysql
# about: MySQL and MariaDB: sizes, tables, accounts, replica, counters, settings, digests.
# scope: both
# root: prefer
# needs: mysql
# sidecar: db.pl
# timeout: 30

# Credential files are tested for existence here; the sidecar reads the ones db-inventory
# names, logs in with the first that works and runs reviewed read-only statements.
echo '## credential files'
for f in /root/.my.cnf /root/.mylogin.cnf /etc/mysql/debian.cnf /etc/my.cnf \
    /etc/mysql/my.cnf; do
    if im_skip "$f"; then
        echo "$f excluded"
    elif [ -e "$f" ]; then
        echo "$f exists"
    else
        echo "$f absent"
    fi
done
if command -v perl >/dev/null 2>&1; then
    # On the host, docker gives each running container's labels and networks; the sidecar
    # keeps the compose folder, service and IPv4 addresses, and reads that folder's compose
    # file. Its stdin stays on the target and is never printed. In a container docker is absent.
    labels=
    if command -v docker >/dev/null 2>&1; then
        ids=$(docker ps -q --no-trunc 2>/dev/null)
        if [ -n "$ids" ]; then
            labels=$(docker inspect --type container \
                --format '{{json .Config.Labels}} {{json .NetworkSettings.Networks}}' -- $ids \
                2>/dev/null)
        fi
    fi
    printf '%s\n' "$labels" | perl "$IM_SIDECAR" mysql "$IM_EXCLUDE" "$IM_DB_FILES" query \
        sizes engines largest no_pk myisam status variables digests accounts replica
    exit
fi
echo '## mysql not queried: no perl'
# --no-defaults reads no option file and no password is ever given: only a socket or an
# empty-password login connects.
if ! version=$(mysql --no-defaults -N -B -e "SHOW VARIABLES LIKE 'version'" 2>&1); then
    echo '## mysql credentials needed'
    printf '%s\n' "$version" | head -n 1
    exit 0
fi
echo '## version'
printf '%s\n' "$version"
echo '## size per schema'
mysql --no-defaults -N -B -e "SELECT table_schema, SUM(data_length + index_length)
    FROM information_schema.tables GROUP BY table_schema" 2>&1 || true
echo '## tables by engine'
mysql --no-defaults -N -B -e "SELECT table_schema, engine, COUNT(*)
    FROM information_schema.tables GROUP BY table_schema, engine" 2>&1 || true
echo '## largest tables'
mysql --no-defaults -N -B -e "SELECT table_schema, table_name, engine, table_rows,
    data_length, index_length FROM information_schema.tables
    ORDER BY data_length + index_length DESC LIMIT 20" 2>&1 || true
echo '## remote accounts'
mysql --no-defaults -N -B -e "SELECT user, host FROM mysql.user
    WHERE host NOT IN ('localhost', '127.0.0.1', '::1')" 2>&1 || true
echo '## counters'
mysql --no-defaults -N -B -e "SHOW GLOBAL STATUS" 2>&1 | grep -E \
    -e '^(Uptime|Questions|Slow_queries|Connections|Aborted_connects)[[:space:]]' \
    -e '^(Max_used_connections|Threads_(connected|running))[[:space:]]' \
    -e '^(Open(ed)?_tables|Created_tmp_disk_tables)[[:space:]]' \
    -e '^Innodb_buffer_pool_(reads|read_requests|pages_free|pages_total)[[:space:]]' || true
echo '## settings'
mysql --no-defaults -N -B -e "SHOW GLOBAL VARIABLES" 2>&1 | grep -E \
    -e '^(innodb_buffer_pool_size|max_connections|table_open_cache)[[:space:]]' \
    -e '^(tmp_table_size|max_heap_table_size|innodb_log_file_size)[[:space:]]' \
    -e '^(slow_query_log|long_query_time|local_infile)[[:space:]]' \
    -e '^(bind_address|skip_networking|require_secure_transport)[[:space:]]' || true
