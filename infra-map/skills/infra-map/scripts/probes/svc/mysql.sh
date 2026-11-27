# id: svc.mysql
# about: MySQL version, size per schema, engines, largest tables, remote accounts, counters.
# scope: both
# root: prefer
# needs: mysql
# timeout: 30

# --no-defaults reads no option file and no password is ever given: only a socket or an
# empty-password login connects. Credential files are tested for existence, never read.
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
