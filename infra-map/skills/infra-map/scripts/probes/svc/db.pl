#!/usr/bin/perl
# Database sidecar: the endpoints of one engine a target reaches, their credential sources,
# and a read-only login that runs reviewed constants.
# Usage: perl db.pl ENGINE EXCLUDE FILES discover
#        perl db.pl ENGINE EXCLUDE FILES query NAME...   (ENGINE: mysql, postgres, redis, rabbitmq)
# EXCLUDE holds excluded paths, one per line: nothing under them is read or followed.
# FILES holds target.json's credential files, `engine<TAB>format<TAB>path` per line.
# Stdin may carry compose labels, one container per line as JSON strings: project folder,
# service, then its IPv4 addresses (the host-side probe body pipes them from docker inspect).
# Discovery makes no connection. Secrets stay in memory: never printed, never in argv.
use strict;
use warnings;
use Fcntl qw(O_RDONLY O_NONBLOCK O_NOFOLLOW F_SETFD);
use JSON::PP ();
use MIME::Base64 qw(encode_base64);
use POSIX qw(SIGALRM SIGKILL);
use Socket qw(AF_INET AF_INET6 AF_UNIX SOCK_STREAM inet_pton inet_ntop getaddrinfo
              pack_sockaddr_in pack_sockaddr_in6 pack_sockaddr_un
              unpack_sockaddr_in unpack_sockaddr_in6);

# Every statement, command and path the sidecar sends. Each is also a line of its reviewed
# list in probes/ (mysql-statements, pg-statements, redis-commands, rabbitmq-paths); a test
# checks. #31 to #34 add names to %QUERIES. SQL sessions also send `SELECT '## NAME'`.
# A session whose PREAMBLE gives any reply is ended there. LIMITS: MySQL takes the first,
# MariaDB the second; each rejects the other, which `--force` tolerates.
my %PREAMBLE = (mysql => ['SET SESSION TRANSACTION READ ONLY']);
my %LIMITS = (mysql => ['SET SESSION max_execution_time=5000',
                        'SET SESSION max_statement_time=5']);
my $SYSTEM_SCHEMAS = "('mysql', 'information_schema', 'performance_schema', 'sys')";
my %QUERIES = (
    # MySQL and MariaDB (#31). `version` is two statements: MariaDB has no server_uuid.
    mysql => {
        version => ['SELECT VERSION()',
                    "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('server_uuid', 'server_uid')"],
        sizes => ['SELECT table_schema, SUM(data_length + index_length)'
                  . ' FROM information_schema.tables GROUP BY table_schema'],
        engines => ['SELECT table_schema, engine, COUNT(*) FROM information_schema.tables'
                    . ' GROUP BY table_schema, engine'],
        largest => ['SELECT table_schema, table_name, engine, table_rows, data_length,'
                    . ' index_length, data_free, table_collation, create_time, update_time'
                    . " FROM information_schema.tables WHERE table_type = 'BASE TABLE'"
                    . ' ORDER BY data_length + index_length DESC LIMIT 200'],
        no_pk => ['SELECT t.table_schema, t.table_name, t.engine FROM information_schema.tables t'
                  . ' LEFT JOIN information_schema.table_constraints c'
                  . ' ON c.table_schema = t.table_schema AND c.table_name = t.table_name'
                  . " AND c.constraint_type = 'PRIMARY KEY'"
                  . " WHERE t.table_type = 'BASE TABLE' AND c.constraint_name IS NULL"
                  . " AND t.table_schema NOT IN $SYSTEM_SCHEMAS"
                  . ' ORDER BY t.table_schema, t.table_name LIMIT 200'],
        myisam => ['SELECT table_schema, table_name FROM information_schema.tables'
                   . " WHERE engine = 'MyISAM' AND table_schema NOT IN $SYSTEM_SCHEMAS"
                   . ' ORDER BY table_schema, table_name LIMIT 200'],
        status => ['SHOW GLOBAL STATUS WHERE Variable_name IN (' . join(', ', map { "'$_'" }
            qw(Uptime Questions Slow_queries Connections Aborted_connects Max_used_connections
               Threads_connected Threads_running Open_tables Opened_tables
               Created_tmp_disk_tables Innodb_buffer_pool_reads
               Innodb_buffer_pool_read_requests Innodb_buffer_pool_pages_free
               Innodb_buffer_pool_pages_total)) . ')'],
        variables => ['SHOW GLOBAL VARIABLES WHERE Variable_name IN (' . join(', ', map { "'$_'" }
            qw(innodb_buffer_pool_size max_connections table_open_cache tmp_table_size
               max_heap_table_size innodb_log_file_size slow_query_log long_query_time
               local_infile bind_address skip_networking require_secure_transport log_bin
               binlog_expire_logs_seconds sql_mode character_set_server
               max_connect_errors)) . ')'],
        digests => ['SELECT schema_name, digest_text, count_star, sum_timer_wait, avg_timer_wait'
                    . ' FROM performance_schema.events_statements_summary_by_digest'
                    . ' ORDER BY sum_timer_wait DESC LIMIT 20'],
        # Picked by version (%PICK): [MySQL 5.7.6+, MariaDB and older MySQL]. Only whether
        # the authentication string is empty is read, never its text.
        accounts => ['SELECT user, host, plugin, account_locked, password_expired,'
                     . " authentication_string = '', Super_priv, Grant_priv, File_priv"
                     . ' FROM mysql.user',
                     'SELECT user, host, plugin, NULL, NULL,'
                     . " CONCAT(Password, authentication_string) = '', Super_priv, Grant_priv,"
                     . ' File_priv FROM mysql.user'],
        replica => ['SHOW REPLICA STATUS', 'SHOW SLAVE STATUS'],
    },
    postgres => {version => ['SELECT version(), system_identifier FROM pg_control_system()']},
    redis => {
        version => ['INFO server'],
        info => ['INFO all'],
        # One key per call: CONFIG GET takes several keys only from Redis 7 on.
        config => ['CONFIG GET bind', 'CONFIG GET protected-mode', 'CONFIG GET maxmemory',
                   'CONFIG GET maxmemory-policy', 'CONFIG GET save', 'CONFIG GET appendonly',
                   'CONFIG GET port', 'CONFIG GET tls-port'],
        slowlog => ['SLOWLOG LEN'],
    },
    # users: name and tags only (the sidecar drops any other field); connections: one paged
    # row, for total_count.
    rabbitmq => {
        version => ['/api/overview'],
        vhosts => ['/api/vhosts'],
        users => ['/api/users?columns=name,tags'],
        queues => ['/api/queues?columns=name,vhost,messages,consumers,durable,state,memory'
                   . '&sort=messages&sort_reverse=true&page=1&page_size=500'],
        nodes => ['/api/nodes'],
        connections => ['/api/connections?columns=name&page=1&page_size=1'],
    },
);
# PostgreSQL inventory. A guarded part sets im_ok with a check that cannot fail, then reads
# or prints a fixed note: a denied or missing relation would log an ERROR on the server.
my $PG_USER_NS = q{n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'};
my $PG_TOP = q{FROM pg_stat_statements WHERE query !~* 'passw'};    # no ALTER ROLE text
my %PG_QUERIES = (
    databases => [q{SELECT datname, CASE WHEN has_database_privilege(oid, 'CONNECT') THEN }
                  . q{pg_database_size(oid) END, datallowconn, datistemplate FROM pg_database }
                  . q{ORDER BY 1}],
    roles => [q{SELECT rolname, rolsuper, rolcanlogin, rolreplication FROM pg_roles ORDER BY 1}],
    role_passwords => [
        q{SELECT coalesce(has_table_privilege(to_regclass('pg_catalog.pg_authid'), 'SELECT'), }
        . q{false) AS im_ok \gset}, q{\if :im_ok},
        q{SELECT rolname, coalesce(rolpassword, '') <> '' FROM pg_authid ORDER BY 1},
        q{\else}, q{SELECT 'role passwords not read'}, q{\endif}],
    hba => [
        q{SELECT coalesce(has_table_privilege(to_regclass('pg_catalog.pg_hba_file_rules'), }
        . q{'SELECT') AND has_function_privilege(to_regprocedure(}
        . q{'pg_catalog.pg_hba_file_rules()'), 'EXECUTE'), false) AS im_ok \gset}, q{\if :im_ok},
        q{SELECT line_number, type, array_to_string(database, ','), }
        . q{array_to_string(user_name, ','), address, netmask, auth_method, error }
        . q{FROM pg_hba_file_rules ORDER BY line_number},
        q{\else}, q{SELECT 'pg_hba not read'}, q{\endif}],
    settings => [q{SELECT name, setting, unit FROM pg_settings WHERE name IN }
                 . q{('listen_addresses', 'ssl', 'max_connections', 'shared_buffers', }
                 . q{'work_mem', 'log_min_duration_statement', 'password_encryption') ORDER BY 1}],
    activity => [q{SELECT state, count(*) FROM pg_stat_activity GROUP BY 1 ORDER BY 1}],
    replication_slots => [q{SELECT slot_name, slot_type, active, database }
                          . q{FROM pg_replication_slots ORDER BY 1}],
    statements => [
        q{SELECT to_regclass('pg_stat_statements') IS NOT NULL AND }
        . q{current_setting('pg_stat_statements.max', true) IS NOT NULL AS im_ok, }
        . q{EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('pg_stat_statements') }
        . q{AND attname = 'total_exec_time') AS im_exec \gset}, q{\if :im_ok}, q{\if :im_exec},
        q{SELECT calls, round(total_exec_time::numeric, 3), round(mean_exec_time::numeric, 3), }
        . q{left(regexp_replace(query, '[[:space:]]+', ' ', 'g'), 500) } . $PG_TOP
        . q{ ORDER BY total_exec_time DESC LIMIT 20},
        q{\else},
        q{SELECT calls, round(total_time::numeric, 3), round(mean_time::numeric, 3), }
        . q{left(regexp_replace(query, '[[:space:]]+', ' ', 'g'), 500) } . $PG_TOP
        . q{ ORDER BY total_time DESC LIMIT 20},
        q{\endif}, q{\else}, q{SELECT 'statements not read'}, q{\endif}],
    # Per database: rows start with current_database(), see %PER_DB.
    schemas => [q{SELECT current_database(), n.nspname, count(*), }
                . q{sum(pg_total_relation_size(c.oid)) FROM pg_class c JOIN pg_namespace n }
                . qq{ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'm') AND $PG_USER_NS }
                . q{GROUP BY 2 ORDER BY 2}],
    tables => [q{SELECT current_database(), schemaname, relname, pg_total_relation_size(relid), }
               . q{n_live_tup, n_dead_tup, seq_scan, idx_scan, last_autovacuum, last_analyze }
               . q{FROM pg_stat_user_tables ORDER BY 4 DESC, 2, 3 LIMIT 200}],
    no_pk => [q{SELECT current_database(), n.nspname, c.relname FROM pg_class c }
              . qq{JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' AND }
              . qq{$PG_USER_NS AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE }
              . q{k.conrelid = c.oid AND k.contype = 'p') ORDER BY 2, 3 LIMIT 200}],
);
@{$QUERIES{postgres}}{keys %PG_QUERIES} = values %PG_QUERIES;
# Names read again in each other database the login can open: the 20 largest, at most 3
# failures (each leaves a server log line), none opened 15 s after the start: a light
# probe has 30 s, and a client 10 s.
my %PER_DB = (postgres => [qw(schemas tables no_pk)]);
my ($DB_MAX, $DB_FAILS, $DB_BUDGET) = (20, 3, 15);
my $PG_NO_STATEMENTS = "statements not read\n";
# Names sent as one statement of their list: the index a picker gives for the version row.
my %PICK = (mysql => {accounts => \&mysql_accounts_pick, replica => \&mysql_replica_pick});
my %LOGIN = (redis => ['AUTH']);    # followed by the source's user, if any, and secret
my %CLIENT = (mysql => 'mysql', postgres => 'psql');
my ($CAP, $ALARM, $MAX_OUT) = (3, 10, 8388608);    # attempts, seconds, bytes of output

my %PORT = (mysql => 3306, postgres => 5432, redis => 6379, rabbitmq => 15672);
my %SOCKETS = (
    mysql => ['/run/mysqld/mysqld.sock', '/var/run/mysqld/mysqld.sock', '/tmp/mysql.sock'],
    postgres => ['/var/run/postgresql/.s.PGSQL.5432'],
    redis => ['/run/redis/redis-server.sock', '/var/run/redis/redis.sock'],
    rabbitmq => [],
);
# The decided source order: admin access first, then the configs the services use.
my @KINDS = qw(socket peer none debian-cnf root-my-cnf home-my-cnf guest target-file app-env
               wp-config drupal joomla phpmyadmin php-config compose rabbitmq-conf proc-environ);
my %RANK = map { $KINDS[$_] => $_ } 0 .. $#KINDS;
my ($MAX, $DEPTH) = (262144, 4);    # files under 256 KB, at most 4 levels below a base
my @BASES = qw(/var/www /srv /opt);
my @ALL = qw(mysql postgres redis rabbitmq);
my @COMPOSE = qw(compose.yaml compose.yml docker-compose.yaml docker-compose.yml);
# Config file name: [source kind, engines it can name, parser].
my %CONFIGS = (
    '.env' => ['app-env', \@ALL, \&parse_env],
    'wp-config.php' => ['wp-config', ['mysql'], \&parse_wp],
    'settings.php' => ['drupal', [qw(mysql postgres)], \&parse_drupal],
    'configuration.php' => ['joomla', [qw(mysql postgres)], \&parse_joomla],
    'config.inc.php' => ['phpmyadmin', ['mysql'], \&parse_pma],
    'config.php' => ['php-config', \@ALL, \&parse_php_config],
    map { $_ => ['compose', \@ALL, \&parse_compose] } @COMPOSE,
);
# The formats a target.json credential file may name.
my %FORMATS = ('app-env' => \&parse_env, 'wp-config' => \&parse_wp, drupal => \&parse_drupal,
               joomla => \&parse_joomla, phpmyadmin => \&parse_pma,
               'php-config' => \&parse_php_config, compose => \&parse_compose,
               'rabbitmq-conf' => \&parse_rabbit_conf, 'my-cnf' => \&parse_cnf,
               symfony => \&parse_symfony);

sub usage {
    print STDERR "usage: $0 mysql|postgres|redis|rabbitmq EXCLUDE FILES discover|query NAME...\n";
    exit 2;
}

my ($ENGINE, $ROOT, @EXCLUDE, @FILES, %LABELS, @notes, %seen, %TEXT);

sub excluded {
    my $p = shift;
    for (@EXCLUDE) { return 1 if $p eq $_ || index($p, "$_/") == 0 }
    return 0;
}

sub note { push @notes, [@_] }

# A link target made absolute and normalised; undef when it climbs with `..`.
sub link_target {
    my ($path, $target) = @_;
    $target = ($path =~ s{/[^/]*\z}{}r) . "/$target" unless $target =~ m{^/};
    my @seg = grep { length && $_ ne '.' } split m{/}, $target;
    return undef if grep { $_ eq '..' } @seg;
    return '/' . join '/', @seg;
}

# The text of a regular file under 256 KB, or undef, read once. Links are never followed.
sub read_source {
    my $path = shift;
    $TEXT{$path} = read_once($path) unless exists $TEXT{$path};
    return $TEXT{$path};
}

sub read_once {
    my $path = shift;
    return undef if excluded($path) || !lstat "$ROOT$path" || !-f _ || -s _ >= $MAX;
    sysopen my $fh, "$ROOT$path", O_RDONLY | O_NONBLOCK | O_NOFOLLOW
        or do { note('unreadable source', $path); return undef };
    my ($text, $got) = ('', 1);
    if (-f $fh && -s _ < $MAX) {
        $got = sysread $fh, $text, $MAX - length $text, length $text
            while $got && length $text < $MAX;
    }
    close $fh;
    return defined $got ? $text : do { note('unreadable source', $path); undef };
}

sub kv_line {
    my $line = shift;
    return () unless $line =~ /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*\z/;
    my ($key, $value) = ($1, $2);
    if ($value =~ /^(["'])(.*?)\1/) {
        $value = $2;
    } else {
        $value =~ s/\s+#.*\z//;
        $value = undef if $value eq '' || $value eq 'null';    # Laravel: no password
    }
    return ($key, $value);
}

sub unescape { my $s = shift // ''; $s =~ s/%([0-9A-Fa-f]{2})/chr hex $1/ge; $s }

# DATABASE_URL, AMQP_URL or REDIS_URL as a record.
sub url_record {
    my $url = shift // return ();
    my %scheme = (mysql => 'mysql', mariadb => 'mysql', mysql2 => 'mysql', mysqli => 'mysql',
                  postgres => 'postgres', postgresql => 'postgres', pgsql => 'postgres',
                  redis => 'redis', rediss => 'redis', amqp => 'rabbitmq', amqps => 'rabbitmq');
    return () unless $url =~ m{^([a-z0-9]+)://(?:([^:@/]*)(?::([^@/]*))?@)?
                                (\[[^\]/]+\]|[^:/?\#]*)(?::([0-9]+))?(?:/([^/?\#]+))?}x;
    my $engine = $scheme{$1} // return ();
    return {engine => $engine, user => unescape($2), pass => unescape($3), host => $4,
            port => $5, db => unescape($6)};
}

# Records from KEY=value pairs: an app's .env keys, or a container's environment.
sub env_records {
    my ($kv, $image) = @_;
    my $pg = ($kv->{DB_CONNECTION} // $kv->{DB_DRIVER} // '') =~ /pgsql|postgres/
        || ($kv->{DB_PORT} // '') eq '5432';
    my @out;
    if ($image) {
        push @out, map { {engine => 'mysql', user => 'root', pass => $kv->{$_}} }
            grep { defined $kv->{$_} } qw(MYSQL_ROOT_PASSWORD MARIADB_ROOT_PASSWORD);
        for my $p (qw(MYSQL MARIADB)) {
            push @out, {engine => 'mysql', user => $kv->{"${p}_USER"},
                        pass => $kv->{"${p}_PASSWORD"}} if defined $kv->{"${p}_PASSWORD"};
        }
        push @out, {engine => 'postgres', user => $kv->{POSTGRES_USER} // 'postgres',
                    pass => $kv->{POSTGRES_PASSWORD},
                    db => $kv->{POSTGRES_DB} // $kv->{POSTGRES_USER} // 'postgres'}
            if defined $kv->{POSTGRES_PASSWORD};
        push @out, {engine => 'rabbitmq', user => $kv->{RABBITMQ_DEFAULT_USER} // 'guest',
                    pass => $kv->{RABBITMQ_DEFAULT_PASS}} if defined $kv->{RABBITMQ_DEFAULT_PASS};
    }
    push @out, {engine => $pg ? 'postgres' : 'mysql', user => $kv->{DB_USERNAME} // $kv->{DB_USER},
                pass => $kv->{DB_PASSWORD} // $kv->{DB_PASS}, host => $kv->{DB_HOST},
                port => $kv->{DB_PORT}, socket => $kv->{DB_SOCKET},
                db => $kv->{DB_DATABASE} // $kv->{DB_NAME}};
    push @out, url_record($kv->{DATABASE_URL});
    push @out, {engine => 'redis', user => $kv->{REDIS_USERNAME},
                pass => $kv->{REDIS_PASSWORD} // $kv->{REDIS_PASS}, host => $kv->{REDIS_HOST},
                port => $kv->{REDIS_PORT}};
    push @out, url_record($kv->{REDIS_URL});
    push @out, {engine => 'rabbitmq', user => $kv->{RABBITMQ_USER} // $kv->{RABBITMQ_USERNAME},
                pass => $kv->{RABBITMQ_PASSWORD} // $kv->{RABBITMQ_PASS},
                host => $kv->{RABBITMQ_HOST}};
    push @out, url_record($kv->{AMQP_URL});
    return @out;
}

sub parse_env { my %kv = map { kv_line($_) } split /\n/, shift; return env_records(\%kv, 0) }

sub parse_environ {
    my %kv = map { /\A([A-Za-z_][A-Za-z0-9_]*)=(.*)\z/s ? ($1, $2) : () } split /\0/, shift;
    return env_records(\%kv, 1);
}

sub parse_wp {
    my %v = shift =~ /define\(\s*['"](DB_[A-Z]+)['"]\s*,\s*['"]([^'"]*)['"]\s*\)/g;
    return {engine => 'mysql', user => $v{DB_USER}, pass => $v{DB_PASSWORD}, host => $v{DB_HOST}};
}

# First value of each key, as `'key' => 'value'` (Drupal) or `public $key = 'value'` (Joomla).
# PHP comments are dropped first: settings.php carries a commented sample `$databases`.
sub first_values {
    my ($text, $re) = @_;
    $text = php_code($text);
    my %v;
    while ($text =~ /$re/g) { $v{$1} //= $2 }
    return %v;
}

sub php_code {
    my $text = shift =~ s{/\*.*?\*/}{}gsr;
    return $text =~ s{^\s*(?://|\#).*$}{}mgr;
}

sub parse_drupal {
    my $text = shift;
    return () unless php_code($text) =~ /\$databases\b/;
    my %v = first_values($text,
        qr/'(username|password|host|port|driver|database)'\s*=>\s*'([^']*)'/);
    my $engine = ($v{driver} // 'mysql') =~ /pgsql/ ? 'postgres'
        : ($v{driver} // 'mysql') =~ /mysql/ ? 'mysql' : return ();
    return {engine => $engine, user => $v{username}, pass => $v{password}, host => $v{host},
            port => $v{port}, db => $v{database}};
}

sub parse_joomla {
    my $text = shift;
    return () unless $text =~ /class\s+JConfig\b/;
    my %v = first_values($text, qr/public\s+\$(host|user|password|dbtype|db)\s*=\s*'([^']*)'/);
    my $engine = ($v{dbtype} // '') =~ /pgsql|postgres/ ? 'postgres' : 'mysql';
    return {engine => $engine, user => $v{user}, pass => $v{password}, host => $v{host},
            db => $v{db}};
}

sub parse_pma {
    my $text = shift;
    return () unless $text =~ /\$cfg\['Servers'\]/;
    my %v = first_values($text,
        qr/\$cfg\['Servers'\]\[\$i\]\['(host|port|user|password|socket)'\]\s*=\s*'([^']*)'/);
    return {engine => 'mysql', user => $v{user}, pass => $v{password}, host => $v{host},
            port => $v{port}, socket => $v{socket}};
}

sub parse_cnf {
    my ($section, %v) = ('');
    for (split /\n/, shift) {
        next if /^\s*[#;]/;
        if (/^\s*\[\s*([^\]]+?)\s*\]/) { $section = $1; next }
        next unless $section eq 'client' && /^\s*(user|password|host|port|socket)\s*=\s*(.*?)\s*\z/;
        my ($key, $value) = ($1, $2);
        $value = $2 if $value =~ /^(["'])(.*)\1\z/;
        $v{$key} //= $value;
    }
    return {engine => 'mysql', user => $v{user}, pass => $v{password}, host => $v{host},
            port => $v{port}, socket => $v{socket}};
}

sub parse_rabbit_conf {
    my %v = map { /^\s*(default_user|default_pass)\s*=\s*(.*?)\s*\z/ ? ($1, $2) : () }
        split /\n/, shift;
    return {engine => 'rabbitmq', user => $v{default_user}, pass => $v{default_pass}};
}

# An app's config.php: `define('DB_X', 'v')` (and RABBITMQ_, AMQP_, REDIS_) by the .env key
# rules, and `$db[...]['password'] = 'v'` assignments under a database-named array.
my %PHP_FIELD = (
    (map { $_ => 'user' } qw(user username dbuser db_user)),
    (map { $_ => 'pass' } qw(pass password passwd dbpass db_pass db_password)),
    (map { $_ => 'host' } qw(host hostname server dbhost db_host)),
    (map { $_ => 'db' } qw(name dbname database db_name)),
    (map { $_ => 'driver' } qw(driver dbdriver dbtype type)),
    port => 'port', socket => 'socket');

sub parse_php_config {
    my $code = php_code(shift);
    my (%kv, %v);
    while ($code =~ /define\(\s*['"]((?:DB|RABBITMQ|AMQP|REDIS)_[A-Z_]+)['"]\s*,
                     \s*['"]([^'"]*)['"]\s*\)/gx) {
        $kv{$1} //= $2;
    }
    $kv{"RABBITMQ_$_"} //= $kv{"AMQP_$_"} for qw(HOST USER PASS PASSWORD);
    while ($code =~ /(\$[A-Za-z_]\w*(?:\[\s*['"]\w+['"]\s*\])*)\[\s*['"](\w+)['"]\s*\]
                     \s*=\s*['"]([^'"]*)['"]/gx) {
        my ($array, $field, $value) = ($1, $PHP_FIELD{lc $2}, $3);
        $v{$field} //= $value if $field && $array =~ /db|database|mysql|pgsql|postgres/i;
    }
    my @out = env_records(\%kv, 0);
    push @out, {engine => ($v{driver} // '') =~ /pg|postgre/i ? 'postgres' : 'mysql',
                map { $_ => $v{$_} } qw(user pass host port socket db)}
        if grep { defined $v{$_} } qw(user pass host socket);
    return @out;
}

# A YAML scalar as written: quotes stripped, or a trailing ` #` comment dropped.
sub yaml_scalar {
    my $v = shift;
    return $2 if $v =~ /^(["'])(.*?)\1\s*(?:#.*)?\z/;
    $v =~ s/\s+#.*\z//;
    return length $v ? $v : undef;
}

# `${VAR}`, `${VAR:-x}`, `${VAR-x}` and `$VAR` from the project's .env, as compose fills
# them; undef when a variable stays unfilled.
sub interpolate {
    my ($v, $vars) = @_;
    return undef unless defined $v;
    my $ok = 1;
    $v =~ s~\$\$|\$\{([A-Za-z_]\w*)(?:(:?-)([^\}]*))?\}|\$([A-Za-z_]\w*)~
        my ($name, $op, $default) = ($1 // $4, $2, $3);
        my $got = defined $name ? $vars->{$name} : '$';
        $got = $default if defined $op && !length($got // '');
        $ok = 0 unless defined $got;
        $got // '';
    ~ge;
    return $ok && $v !~ /\$\{/ && length $v ? $v : undef;
}

# A compose file's `services.<name>.environment` (a mapping or a `- KEY=value` list), with
# the image and .env keys of a container's environment. Records keep service and folder.
sub parse_compose {
    my ($text, $path) = @_;
    my $dir = $path =~ s{/[^/]*\z}{}r;
    my %vars = map { kv_line($_) } split /\n/, read_source(($dir || '') . '/.env') // '';
    my ($in, $at, $child, $env_at, $svc, %env, @order);
    for my $line (split /\n/, $text) {
        next if $line =~ /^\s*(?:#.*)?\z/;
        my ($indent, $body) = $line =~ /^( *)(.*?)\s*\z/;
        $indent = length $indent;
        if ($indent == 0) {
            ($in, $at, $svc) = ($body =~ /^services:\z/, undef, undef);
            next;
        }
        next unless $in;
        $at //= $indent;
        if ($indent <= $at) {
            $svc = $indent == $at && $body =~ /^([A-Za-z0-9._-]+):\z/ ? $1 : undef;
            push @order, $svc if defined $svc && !$env{$svc};
            $env{$svc} //= {} if defined $svc;
            ($child, $env_at) = ();
            next;
        }
        next unless defined $svc;
        if (defined $env_at && $indent > $env_at) {
            my ($key, $value) = $body =~ /^-\s*(.+)\z/
                ? (yaml_scalar($1) // '') =~ /^([A-Za-z_]\w*)=(.*)\z/s
                : $body =~ /^([A-Za-z_]\w*):(?:\s+(.*))?\z/ ? ($1, yaml_scalar($2 // '')) : ();
            $env{$svc}{$key} //= interpolate($value, \%vars) if defined $key;
            next;
        }
        $child //= $indent;
        $env_at = $indent == $child && $body eq 'environment:' ? $indent : undef;
    }
    return map { my $s = $_; map { {%$_, service => $s, project => $dir} }
                 env_records($env{$s}, 1) } @order;
}

# A parameters.yml value: quotes undone (`''` and backslash escapes), or a ` #` comment
# dropped; undef for `~`, `null` and an empty value.
sub sf_scalar {
    my $v = shift;
    if ($v =~ /^'((?:[^']|'')*)'\s*(?:#.*)?\z/) {
        $v = $1 =~ s/''/'/gr;
    } elsif ($v =~ /^"((?:[^"\\]|\\.)*)"\s*(?:#.*)?\z/) {
        $v = $1 =~ s/\\(.)/$1/gr;
    } else {
        $v =~ s/\s+#.*\z//;
        return undef if $v =~ /^(?:~|null|Null|NULL)\z/;
    }
    return undef if $v =~ /^%[^%\s]+%\z/;    # %name%, %env(NAME)%: Symfony resolves these
    return length $v ? $v : undef;
}

# Broker key ends: <prefix>[<words>_]<end>, `vhost` read so it is never taken for a host.
my %SF_END = (host => 'host', port => 'port', user => 'user', username => 'user',
              password => 'pass', pass => 'pass', vhost => 'vhost');

# A Symfony parameters.yml: the direct children of the top-level `parameters:` mapping.
# Doctrine's database_* keys by database_driver; rabbitmq_/rabbit_/amqp_ and redis_ keys.
sub parse_symfony {
    my ($in, $at, %p);
    for my $line (split /\n/, shift) {
        next if $line =~ /^\s*(?:#.*)?\z/;
        my ($indent, $body) = $line =~ /^( *)(.*?)\s*\z/;
        if (!length $indent) {
            ($in, $at) = ($body =~ /^parameters:\s*(?:#.*)?\z/, undef);
            next;
        }
        next unless $in;
        $at //= length $indent;
        next unless length $indent == $at && $body =~ /^([A-Za-z0-9_.]+):(?:\s+(.*))?\z/;
        my ($key, $value) = (lc $1, $2 // '');
        $p{$key} = sf_scalar($value) unless exists $p{$key};
    }
    my $driver = $p{database_driver} // 'mysql';
    my $engine = $driver =~ /pgsql|postgres/ ? 'postgres' : $driver =~ /mysql/ ? 'mysql' : undef;
    my @out;
    push @out, {engine => $engine, user => $p{database_user}, pass => $p{database_password},
                host => $p{database_host}, port => $p{database_port}, db => $p{database_name}}
        if $engine;
    for (['rabbitmq', qr/(?:rabbitmq|rabbit|amqp)_/], ['redis', qr/redis_/]) {
        my ($name, $prefix) = @$_;
        my %v;
        for my $key (sort { length $a <=> length $b || $a cmp $b } keys %p) {
            next unless $key =~ /\A$prefix(?:\w*_)?(vhost|host|port|username|user|password|pass)\z/;
            $v{$SF_END{$1}} //= $p{$key};
        }
        push @out, {engine => $name, map { $_ => $v{$_} } qw(user pass host port)};
    }
    return @out;
}

# Records of one file, tagged with its kind and path.
sub from_file {
    my ($path, $kind, $parser) = @_;
    my $text = read_source($path) // return ();
    return map { {%$_, kind => $kind, file => $path} } $parser->($text, $path);
}

# Config files below one base, depth first in name order; links are never followed,
# except that the base itself may be one link.
sub search {
    my ($base, $depth, $out) = @_;
    return if excluded($base) || !lstat "$ROOT$base";
    if ($depth == 0 && -l _) {
        $base = link_target($base, readlink "$ROOT$base" // return) // return;
        return if excluded($base) || !lstat "$ROOT$base";
    }
    return if !-d _ || -l _ || $seen{"dir $base"}++;
    opendir my $dh, "$ROOT$base" or return;
    my @names = sort(grep { $_ ne '.' && $_ ne '..' } readdir $dh);
    closedir $dh;
    for my $name (@names) {
        my $path = ($base eq '/' ? '' : $base) . "/$name";
        next if excluded($path) || !lstat "$ROOT$path";
        if (-d _) {
            search($path, $depth + 1, $out) if $depth + 2 <= $DEPTH;
        } elsif (my $c = $CONFIGS{$name}) {
            push @$out, from_file($path, $c->[0], $c->[2])
                if -f _ && grep { $_ eq $ENGINE } @{$c->[1]};
        }
    }
}

sub read_lines {
    my $path = shift;
    return () if excluded($path);
    open my $fh, '<', "$ROOT$path" or return ();
    my @lines = <$fh>;
    close $fh;
    chomp @lines;
    return @lines;
}

sub hex4 { return inet_ntop(AF_INET, pack 'V', hex shift) }

sub hex6 {
    my ($hex, $words) = @_;
    my $raw = $words ? pack('V4', map { hex } unpack '(A8)4', $hex) : pack 'H32', $hex;
    return inet_ntop(AF_INET6, $raw);
}

# True for an Ethernet-type device (NIC, bridge, docker0, veth); tunnels (wg, tun, ppp)
# are not on-link in the decided sense. An unreadable type counts as not Ethernet.
my %ETHER;

sub ether {
    my $dev = shift;
    return $ETHER{$dev} //= $dev =~ /^[A-Za-z0-9_.:@-]+\z/
        && ((read_lines("/sys/class/net/$dev/type"))[0] // '') eq '1' ? 1 : 0;
}

# On-link prefixes: [family, packed network, prefix length].
sub on_link {
    my @nets;
    for (read_lines('/proc/net/route')) {
        my @f = split ' ';
        next unless @f >= 8 && $f[1] =~ /^[0-9A-F]{8}\z/i && hex($f[2]) == 0 && ether($f[0]);
        next if hex($f[7]) == 0 || (hex($f[3]) & 2);
        my $len = unpack '%32b*', pack 'V', hex $f[7];
        push @nets, [AF_INET, pack('V', hex $f[1]), $len];
    }
    for (read_lines('/proc/net/if_inet6')) {
        my @f = split ' ';
        push @nets, [AF_INET6, pack('H32', $f[0]), hex $f[2]] if @f >= 6 && ether($f[5]);
    }
    for (read_lines('/proc/net/ipv6_route')) {
        my @f = split ' ';
        next unless @f >= 10 && ether($f[9]) && hex($f[1]) > 0 && $f[4] =~ /^0{32}\z/;
        push @nets, [AF_INET6, pack('H32', $f[0]), hex $f[1]] unless hex($f[8]) & 2;
    }
    return @nets;
}

sub in_net {
    my ($raw, $net, $len) = @_;
    my $bits = length($raw) * 8;
    my $mask = pack "B$bits", '1' x $len;
    return ($raw & $mask) eq ($net & $mask);
}

my @NETS;

sub loopback {
    my ($family, $raw) = @_;
    return $family == AF_INET ? substr($raw, 0, 1) eq "\x7f" : $raw eq inet_pton(AF_INET6, '::1');
}

# The reach rule: loopback, or a private address inside an on-link prefix.
sub reached {
    my ($family, $raw) = @_;
    return 1 if loopback($family, $raw);
    my @private = $family == AF_INET ? (['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16])
        : (['fc00::', 7]);
    return 0 unless grep { in_net($raw, inet_pton($family, $_->[0]), $_->[1]) } @private;
    return scalar grep { $_->[0] == $family && in_net($raw, $_->[1], $_->[2]) } @NETS;
}

sub address {
    my ($family, $raw, $port) = @_;
    my $ip = inet_ntop($family, $raw);
    return $family == AF_INET ? "$ip:$port" : "[$ip]:$port";
}

my (@endpoints, %endpoint, %INODES);

sub add_endpoint {
    my ($address, $origin, $name) = @_;
    push @endpoints, [$ENGINE, $address, $origin, $name] unless $endpoint{$address}++;
    return $address;
}

# Listening TCP and unix sockets of this engine, sockets first, then loopback. Socket inodes
# are kept per address, to find one server behind several addresses.
sub listeners {
    my ($unix, $port, @other) = (shift, $PORT{$ENGINE});
    for my $path (grep { exists $unix->{$_} } @{$SOCKETS{$ENGINE}}) {
        add_endpoint($path, 'listen', '-');
        push @{$INODES{$path}}, $unix->{$path};
    }
    my @found;
    for my $v6 (0, 1) {
        for (read_lines($v6 ? '/proc/net/tcp6' : '/proc/net/tcp')) {
            my @f = split ' ';
            next unless @f > 9 && $f[3] eq '0A' && $f[1] =~ /^([0-9A-F]+):([0-9A-F]{4})\z/i;
            next unless hex($2) == $port;
            my $ip = $v6 ? hex6($1, 1) : hex4($1);
            $ip = $1 if $ip =~ /^::ffff:([0-9.]+)\z/i;
            push @found, [$ip, $f[9]];
        }
    }
    for (@found) {
        my ($ip, $inode, $kept) = @$_;
        my $family = $ip =~ /:/ ? AF_INET6 : AF_INET;
        my $raw = inet_pton($family, $ip);
        if ($ip eq '0.0.0.0' || $ip eq '127.0.0.1') {
            $kept = add_endpoint("127.0.0.1:$port", 'listen', '-');
        } elsif ($ip eq '::' || $ip eq '::1') {
            $kept = $endpoint{"127.0.0.1:$port"} ? "127.0.0.1:$port"
                : add_endpoint("[::1]:$port", 'listen', '-');
        } elsif (reached($family, $raw)) {
            push @other, $kept = address($family, $raw, $port);
        } else {
            note('outside reach', 'listen');
        }
        push @{$INODES{$kept}}, $inode if defined $kept && $inode =~ /^[1-9][0-9]*\z/;
    }
    add_endpoint($_, 'listen', '-') for @other;
}

# Addresses a config host names: literals as written, `localhost` as 127.0.0.1, others
# through the target's resolver (docker DNS inside a container), once per name.
my %RESOLVED;

sub resolve {
    my $host = shift;
    return [AF_INET, inet_pton(AF_INET, '127.0.0.1')] if $host eq 'localhost';
    for my $family (AF_INET, AF_INET6) {
        my $raw = inet_pton($family, $host);
        return [$family, $raw] if defined $raw;
    }
    return () unless $host =~ /^[A-Za-z0-9][A-Za-z0-9.-]*\z/;
    return @{$RESOLVED{$host} //= [lookup($host)]};
}

# One resolver call, cut off after 2 s, and after 10 s spent resolving in all: engine
# probes run under a 30 s timeout. The unsafe handler interrupts the C call.
my ($SPENT, $BUDGET, $PER_NAME) = (0, 10, 2);

sub lookup {
    my $host = shift;
    my $left = $BUDGET - $SPENT;
    return () if $left <= 0;
    my $limit = $left < $PER_NAME ? $left : $PER_NAME;
    my ($start, $err, @res) = (time);
    my $ok = timed($limit,
                   sub { ($err, @res) = getaddrinfo($host, '', {socktype => SOCK_STREAM}) });
    $SPENT += time - $start;
    return () if !$ok || $err;
    return map {
        $_->{family} == AF_INET ? [AF_INET, (unpack_sockaddr_in($_->{addr}))[1]]
            : [AF_INET6, (unpack_sockaddr_in6($_->{addr}))[1]]
    } grep { $_->{family} == AF_INET || $_->{family} == AF_INET6 } @res;
}

# The endpoint a record names, added to the list; '-' when it names none that is kept.
sub record_endpoint {
    my ($rec, $unix) = @_;
    my ($host, $port, $socket) = ($rec->{host} // '', $rec->{port}, $rec->{socket});
    ($host, $socket) = ('', $1) if $host =~ m{^[^/]*:(/.+)\z};
    ($host, $port) = ($1, $2 // $port) if $host =~ /^\[([^\]]+)\](?::([0-9]+))?\z/
        || $host =~ /^([^:]+):([0-9]+)\z/;
    my $mapped = labelled($rec, $host, $socket);
    if (!$mapped && defined $socket && length $socket) {
        # Debian links /var/run to /run: a config may name either spelling of a listener.
        my $alt = $socket =~ m{^/var/run/} ? $socket =~ s{^/var}{}r
            : $socket =~ m{^/run/} ? "/var$socket" : $socket;
        for ($socket, $alt) { return add_endpoint($_, $rec->{kind}, '-') if exists $unix->{$_} }
        note('outside reach', $rec->{file});
        return '-';
    }
    return '-' unless $mapped || length $host;
    # MySQL's `localhost` is the socket: one server, not a new endpoint.
    my ($sock) = map { $_->[1] } grep { $_->[2] eq 'listen' && $_->[1] =~ m{^/} } @endpoints;
    return $sock if !$mapped && $ENGINE eq 'mysql' && $host eq 'localhost' && defined $sock;
    $port = $PORT{$ENGINE} if $ENGINE eq 'rabbitmq' || !defined $port || $port !~ /^[0-9]{1,5}\z/
        || $port < 1 || $port > 65535;
    my ($name, @addrs) = $mapped ? @$mapped : ($host, resolve($host));
    return do { note('unresolved name', $rec->{file}); '-' } unless @addrs;
    my @kept = map { $mapped ? $_ : same_listener($_) }
        map { address(@$_, $port) } grep { reached(@$_) } @addrs;
    return do { note('outside reach', $rec->{file}); '-' } unless @kept;
    add_endpoint($_, $rec->{kind}, $name) for @kept;
    return $kept[0];
}

# A loopback address at a port where this engine has a loopback listener is that listener.
sub same_listener {
    my $address = shift;
    return $address if !is_loop($address) || $endpoint{$address};
    my $port = (split_address($address))[1];
    my ($listen) = grep { is_loop($_) && (split_address($_))[1] == $port }
        map { $_->[1] } grep { $_->[2] eq 'listen' } @endpoints;
    return $listen // $address;
}

# The containers a compose record means, from the labels: [name, [family, raw]...] for its
# own service (no host, localhost or loopback) or another service of its project.
sub labelled {
    my ($rec, $host, $socket) = @_;
    my $project = $LABELS{$rec->{project} // return undef} // return undef;
    my $own = !length $host && !length($socket // '')
        || $host eq 'localhost' || $host =~ /^(?:127\.[0-9.]+|::1)\z/;
    my $service = $own ? $rec->{service} : $host;
    my $ips = $project->{$service} // return undef;
    return @$ips ? [$service, map { [AF_INET, inet_pton(AF_INET, $_)] } @$ips] : undef;
}

# A record with none of these says nothing; one with a host but no secret names an endpoint
# (a Redis without a password, say) and is no source.
my @FIELDS = qw(user pass host socket);

# The home folder of every /etc/passwd account, once each; /root is root-my-cnf's.
sub homes {
    my %once = ('/' => 1, '/root' => 1);
    return grep { m{^/} && !$once{$_}++ }
        map { (split /:/, $_, 7)[5] // '' } read_lines('/etc/passwd');
}

# RabbitMQ's new-style config files: /etc/rabbitmq/*.conf, then conf.d/*.conf, by name.
sub rabbit_confs {
    my @files;
    for my $dir ('/etc/rabbitmq', '/etc/rabbitmq/conf.d') {
        next if excluded($dir) || !opendir my $dh, "$ROOT$dir";
        my @names = grep { /\A[^\n\/]+\.conf\z/ } readdir $dh;
        push @files, map { "$dir/$_" }
            sort { ($b eq 'rabbitmq.conf') <=> ($a eq 'rabbitmq.conf') || $a cmp $b } @names;
        closedir $dh;
    }
    return @files;
}

sub records {
    my @recs;
    if ($ENGINE eq 'mysql') {
        push @recs, from_file('/etc/mysql/debian.cnf', 'debian-cnf', \&parse_cnf);
        push @recs, from_file('/root/.my.cnf', 'root-my-cnf', \&parse_cnf);
        push @recs, from_file("$_/.my.cnf", 'home-my-cnf', \&parse_cnf) for homes();
    }
    push @recs, map { from_file($_, 'rabbitmq-conf', \&parse_rabbit_conf) } rabbit_confs()
        if $ENGINE eq 'rabbitmq';
    push @recs, from_file($_->[2], 'target-file', $FORMATS{$_->[1]})
        for grep { $_->[0] eq $ENGINE } @FILES;
    for my $dir (sort keys %LABELS) {
        push @recs, from_file("$dir/$_", 'compose', \&parse_compose) for @COMPOSE;
    }
    my @bases = @BASES;
    if (!excluded('/home') && opendir my $dh, "$ROOT/home") {
        push @bases, map { "/home/$_" } sort(grep { $_ ne '.' && $_ ne '..' } readdir $dh);
        closedir $dh;
    }
    my $cwd = excluded('/proc/1/cwd') ? undef : readlink "$ROOT/proc/1/cwd";
    push @bases, $cwd if defined $cwd && $cwd =~ m{^/.} && $cwd !~ m{\n};
    search($_, 0, \@recs) for @bases;
    push @recs, from_file('/proc/1/environ', 'proc-environ', \&parse_environ);
    my $n = 0;
    $_->{order} = $n++ for @recs;
    return sort { $RANK{$a->{kind}} <=> $RANK{$b->{kind}} || $a->{file} cmp $b->{file}
                  || $a->{order} <=> $b->{order} }
        grep { $_->{engine} eq $ENGINE && grep { length } map { $_ // '' } @$_{@FIELDS} } @recs;
}


sub secret_less { return !length($_[0]{user} // '') && !length($_[0]{pass} // '') }

# A port of the rabbit_confs files: the first of KEYS set, else DEFAULT. The management port is
# `management.tcp.port` (or the legacy `management.listener.port`), else 15672.
sub rabbit_port {
    my ($default, @keys) = @_;
    my $text = join "\n", map { read_source($_) // '' } rabbit_confs();
    for my $key (@keys) {
        next unless $text =~ /^\s*\Q$key\E\s*=\s*([0-9]{1,5})\s*$/m;
        return $1 if $1 >= 1 && $1 <= 65535;
    }
    return $default;
}

# True when this target listens on one of these TCP ports, on any address.
sub listening {
    my %want = map { $_ => 1 } @_;
    for my $file ('/proc/net/tcp', '/proc/net/tcp6') {
        for (read_lines($file)) {
            my @f = split ' ';
            return 1 if @f > 3 && $f[3] eq '0A' && $f[1] =~ /:([0-9A-F]{4})\z/i && $want{hex $1};
        }
    }
    return 0;
}

# Why no management endpoint was found: TLS only (core perl has no TLS), or AMQP without
# the management plugin; undef when RabbitMQ does not listen here.
sub rabbit_absent {
    return undef if listening($PORT{rabbitmq});    # out of reach: the notes say so
    return 'management API on TLS only' if listening(rabbit_port(15671, 'management.ssl.port'));
    return 'management API absent' if listening(5672, 5671);
    return undef;
}

sub is_loop { return $_[0] =~ /^(?:127\.[0-9.]+|\[::1\]):[0-9]+\z/ }

# The pid owning each wanted socket inode, from the /proc/<pid>/fd links (root reads all).
sub socket_owners {
    my $want = shift;
    my %owner;
    return %owner if excluded('/proc');
    opendir my $dh, "$ROOT/proc" or return %owner;
    for my $pid (sort { $a <=> $b } grep { /^[0-9]+\z/ } readdir $dh) {
        opendir my $fds, "$ROOT/proc/$pid/fd" or next;
        for my $fd (grep { /^[0-9]+\z/ } readdir $fds) {
            my $link = readlink "$ROOT/proc/$pid/fd/$fd" // next;
            $owner{$1} //= $pid if $link =~ /^socket:\[([0-9]+)\]\z/ && $want->{$1};
        }
        closedir $fds;
    }
    closedir $dh;
    return %owner;
}

# Servers, each a list of addresses: a socket and a loopback listener that one process owns
# are one server (noted `same server`); without that evidence endpoints stay apart.
sub servers {
    my @local = grep { $_->[1] =~ m{^/} || is_loop($_->[1]) } @endpoints;
    my %want = map { $_ => 1 } map { @{$INODES{$_->[1]} // []} } @local;
    my %owner = (grep { $_->[1] =~ m{^/} } @local) && (grep { $_->[1] !~ m{^/} } @local)
        ? socket_owners(\%want) : ();
    my (@servers, %by_pid);
    for my $address (map { $_->[1] } @endpoints) {
        my $local = $address =~ m{^/} || is_loop($address);
        my ($pid) = grep { defined } map { $owner{$_} } $local ? @{$INODES{$address} // []} : ();
        if (defined $pid && $by_pid{$pid}) {
            push @{$by_pid{$pid}{addresses}}, $address;
            note('same server', $address);
            next;
        }
        push @servers, {addresses => [$address]};
        $by_pid{$pid} = $servers[-1] if defined $pid;
    }
    return \@servers;
}

# Endpoints, sources and servers; each source keeps its secret in memory for the login half.
sub discover {
    my %unix;
    for (read_lines('/proc/net/unix')) {
        my @f = split ' ';
        $unix{$f[7]} = $f[6] if @f >= 8 && $f[3] eq '00010000';
    }
    $PORT{rabbitmq} = rabbit_port(15672, 'management.tcp.port', 'management.listener.port')
        if $ENGINE eq 'rabbitmq';
    @NETS = on_link();
    listeners(\%unix);
    my (@sources, %dup);
    for my $rec (records()) {
        $rec->{address} = record_endpoint($rec, \%unix);
        next if secret_less($rec);
        my $key = join "\0", map { $_ // '' } @$rec{qw(kind file user pass address)};
        push @sources, $rec unless $dup{$key}++;
    }
    my @socket = grep { $_->[1] =~ m{^/} } @endpoints;
    my @loop = grep { $_->[1] =~ /^(127\.0\.0\.1|\[::1\]):/ } @endpoints;
    my @admin;
    push @admin, {kind => 'socket', address => $socket[0][1]} if $ENGINE eq 'mysql' && @socket;
    push @admin, {kind => 'peer', address => $socket[0][1]} if $ENGINE eq 'postgres' && @socket;
    push @admin, {kind => 'none'} if $ENGINE eq 'redis';
    push @admin, {kind => 'guest', user => 'guest', pass => 'guest', address => $loop[0][1]}
        if $ENGINE eq 'rabbitmq' && @loop;
    my @first = grep { $RANK{$_->{kind}} < $RANK{'guest'} } @sources;
    my @rest = grep { $RANK{$_->{kind}} >= $RANK{'guest'} } @sources;
    return (\@endpoints, [@admin[grep { $admin[$_]{kind} ne 'guest' } 0 .. $#admin], @first,
                          (grep { $_->{kind} eq 'guest' } @admin), @rest], servers());
}

sub esc { my $s = shift // '-'; $s =~ s/([\\\t\n\r])/sprintf '\\x%02x', ord $1/ge; $s }

sub print_discovery {
    my ($endpoints, $sources) = @_;
    print "## endpoints\n";
    print join("\t", map { esc($_) } @$_), "\n" for @$endpoints;
    print "## sources\n";
    print join("\t", $_->{kind}, esc($_->{file}), length($_->{user} // '') ? 'yes' : 'no',
               esc($_->{address})), "\n" for @$sources;
    print "## notes\n";
    print join("\t", $_->[0], esc($_->[1])), "\n" for @notes;
}

# The login half.

# Runs code under an alarm of LIMIT seconds; false when it timed out or died. The unsafe
# handler interrupts a blocking call (connect, read, getaddrinfo).
sub timed {
    my ($limit, $code) = @_;
    my $old = POSIX::SigAction->new;
    POSIX::sigaction(SIGALRM, POSIX::SigAction->new(sub { die "timeout\n" }), $old);
    my $ok = eval { alarm $limit; $code->(); alarm 0; 1 };
    alarm 0;
    POSIX::sigaction(SIGALRM, $old);
    return $ok;
}

sub split_address {
    my $address = shift;
    return $address =~ /^\[(.+)\]:([0-9]+)\z/ || $address =~ /^(.+):([0-9]+)\z/ ? ($1, $2) : ();
}

# The address a source logs in at on one server, or undef when the source does not apply.
# A source naming a host outside this server never applies: its secret goes nowhere else.
sub login_address {
    my ($src, $srv) = @_;
    my @addr = @{$srv->{addresses}};
    my ($sock) = grep { m{^/} } @addr;
    my ($loop) = grep { is_loop($_) } @addr;
    my $kind = $src->{kind};
    return $sock if $kind eq 'socket' || $kind eq 'peer';
    return $loop if $kind eq 'guest';
    return $addr[0] if $kind eq 'none';
    my $named = $src->{address} // '-';
    if ($named ne '-') {
        return undef unless grep { $_ eq $named } @addr;
        # MySQL's `localhost` means the socket: its accounts are 'user'@'localhost'.
        return $ENGINE eq 'mysql' && ($src->{host} // '') eq 'localhost' && $sock || $named;
    }
    return undef if length($src->{host} // '') || length($src->{socket} // '');
    return $ENGINE eq 'postgres' ? $loop // $sock : $sock // $loop;
}

# An option-file value, quoted; undef when it cannot be written safely.
sub cnf_value {
    my $v = shift;
    return undef if $v =~ /[\n\r\0]/;
    $v =~ s/\\/\\\\/g;
    $v =~ s/\t/\\t/g;
    return $v !~ /"/ ? qq{"$v"} : $v !~ /'/ ? qq{'$v'} : undef;
}

# The attempts for one server in source order, and the sources left out with a reason.
sub attempts {
    my ($srv, $sources) = @_;
    my (@plan, @skipped);
    for my $src (@$sources) {
        my $address = login_address($src, $srv) // next;
        my $why = $src->{kind} =~ /^(?:socket|peer)\z/ && $> != 0 ? 'needs root'
            : $src->{kind} eq 'peer' && !defined getpwnam('postgres') ? 'no postgres user'
            : $ENGINE eq 'mysql' && grep({ defined($_) && !defined(cnf_value($_)) }
                                         @$src{qw(user pass)}) ? 'not usable'
            : undef;
        if ($why) {
            push @skipped, [$src->{kind}, $src->{file}, $why];
        } else {
            push @plan, {src => $src, address => $address};
        }
    }
    return (\@plan, \@skipped);
}

sub base_env { return (PATH => $ENV{PATH} // '/usr/bin:/bin', LC_ALL => 'C',
                       HOME => '/nonexistent') }

sub find_client {
    my $name = shift;
    for my $dir (grep { m{^/} } split /:/, $ENV{PATH} // '') {
        return "$dir/$name" if -f "$dir/$name" && -x _;
    }
    return undef;
}

# mysql reads user and secret from an inherited pipe: argv [client, args], env, option file.
sub mysql_call {
    my ($client, $try) = @_;
    my ($src, $address) = @$try{qw(src address)};
    my $user = $src->{kind} eq 'socket' ? 'root' : $src->{user};
    my $cnf = "[client]\n";
    $cnf .= 'user=' . cnf_value($user) . "\n" if length($user // '');
    $cnf .= 'password=' . cnf_value($src->{pass}) . "\n" if length($src->{pass} // '');
    if ($address =~ m{^/}) {
        $cnf .= "socket=$ROOT$address\n";
    } else {
        my ($host, $port) = split_address($address);
        $cnf .= "host=$host\nport=$port\n";
    }
    # -n flushes after each statement, so the READ ONLY gate can be read back in time.
    return ([$client, '--defaults-file=/dev/fd/%FD%', '--no-auto-rehash', '-N', '-B', '-n',
             '--force', '--connect-timeout=5'], {base_env()}, $cnf, undef);
}

# psql gets its secret in PGPASSWORD (libpq takes no pgpass that is not a regular file);
# peer auth runs as the postgres user, switched with setuid, never su (a PAM session).
sub pg_call {
    my ($client, $try) = @_;
    my ($src, $address) = @$try{qw(src address)};
    my ($host, $port) = $address =~ m{^(/.*)/\.s\.PGSQL\.([0-9]+)\z} ? ("$ROOT$1", $2)
        : split_address($address);
    my %env = (base_env(), PGHOST => $host, PGPORT => $port,
               PGDATABASE => $try->{db} // 'postgres',
               PGCONNECT_TIMEOUT => 5,
               PGOPTIONS => '-c default_transaction_read_only=on -c statement_timeout=5s');
    my $user = $src->{kind} eq 'peer' ? 'postgres' : $src->{user};
    $env{PGUSER} = $user if length($user // '');
    $env{PGPASSWORD} = $src->{pass} if length($src->{pass} // '');
    my $uid = $src->{kind} eq 'peer' ? [(getpwnam 'postgres')[2, 3]] : undef;
    # -w: never prompt; without it psql would read a stdin line as the password.
    return ([$client, '-X', '-q', '-w', '-A', '-t', '-F', "\t"], \%env, undef, $uid);
}

# One client run: statements on stdin, stdout and stderr read together under the alarm.
# INPUT is [gate, rest]: a gate (MySQL's READ ONLY and the `## preamble` marker) goes
# first; the rest follows only when nothing came back before the marker.
# Returns (status, text): status `done`, `refused`, `timeout` or `fail` (no process).
sub run_client {
    my ($argv, $env, $input, $cnf, $uid) = @_;
    my ($gate, $rest, $then) = @$input;
    my @argv = @$argv;
    pipe(my $in_r, my $in_w) && pipe(my $out_r, my $out_w) or return ('fail', '');
    my $cnf_r;
    if (defined $cnf) {    # a few hundred bytes: the pipe buffer holds them all
        pipe($cnf_r, my $cnf_w) or return ('fail', '');
        my $n = syswrite $cnf_w, $cnf;
        close $cnf_w;
        return ('fail', '') unless defined $n && $n == length $cnf && fcntl $cnf_r, F_SETFD, 0;
        my $fd = fileno $cnf_r;
        s/%FD%/$fd/ for @argv;
    }
    my $pid = fork;
    return ('fail', '') unless defined $pid;
    if (!$pid) {
        POSIX::dup2(fileno $in_r, 0);
        POSIX::dup2(fileno $out_w, 1);
        POSIX::dup2(fileno $out_w, 2);
        if ($uid) {    # real, effective and saved ids all move: gid, then groups, then uid
            POSIX::setgid($uid->[1]);
            $) = "$uid->[1] $uid->[1]";
            POSIX::setuid($uid->[0]);
            POSIX::_exit(126) if $( != $uid->[1] || (split ' ', $))[0] != $uid->[1]
                || $< != $uid->[0] || $> != $uid->[0];
        }
        $SIG{PIPE} = 'DEFAULT';
        %ENV = %$env;
        exec { $argv[0] } @argv or POSIX::_exit(127);
    }
    close $in_r;
    close $out_w;
    close $cnf_r if $cnf_r;
    # Statements are small (no pipe-buffer deadlock); a client that quit gives EPIPE.
    my ($text, $status, $open) = ('', 'done', 1);
    my $read = sub { length $text < $MAX_OUT && sysread $out_r, $text, 65536, length $text };
    # THEN is [marker, code]: once `## marker` came back, code(text so far) is sent.
    my $send_rest = sub {
        syswrite $in_w, $rest;
        return unless $then;
        until ($text =~ /^## \Q$then->[0]\E$/m) { $read->() or return }
        syswrite $in_w, $then->[1]->($text);
    };
    my $ok = timed($ALARM, sub {
        if (defined $gate) {
            syswrite $in_w, $gate;
            until ($text =~ /^## preamble$/m) { $read->() or last }
            my ($before) = $text =~ /\A(.*?)^## preamble$/ms;
            if (defined $before && $before =~ /\S/) {
                $status = 'refused';    # end the session: nothing more is sent
            } elsif (defined $before) {
                $send_rest->();
            }
        } else {
            $send_rest->();
        }
        close $in_w;
        $open = 0;
        1 while $read->();
    });
    close $in_w if $open;
    close $out_r;
    kill SIGKILL, $pid if !$ok || length $text >= $MAX_OUT;
    waitpid $pid, 0;
    return ($ok ? $status : 'timeout', $text);
}

# [gate, rest] for run_client. MySQL's gate is READ ONLY alone, then the marker (the name
# `preamble` is reserved); its limits follow, the one the server family lacks is refused.
sub sql_input {
    my $names = shift;
    my $gate = $PREAMBLE{$ENGINE}
        ? join('', map { "$_;\n" } @{$PREAMBLE{$ENGINE}}, "SELECT '## preamble'") : undef;
    my $pick = $PICK{$ENGINE} // {};
    my ($at) = grep { $pick->{$names->[$_]} } 0 .. $#$names;
    my @now = defined $at ? @$names[0 .. $at - 1] : @$names;
    my $rest = join '', map { sql_line($_) } @{$LIMITS{$ENGINE} // []},
        map({ ("SELECT '## $_'", @{$QUERIES{$ENGINE}{$_}}) } @now),
        defined $at ? "SELECT '## $names->[$at]'" : ();
    return [$gate, $rest] unless defined $at;
    # From the first picked name on, statements wait for the version row.
    my $later = sub {
        my ($row) = $_[0] =~ /^## version\n([^\n]*)/m;
        my @todo = @$names[$at .. $#$names];
        return join '', map { sql_line($_) } map {
            my $list = $QUERIES{$ENGINE}{$todo[$_]};
            ($_ ? "SELECT '## $todo[$_]'" : (),
             $pick->{$todo[$_]} ? $list->[$pick->{$todo[$_]}->($row // '')] : @$list)
        } 0 .. $#todo;
    };
    return [$gate, $rest, [$names->[$at], $later]];
}

# One statement line on a client's stdin. A psql meta-command line (`\if`, or a query
# ending in `\gset`) takes no `;`.
sub sql_line { return $_[0] =~ m{^\\|\\gset\z} ? "$_[0]\n" : "$_[0];\n" }

# The pickers' version row is the first line of `## version`: `8.0.36-...`, `10.6.2-MariaDB`.
sub mysql_at_least {
    my ($row, @want) = @_;
    my @have = $row =~ /^(?:5\.5\.5-)?([0-9]+)\.([0-9]+)\.([0-9]+)/ or return 0;
    for (0 .. 2) { return $have[$_] > $want[$_] if $have[$_] != $want[$_] }
    return 1;
}

# REPLICA since MySQL 8.0.22 and MariaDB 10.5.1; SLAVE before, or when the version is unread.
sub mysql_replica_pick {
    my $row = shift;
    return mysql_at_least($row, $row =~ /mariadb/i ? (10, 5, 1) : (8, 0, 22)) ? 0 : 1;
}

# account_locked since MySQL 5.7.6; MariaDB and older MySQL keep the Password column.
sub mysql_accounts_pick {
    my $row = shift;
    return $row !~ /mariadb/i && mysql_at_least($row, 5, 7, 6) ? 0 : 1;
}

# The parts of a client's text, split at the expected markers in order; text before the
# first marker (the preamble's replies) is dropped.
sub sql_parts {
    my ($text, $names) = @_;
    my ($i, @parts) = (0);
    for my $line (split /\n/, $text) {
        if ($i < @$names && $line eq "## $names->[$i]") {
            push @parts, [$names->[$i++], ''];
        } elsif (@parts) {
            $parts[-1][1] .= "$line\n";
        }
    }
    return \@parts;
}

# MySQL and PostgreSQL: one client per attempt, the first that reaches the markers wins.
sub sql_session {
    my ($plan, $names, $client) = @_;
    my ($failed, @queue) = (0, @$plan);
    while (my $try = shift @queue) {
        last if $failed >= $CAP;
        my @call = $ENGINE eq 'mysql' ? mysql_call($client, $try) : pg_call($client, $try);
        my ($status, $text) = run_client($call[0], $call[1], sql_input($names), @call[2, 3]);
        return {failed => $failed, reason => 'client failed'} if $status eq 'fail';
        return {%$try, failed => $failed, reason => 'read-only session refused'}
            if $status eq 'refused';
        if ($text =~ /^## \Q$names->[0]\E$/m) {
            return {%$try, failed => $failed, parts => sql_parts($text, $names),
                    cut => $status ne 'done'};
        }
        $failed++;
        return {failed => $failed, reason => 'timeout'} if $status eq 'timeout';
        unshift @queue, {%$try, db => $try->{src}{db}} if pg_db_refused($try, $text);
    }
    return {failed => $failed, reason => $failed ? 'login failed' : 'no credential'};
}

# True when psql was refused the `postgres` database itself, and the source names its own:
# that source is tried once more there. The text is read here only, never printed.
sub pg_db_refused {
    my ($try, $text) = @_;
    my $db = $try->{src}{db} // '';
    return 0 unless $ENGINE eq 'postgres' && !defined $try->{db} && length $db
        && $db ne 'postgres';
    return $text =~ /database "postgres" does not exist/
        || $text =~ /permission denied for database/
        || $text =~ /no pg_hba\.conf entry .*database "postgres"/;
}

# The databases to open after the main session: connectable, not templates, sized (CONNECT
# granted), the 20 largest, the connection database left out. Unsafe names are refused.
sub pg_other_dbs {
    my $r = shift;
    my ($part) = grep { $_->[0] eq 'databases' } @{$r->{parts}};
    my $current = $r->{db} // 'postgres';
    my @rows = grep { @$_ == 4 && $_->[1] =~ /^[0-9]+\z/ && $_->[2] eq 't' && $_->[3] eq 'f' }
        map { [split /\t/, $_, -1] } split /\n/, $part ? $part->[1] : '';
    my @top = grep { defined }
        (sort { $b->[1] <=> $a->[1] || $a->[0] cmp $b->[0] } @rows)[0 .. $DB_MAX - 1];
    return grep { $_ ne $current } map { $_->[0] } @top;
}

# The per-database names in each other database, one psql each with the working source;
# rows are appended to the main session's parts. Returns [name, reason] of those not read.
sub pg_databases {
    my ($r, $names, $client) = @_;
    my %want = map { $_ => 1 } @$names;
    my @per = grep { $want{$_} } @{$PER_DB{postgres}};
    return [] unless @per && $want{databases};
    my %part = map { $_->[0] => $_ } @{$r->{parts}};
    my ($fails, @not) = (0);
    for my $db (pg_other_dbs($r)) {
        if ($db =~ /[\x00-\x1f\x7f=]|:\/\//) { push @not, [$db, 'name refused']; next }
        if ($fails >= $DB_FAILS || time - $^T >= $DB_BUDGET) {
            push @not, [$db, 'not opened'];
            next;
        }
        # pg_stat_statements covers the cluster: read from the first database that has it.
        my @names = (@per, ($part{statements} // [0, ''])->[1] eq $PG_NO_STATEMENTS
                     ? 'statements' : ());
        my @call = pg_call($client, {%$r, db => $db});
        my ($status, $text) = run_client($call[0], $call[1], sql_input(\@names), @call[2, 3]);
        if ($status eq 'fail' || $text !~ /^## \Q$per[0]\E$/m) {
            $fails++;
            push @not, [$db, $status eq 'timeout' ? 'timeout' : 'connection failed'];
            next;
        }
        for (@{sql_parts($text, \@names)}) {
            if ($_->[0] ne 'statements') {
                $part{$_->[0]}[1] .= $_->[1];
            } elsif ($_->[1] ne $PG_NO_STATEMENTS) {
                $part{statements}[1] = $_->[1];
            }
        }
        next if $status eq 'done';
        $fails++;
        push @not, [$db, 'timeout'];
    }
    return \@not;
}

# Buffered socket reads: {sock, buf}. Each returns undef at end of stream or past the cap.
sub io_fill {
    my $io = shift;
    return 0 if length $io->{buf} >= $MAX_OUT;
    return sysread($io->{sock}, $io->{buf}, 65536, length $io->{buf}) || 0;
}

sub io_until {
    my ($io, $sep) = @_;
    my $at;
    until (($at = index $io->{buf}, $sep) >= 0) { io_fill($io) or return undef }
    my $text = substr $io->{buf}, 0, $at;
    substr($io->{buf}, 0, $at + length $sep, '');
    return $text;
}

sub io_bytes {
    my ($io, $n) = @_;
    return undef if $n > $MAX_OUT;
    while (length $io->{buf} < $n) { io_fill($io) or return undef }
    return substr($io->{buf}, 0, $n, '');
}

sub send_all {
    my ($sock, $data) = @_;
    while (length $data) {
        my $n = syswrite $sock, $data;
        return 0 unless $n;
        substr($data, 0, $n, '');
    }
    return 1;
}

# A connected stream socket to an address (unix path, ip:port or [ip6]:port), or undef.
sub connect_to {
    my $address = shift;
    my ($family, $sockaddr);
    if ($address =~ m{^/}) {
        ($family, $sockaddr) = (AF_UNIX, pack_sockaddr_un("$ROOT$address"));
    } else {
        my ($host, $port) = split_address($address);
        $family = $host =~ /:/ ? AF_INET6 : AF_INET;
        my $raw = inet_pton($family, $host) // return undef;
        $sockaddr = $family == AF_INET ? pack_sockaddr_in($port, $raw)
            : pack_sockaddr_in6($port, $raw);
    }
    socket(my $sock, $family, SOCK_STREAM, 0) or return undef;
    connect($sock, $sockaddr) or return undef;
    return {sock => $sock, buf => ''};
}

# One RESP2 command and its reply: {type => '+', '-', ':', '$' or '*', value}, or undef.
sub resp {
    my ($io, @args) = @_;
    send_all($io->{sock}, '*' . @args . "\r\n" . join '', map { '$' . length($_) . "\r\n$_\r\n" }
             @args) or return undef;
    return resp_read($io);
}

sub resp_read {
    my $io = shift;
    my $line = io_until($io, "\r\n") // return undef;
    my ($type, $rest) = (substr($line, 0, 1), substr($line, 1));
    return {type => $type, value => $rest} if $type =~ /^[-+:]\z/;
    return undef unless $type =~ /^[\$*]\z/ && $rest =~ /^(?:-1|[0-9]{1,9})\z/;
    return {type => $type, value => undef} if $rest eq '-1';
    if ($type eq '$') {
        my $data = io_bytes($io, $rest + 2) // return undef;
        return {type => $type, value => substr $data, 0, $rest};
    }
    my @items;
    for (1 .. $rest) { push @items, resp_read($io) // return undef }
    return {type => $type, value => \@items};
}

sub render {
    my $reply = shift;
    return join '', map { render($_) } @{$reply->{value}} if ref $reply->{value};
    return '' unless defined $reply->{value};
    my $text = ($reply->{type} eq '-' ? '-' : '') . $reply->{value};
    $text =~ s/\r\n/\n/g;
    return $text =~ /\n\z/ ? $text : "$text\n";
}

# Redis: one connection. `INFO server` first (source `none`); on -NOAUTH, `AUTH` with each
# further source on the same connection. Every try counts toward the cap.
sub redis_session {
    my ($plan, $names, undef, $srv) = @_;
    my $address = $srv->{addresses}[0];
    my ($failed, $result, %cache) = (0);
    my $ok = timed($ALARM, sub {
        my $io = connect_to($address)
            // return $result = {failed => 0, reason => 'connection failed'};
        for my $try (@$plan) {
            last if $failed >= $CAP;
            my $src = $try->{src};
            my @cmd = $src->{kind} eq 'none' ? (split ' ', $QUERIES{redis}{version}[0])
                : ($LOGIN{redis}[0], length($src->{user} // '') ? $src->{user} : (),
                   $src->{pass} // '');
            my $reply = resp($io, @cmd)
                // return $result = {failed => $failed, reason => 'connection failed'};
            # Only -NOAUTH asks for a password; any other refusal sends no secret.
            return $result = {failed => $failed, reason => 'INFO refused'}
                if $src->{kind} eq 'none' && $reply->{type} eq '-' && $reply->{value} !~ /^NOAUTH/;
            if ($reply->{type} eq '-') { $failed++; next }
            $cache{$QUERIES{redis}{version}[0]} = $reply if $src->{kind} eq 'none';
            $result = {%$try, address => $address, failed => $failed, parts => []};
            for my $name (@$names) {
                my ($title, $body) = ($name, '');
                for my $command (@{$QUERIES{redis}{$name}}) {
                    my $r = $cache{$command} // resp($io, split ' ', $command)
                        // return $result->{cut} = 1;
                    # Renamed, disabled or not allowed: the name's part says so, no error text.
                    if ($r->{type} eq '-') {
                        ($title, $body) = ("$name not read: " . (split ' ', $command)[0]
                                           . ' unavailable', '');
                        last;
                    }
                    $body .= render($r);
                }
                push @{$result->{parts}}, [$title, $body];
            }
            return;
        }
        $result = {failed => $failed, reason => $failed ? 'login failed' : 'no credential'};
    });
    return timed_out($result, $failed, $ok);
}

# The result after a timed session: what it got, marked cut, or a timeout before login.
sub timed_out {
    my ($result, $failed, $ok) = @_;
    return $result if $ok && $result;
    return {%$result, cut => 1} if $result && $result->{parts};
    return {failed => $failed, reason => $ok ? 'connection failed' : 'timeout'};
}

# One HTTP/1.1 GET on a kept connection, reconnecting when the server closed it.
sub http_get {
    my ($http, $path, $auth) = @_;
    $http->{io} //= connect_to($http->{address})
        // do { $http->{refused} = $! == POSIX::ECONNREFUSED(); return () };
    my $request = "GET $path HTTP/1.1\r\nHost: $http->{address}\r\nAuthorization: Basic $auth"
        . "\r\nAccept: application/json\r\n\r\n";
    send_all($http->{io}{sock}, $request) or return ();
    my $io = $http->{io};
    my $head = io_until($io, "\r\n\r\n") // return ();
    my ($status) = $head =~ m{\AHTTP/1\.[01] ([0-9]{3})} or return ();
    my %h;
    $h{lc $1} = $2 while $head =~ /^([A-Za-z-]+):[ \t]*(.*?)[ \t\r]*$/mg;    # CRLF lines
    my $body = '';
    if (($h{'transfer-encoding'} // '') =~ /chunked/i) {
        while (1) {
            my $size = io_until($io, "\r\n") // return ();
            return () unless $size =~ /^([0-9A-Fa-f]{1,7})(?:;.*)?\z/;
            my $n = hex $1;
            last if $n == 0;
            my $chunk = io_bytes($io, $n + 2) // return ();
            $body .= substr $chunk, 0, $n;
        }
        1 while length(io_until($io, "\r\n") // return ());    # trailers up to the blank line
    } elsif (($h{'content-length'} // '') =~ /^[0-9]{1,9}\z/) {
        $body = io_bytes($io, $h{'content-length'}) // return ();
    } else {
        1 while io_fill($io);
        ($body, $io->{buf}, $h{connection}) = ($io->{buf}, '', 'close');
    }
    if (lc($h{connection} // '') eq 'close') {
        close $io->{sock};
        delete $http->{io};
    }
    return ($status, $body);
}

# A RabbitMQ reply as printed. Users keep only name and tags, whatever the server sent, so
# no password hash is printed; undef when the users reply is not a list of objects.
sub rabbit_reply {
    my ($name, $body) = @_;
    return $body unless $name eq 'users';
    my $json = JSON::PP->new->utf8->canonical;
    my $users = eval { $json->decode($body) };
    return undef unless ref $users eq 'ARRAY' && !grep { ref $_ ne 'HASH' } @$users;
    return $json->encode([map { +{name => $_->{name}, tags => $_->{tags}} } @$users]) . "\n";
}

# RabbitMQ: the management API with Basic auth. 401 or 403 is a failed attempt; 404 on the
# first path means the management plugin is off.
sub rabbit_session {
    my ($plan, $names, undef, $srv) = @_;
    my ($address) = grep { !m{^/} } @{$srv->{addresses}};
    my $http = {address => $address};
    my ($failed, $result, %cache) = (0);
    my $first = $QUERIES{rabbitmq}{version}[0];
    my $ok = timed($ALARM, sub {
        for my $try (@$plan) {
            last if $failed >= $CAP;
            my $src = $try->{src};
            my $auth = encode_base64(($src->{user} // '') . ':' . ($src->{pass} // ''), '');
            my ($status, $body) = http_get($http, $first, $auth);
            return $result = {failed => $failed, reason => $http->{refused}
                                  ? 'management API absent' : 'connection failed'}
                unless defined $status;
            return $result = {failed => $failed, reason => 'management API absent'}
                if $status eq '404';
            if ($status ne '200') { $failed++; next }
            $cache{$first} = $body;
            $result = {%$try, failed => $failed, parts => []};
            # A refused or unusable reply after the login is `## NAME not read: WHY`.
            for my $name (@$names) {
                my ($title, $text) = ($name, '');
                for my $path (@{$QUERIES{rabbitmq}{$name}}) {
                    my ($code, $got) = defined $cache{$path} ? ('200', $cache{$path})
                        : http_get($http, $path, $auth);
                    return $result->{cut} = 1 unless defined $code;
                    $got = rabbit_reply($name, $got) if $code eq '200';
                    if ($code ne '200' || !defined $got) {
                        ($title, $text) = ("$name not read: "
                                           . ($code ne '200' ? "http $code" : 'bad reply'), '');
                        last;
                    }
                    $text .= $got;
                    $text .= "\n" unless $text =~ /\n\z/;
                }
                push @{$result->{parts}}, [$title, $text];
            }
            return;
        }
        $result = {failed => $failed, reason => $failed ? 'login failed' : 'no credential'};
    });
    return timed_out($result, $failed, $ok);
}

my %SESSION = (mysql => \&sql_session, postgres => \&sql_session, redis => \&redis_session,
               rabbitmq => \&rabbit_session);

# The discovered secrets as one pattern, longest first: raw, JSON, `mysql -B` escaped and
# percent-encoded, and the Basic token of user:secret. The public guest password stays.
sub secret_pattern {
    my %forms;
    for my $src (grep { $_->{kind} ne 'guest' && length($_->{pass} // '') } @{shift()}) {
        my $secret = $src->{pass};
        $forms{$secret} = 1;
        $forms{substr JSON::PP->new->allow_nonref->encode($secret), 1, -1} = 1;
        my %esc = ("\\" => "\\\\", "\t" => "\\t", "\n" => "\\n", "\0" => "\\0");
        $forms{$secret =~ s/([\\\t\n\0])/$esc{$1}/gr} = 1;
        $forms{$secret =~ s/([^A-Za-z0-9._~-])/sprintf '%%%02X', ord $1/ger} = 1;
        $forms{encode_base64(($src->{user} // '') . ":$secret", '')} = 1;
    }
    return undef unless %forms;
    my $alt = join '|', map { quotemeta } sort { length $b <=> length $a || $a cmp $b } keys %forms;
    return qr/(?:$alt)/;
}

# Prints the parts, each secret replaced by SECRET:redacted, then the count of replacements.
# A line that looks like a part header is printed with a leading backslash.
sub print_parts {
    my ($parts, $pattern) = @_;
    my $count = 0;
    for (@$parts) {
        my ($name, $body) = @$_;
        $count += $body =~ s/$pattern/SECRET:redacted/g if $pattern;
        print "## $name\n", map { /^## / ? "\\$_\n" : "$_\n" } split /\n/, $body;
    }
    print "## scrubbed\n$count\n";
}

sub query {
    my ($servers, $sources, $names) = @_;
    my $client = $CLIENT{$ENGINE} ? find_client($CLIENT{$ENGINE}) : '';
    my $pattern = secret_pattern($sources);
    my $absent = $ENGINE eq 'rabbitmq' && !@$servers ? rabbit_absent() : undef;
    print "## rabbitmq not queried: $absent\n" if defined $absent;
    for my $srv (@$servers) {
        print "## endpoint $ENGINE ", esc($srv->{addresses}[0]), "\n";
        if (!defined $client) {
            print "## $ENGINE not queried: no client\n";
            next;
        }
        my ($plan, $skipped) = attempts($srv, $sources);
        my $r = $SESSION{$ENGINE}->($plan, $names, $client, $srv);
        my @who = $r->{src} ? ($r->{src}{kind}, esc($r->{src}{file})) : ('-', '-');
        print "## login\n", join("\t", @who, $r->{failed}, esc($r->{address})), "\n";
        if (@$skipped) {
            print "## not tried\n";
            print join("\t", $_->[0], esc($_->[1]), $_->[2]), "\n" for @$skipped;
        }
        if (!$r->{parts}) {
            print "## $ENGINE not queried: $r->{reason}\n";
            next;
        }
        my $not = $ENGINE eq 'postgres' && !$r->{cut} ? pg_databases($r, $names, $client) : [];
        print_parts([@{$r->{parts}}, @$not ? ['database not read',
                     join '', map { esc($_->[0]) . "\t$_->[1]\n" } @$not] : ()], $pattern);
        print "## rest not read: timeout\n" if $r->{cut};
    }
}

# The constants an engine may send, for the reviewed-list test.
sub constants {
    my $engine = shift;
    return (@{$PREAMBLE{$engine} // []}, @{$LIMITS{$engine} // []},
            (map { @$_ } values %{$QUERIES{$engine} // {}}), @{$LOGIN{$engine} // []});
}

# Warnings and errors name a line, never a value: a message could quote a secret.
sub line_of { return $_[0] =~ / line ([0-9]+)\.?\n?\z/ ? $1 : '?' }

# target.json's credential files: [engine, format, path]; undef when a line is malformed.
sub credential_files {
    my @files;
    for (grep { length } split /\n/, shift) {
        return undef unless /\A(mysql|postgres|redis|rabbitmq)\t([a-z-]+)\t(\/[^\t\0]*)\z/
            && $FORMATS{$2} && "$3/" !~ m{//|/\.\.?/};
        push @files, [$1, $2, $3];
    }
    return \@files;
}

# Compose labels from stdin, one container per line: its labels and its networks as docker
# prints them in JSON. Kept: {project folder: {service: [IPv4...]}}; bad lines are skipped.
my ($PROJECT, $SERVICE) = ('com.docker.compose.project.working_dir', 'com.docker.compose.service');

sub read_labels {
    my (%labels, $text);
    return %labels if -t STDIN;
    read STDIN, $text, 1048576;
    my $json = JSON::PP->new->allow_nonref;
    for my $line (split /\n/, $text // '') {
        my ($tags, $nets) = eval {
            my ($first, $used) = $json->decode_prefix($line);
            ($first, $json->decode(substr $line, $used));
        };
        next unless ref $tags eq 'HASH' && ref $nets eq 'HASH';
        my ($dir, $service) = map { ref() ? undef : $_ } @$tags{$PROJECT, $SERVICE};
        next unless defined $dir && $dir =~ m{\A/[^\n]*\z} && length($service // '');
        my @ips = grep { defined && !ref && defined inet_pton(AF_INET, $_) }
            map { ref $nets->{$_} eq 'HASH' ? $nets->{$_}{IPAddress} : undef } sort keys %$nets;
        push @{$labels{$dir =~ s{(?<=.)/+\z}{}r}{$service}}, @ips;
    }
    return %labels;
}

sub main {
    my ($engine, $exclude, $files, $mode, @names) = @_;
    $SIG{__WARN__} = sub { print STDERR 'db.pl: warning at line ', line_of($_[0]), "\n" };
    $SIG{__DIE__} = sub {
        return if $^S;
        print STDERR 'db.pl: error at line ', line_of($_[0]), "\n";
        exit 3;
    };
    my $listed = credential_files($files // '');
    usage() unless defined $mode && $PORT{$engine // ''} && defined $exclude && $listed
        && ($mode eq 'discover' && !@names
            || $mode eq 'query' && @names && !grep { !$QUERIES{$engine}{$_} } @names);
    # IM_DB_ROOT is for tests only: probes never set it, and sudo resets the environment.
    ($ENGINE, $ROOT) = ($engine, ($ENV{IM_DB_ROOT} // '') =~ s{/+\z}{}r);
    @EXCLUDE = grep { length } map { s{/+\z}{}r } split /\n/, $exclude;
    @FILES = @$listed;
    %LABELS = read_labels();
    $SIG{PIPE} = 'IGNORE';
    my ($endpoints, $sources, $servers) = discover();
    print_discovery($endpoints, $sources);
    my %once;
    query($servers, $sources, [grep { !$once{$_}++ } 'version', @names]) if $mode eq 'query';
    return 0;
}

exit main(@ARGV) unless caller;
1;
