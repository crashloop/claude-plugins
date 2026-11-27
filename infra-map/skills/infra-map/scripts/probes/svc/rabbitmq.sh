# id: svc.rabbitmq
# about: RabbitMQ version, virtual hosts and user count, when its CLI can run cleanly.
# scope: both
# root: prefer
# needs: rabbitmqctl
# timeout: 30

# rabbitmqctl starts a short-lived Erlang node, which starts epmd and writes a cookie when
# they are missing: so it runs only when epmd runs and the cookie it will use exists.
if ! command -v pgrep >/dev/null 2>&1; then
    echo '## rabbitmq not queried: no pgrep to see whether epmd runs'
    exit 0
fi
if ! pgrep -x epmd >/dev/null 2>&1; then
    echo '## rabbitmq not queried: epmd is not running, and rabbitmqctl would start it'
    exit 0
fi
# The Debian wrapper runs the CLI as the rabbitmq user, whose home is /var/lib/rabbitmq.
wrapper=$(readlink -f /usr/sbin/rabbitmqctl 2>/dev/null)
cookie=${HOME:-/nonexistent}/.erlang.cookie
if [ "${wrapper##*/}" = rabbitmq-script-wrapper ] && [ "$(id -u)" = 0 ]; then
    cookie=/var/lib/rabbitmq/.erlang.cookie
fi
if [ ! -f "$cookie" ]; then
    echo "## rabbitmq not queried: no $cookie, and rabbitmqctl would create it"
    exit 0
fi
echo '## version'
# ERL_CRASH_DUMP_SECONDS=0: a crashing Erlang VM writes no erl_crash.dump.
ERL_CRASH_DUMP_SECONDS=0 rabbitmqctl -q version 2>&1 || true
echo '## virtual hosts'
ERL_CRASH_DUMP_SECONDS=0 rabbitmqctl -q list_vhosts 2>&1 || true
echo '## users'
if users=$(ERL_CRASH_DUMP_SECONDS=0 rabbitmqctl -q list_users 2>&1); then
    printf '%s\n' "$users" \
        | awk 'NR == 1 && $1 == "user" && $2 == "tags" {next} NF {n++} END {print "count", n + 0}'
else
    printf '%s\n' "$users" | head -n 1
fi
