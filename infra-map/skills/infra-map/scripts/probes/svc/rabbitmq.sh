# id: svc.rabbitmq
# about: RabbitMQ version, virtual hosts and user count, when its CLI can run cleanly.
# scope: both
# root: prefer
# needs: rabbitmqctl
# timeout: 30

# A wrapper that switches user (su, runuser) opens a PAM session: logind over D-Bus, an
# auth.log line, directory lookups. Such a wrapper is never run.
if grep -s -q -E '(^|[^[:alnum:]_.-])(su|runuser)[[:space:]]' /usr/sbin/rabbitmqctl \
    /usr/bin/rabbitmqctl /sbin/rabbitmqctl /usr/local/sbin/rabbitmqctl \
    /usr/local/bin/rabbitmqctl; then
    echo '## rabbitmq skipped: wrapper would open a PAM session'
    exit 0
fi
# The CLI's Erlang node starts epmd and writes a cookie when missing, so both must exist.
# Accepted: while it runs, the node registers a rabbitmqcli name with epmd and listens.
if ! command -v pgrep >/dev/null 2>&1; then
    echo '## rabbitmq not queried: no pgrep to see whether epmd runs'
    exit 0
fi
if ! pgrep -x epmd >/dev/null 2>&1; then
    echo '## rabbitmq not queried: epmd is not running, and rabbitmqctl would start it'
    exit 0
fi
cookie=${HOME:-/nonexistent}/.erlang.cookie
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
