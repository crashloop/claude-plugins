# id: svc.redis
# about: Redis memory, persistence, keyspace sizes and exposure settings of each reached server.
# scope: both
# root: prefer
# needs: perl
# timeout: 30
# sidecar: db.pl

# The sidecar finds the servers and their credential sources, logs in (at most 3 tries per
# server) and sends only the commands of probes/redis-commands.txt: no key command at all.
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
printf '%s\n' "$labels" | perl "$IM_SIDECAR" redis "$IM_EXCLUDE" "$IM_DB_FILES" query info \
    config slowlog
