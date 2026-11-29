# id: svc.rabbitmq
# about: RabbitMQ version, virtual hosts, users, queues, nodes and connections, by its HTTP API.
# scope: both
# root: prefer
# needs: perl
# timeout: 30
# limit: 4096
# sidecar: db.pl

# The sidecar finds the management API and its credentials, and sends only the GET paths
# of probes/rabbitmq-paths.txt. rabbitmqctl is never run: its wrapper opens a PAM session.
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
printf '%s\n' "$labels" | perl "$IM_SIDECAR" rabbitmq "$IM_EXCLUDE" "$IM_DB_FILES" query \
    version vhosts users queues nodes connections
