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
perl "$IM_SIDECAR" rabbitmq "$IM_EXCLUDE" query version vhosts users queues nodes connections
