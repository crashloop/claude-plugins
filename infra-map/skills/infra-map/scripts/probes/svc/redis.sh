# id: svc.redis
# about: Redis memory, persistence, keyspace sizes and exposure settings of each reached server.
# scope: both
# root: prefer
# needs: perl
# timeout: 30
# sidecar: db.pl

# The sidecar finds the servers and their credential sources, logs in (at most 3 tries per
# server) and sends only the commands of probes/redis-commands.txt: no key command at all.
perl "$IM_SIDECAR" redis "$IM_EXCLUDE" query info config slowlog
