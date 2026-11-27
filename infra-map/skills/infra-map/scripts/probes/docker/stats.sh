# id: docker.stats
# about: CPU, memory, network and block I/O per running container, one JSON object per line.
# scope: host
# root: prefer
# mask: named
# needs: docker
# timeout: 20

docker stats --no-stream --no-trunc --format '{{json .}}'
