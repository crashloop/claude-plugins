# id: docker.layers
# about: Size of each container's writable layer (docker ps -a -s), one JSON object per line.
# scope: host
# root: prefer
# mask: named
# needs: docker
# timeout: 30

docker ps -a -s --no-trunc --format '{{json .}}'
