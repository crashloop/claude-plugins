# id: docker.containers
# about: Every container (docker ps -a --no-trunc), one JSON object per line.
# scope: host
# root: prefer
# mask: named
# needs: docker

docker ps -a --no-trunc --format '{{json .}}'
