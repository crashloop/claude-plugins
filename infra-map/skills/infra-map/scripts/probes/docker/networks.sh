# id: docker.networks
# about: Docker networks, one JSON object per line, then each network's inspect JSON per line.
# scope: host
# root: prefer
# mask: named
# needs: docker
# limit: 1024

echo '## networks'
docker network ls --no-trunc --format '{{json .}}'
ids=$(docker network ls -q --no-trunc) || exit 1
echo '## inspect'
if [ -n "$ids" ]; then
    docker network inspect --format '{{json .}}' -- $ids
fi
