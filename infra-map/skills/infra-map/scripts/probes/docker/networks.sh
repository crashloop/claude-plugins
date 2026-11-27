# id: docker.networks
# about: Docker networks, one JSON object per line, then the inspect JSON of each network.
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
    docker network inspect -- $ids
fi
