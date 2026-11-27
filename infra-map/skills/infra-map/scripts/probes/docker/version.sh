# id: docker.version
# about: Docker client, server and component versions, and /etc/docker/daemon.json.
# scope: host
# root: prefer
# mask: named
# needs: docker

# No docker info: it runs every CLI plugin binary to read its metadata.
echo '## version'
docker version 2>&1 || true
echo '## daemon.json'
# Only as a regular file of at most 64 KB: a device or FIFO would hang or flood the read.
conf=$(find /etc/docker $IM_PRUNE -xdev -maxdepth 1 -name daemon.json -size -65k -type f \
    -print0 2>/dev/null | xargs -0 -r head -c 65536 --)
if [ -n "$conf" ]; then
    printf '%s\n' "$conf"
elif [ -e /etc/docker/daemon.json ] || [ -L /etc/docker/daemon.json ]; then
    echo 'ignored: not a regular file of at most 64 KB'
else
    echo 'absent'
fi
