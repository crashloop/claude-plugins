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
if [ -r /etc/docker/daemon.json ]; then
    cat /etc/docker/daemon.json
else
    echo 'absent'
fi
