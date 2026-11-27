# id: docker.version
# about: Docker client and server version, daemon info and /etc/docker/daemon.json.
# scope: host
# root: prefer
# mask: named
# needs: docker

echo '## version'
docker version 2>&1 || true
# docker info runs every CLI plugin binary; a plugin folder in the login's home is skipped.
plugins=${DOCKER_CONFIG:-${HOME:-/nonexistent}/.docker}/cli-plugins
if [ -d "$plugins" ]; then
    echo "## info not run: $plugins exists, and docker info would run its plugins"
else
    echo '## info'
    docker info 2>&1 || true
fi
echo '## daemon.json'
if [ -r /etc/docker/daemon.json ]; then
    cat /etc/docker/daemon.json
else
    echo 'absent'
fi
