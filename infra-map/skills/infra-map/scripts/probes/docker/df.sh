# id: docker.df
# about: Docker disk use per image, container, volume and build cache (docker system df -v).
# scope: host
# root: prefer
# mask: named
# needs: docker
# timeout: 30

docker system df -v
