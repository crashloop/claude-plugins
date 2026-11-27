# id: docker.env
# about: Every container variable as IMENV <container> <NAME>=<value>; the mask hides values.
# scope: host
# root: prefer
# mask: named
# needs: docker
# limit: 1024

# The mask always replaces what follows NAME=. Each value comes JSON-quoted, so a newline in
# it stays escaped on its own line; the quotes and the / of the container name are removed.
ids=$(docker ps -a -q --no-trunc) || exit 1
if [ -z "$ids" ]; then
    exit 0
fi
docker inspect --type container \
    --format '{{$n := .Name}}{{range .Config.Env}}IMENV {{$n}} {{json .}}{{println}}{{end}}' \
    -- $ids | awk '
    $1 == "IMENV" && 3 <= NF {
        name = $2
        sub(/^\//, "", name)
        rest = substr($0, length($1) + length($2) + 3)
        if (rest ~ /^".*"$/) rest = substr(rest, 2, length(rest) - 2)
        print "IMENV " name " " rest
    }'
