# id: docker.inspect
# about: The inspect JSON of every container, one line each, each Env list replaced by null.
# scope: host
# root: prefer
# mask: named
# needs: docker
# limit: 4096

# One line per container keeps each Args and Cmd array on one line, so the mask sees a flag
# and its value together. Env (printed masked by docker.env) becomes null; a line where an
# Env list survives the sed is dropped whole.
ids=$(docker ps -a -q --no-trunc) || exit 1
if [ -z "$ids" ]; then
    exit 0
fi
docker inspect --type container --format '{{json .}}' -- $ids \
    | sed -E 's/"Env":\[("([^"\\]|\\.)*",?)*\]/"Env":null/g' \
    | awk '/"Env"[ \t]*:[ \t]*\[/ {print "line dropped: an Env list was left in it"; next}
        {print}'
