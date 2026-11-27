# id: docker.inspect
# about: The inspect JSON of every container, each Env list replaced by null.
# scope: host
# root: prefer
# mask: named
# needs: docker
# limit: 4096

# Env lists hold the containers' secrets (docker.env prints them masked). The indented form
# stays valid JSON; a line that holds an Env list among other text is dropped whole.
ids=$(docker ps -a -q --no-trunc) || exit 1
if [ -z "$ids" ]; then
    exit 0
fi
docker inspect --type container -- $ids | awk '
    skip {
        if ($0 ~ /^[ \t]*\],?[ \t]*$/) {
            print pad "\"Env\": null" (($0 ~ /,[ \t]*$/) ? "," : "")
            skip = 0
        }
        next
    }
    /^[ \t]*"Env": \[[ \t]*$/ {pad = substr($0, 1, index($0, "\"") - 1); skip = 1; next}
    /^[ \t]*"Env": / {
        pad = substr($0, 1, index($0, "\"") - 1)
        print pad "\"Env\": null" (($0 ~ /,[ \t]*$/) ? "," : "")
        next
    }
    /"Env":/ {print "line dropped: it held an Env list"; next}
    {print}'
