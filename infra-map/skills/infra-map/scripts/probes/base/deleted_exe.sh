# id: base.deleted_exe
# about: Processes whose program is deleted or sits in a temp folder, with their arguments.
# scope: host
# root: yes

# The exe links are listed first, then ps; the flagged pids are matched in memory.
echo '## pid exe args'
{
    ls -ln /proc/[0-9]*/exe 2>/dev/null
    echo ':ps'
    ps -e -o pid=,args=
} | awk '
    $0 == ":ps" {done = 1; next}
    done == 0 {
        k = index($0, "/exe ")
        if (k == 0) next
        t = substr($0, k + 8)
        p = substr($0, 1, k - 1); sub(/.*\/proc\//, "", p)
        if (t ~ /\(deleted\)$/ || t ~ /^\/tmp\// || t ~ /^\/var\/tmp\// || t ~ /^\/dev\/shm\// ||
            t ~ /^\/run\// || t ~ /^memfd:/ || t ~ /^\/memfd:/) bad[p] = t
        next
    }
    ($1 in bad) {print $1, bad[$1], substr($0, index($0, $2), 160)}'
