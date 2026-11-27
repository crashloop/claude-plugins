# id: base.hidden_pids
# about: Process ids present in /proc that ps does not list, compared in memory.
# scope: host
# root: yes

# /proc is read before ps, so a process started in between is never flagged; one that has
# exited since is dropped by the last test.
echo '## hidden'
{
    ls /proc
    echo ':ps'
    ps -e -o pid=
} | awk '
    $0 == ":ps" {done = 1; next}
    done == 0 {if ($0 ~ /^[0-9][0-9]*$/) {proc[$0] = 1; n++}; next}
    {seen[$1] = 1; m++}
    END {
        print "count proc", n + 0
        print "count ps", m + 0
        for (p in proc) if (!(p in seen)) print "candidate", p
    }' | while read -r kind pid; do
    if [ "$kind" != candidate ]; then
        echo "$kind $pid"
    elif [ -d "/proc/$pid" ]; then
        echo "hidden $pid"
    fi
done
