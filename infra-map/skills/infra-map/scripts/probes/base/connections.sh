# id: base.connections
# about: Established TCP connections counted by process, peer address and service port.
# scope: both
# root: prefer

# The listening ports come first: a connection to one is inbound (local:PORT), any other is
# outbound (remote:PORT). Without the tcp_diag module loaded, ss would load it: /proc/net
# is read instead.
if command -v ss >/dev/null 2>&1 && [ -d /sys/module/tcp_diag ]; then
    echo '## count process peer port'
    {
        ss -H -l -t -n 2>/dev/null
        echo ':established'
        ss -H -t -n -p state established 2>/dev/null
    } | awk '
        $0 == ":established" {done = 1; next}
        done == 0 {p = $4; sub(/.*:/, "", p); listen[p] = 1; next}
        {
            proc = "-"
            if (match($0, /users:\(\("[^"]*"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
            lp = $3; sub(/.*:/, "", lp)
            pa = $4; pp = $4; sub(/:[^:]*$/, "", pa); sub(/.*:/, "", pp)
            if (lp in listen) port = "local:" lp; else port = "remote:" pp
            print proc, pa, port
        }' | sort | uniq -c | sort -rn | head -n 100
else
    echo '## proc established'
    grep -H -s -E '^ *[0-9]+: [0-9A-F]+:[0-9A-F]+ [0-9A-F]+:[0-9A-F]+ 01 ' \
        /proc/net/tcp /proc/net/tcp6 | head -n 500 || true
fi
