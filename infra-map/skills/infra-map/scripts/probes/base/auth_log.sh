# id: base.auth_log
# about: SSH logins counted by result, method, user and source; the time range of the log.
# scope: host
# root: yes
# timeout: 30

# Files are named oldest first, so the first and last lines give the range. Accepted logins
# are listed in full; failures are counted, with the 20 busiest sources. busybox zcat -f
# refuses plain text, which would leave counts of the compressed files alone, as if whole.
if ! printf x | zcat -f >/dev/null 2>&1; then
    echo '## unsupported: zcat -f refuses plain text (busybox)'
    exit 0
fi
zcat -f /var/log/auth.log.12.gz /var/log/auth.log.11.gz /var/log/auth.log.10.gz \
    /var/log/auth.log.9.gz /var/log/auth.log.8.gz /var/log/auth.log.7.gz \
    /var/log/auth.log.6.gz /var/log/auth.log.5.gz /var/log/auth.log.4.gz \
    /var/log/auth.log.3.gz /var/log/auth.log.2.gz /var/log/auth.log.1.gz \
    /var/log/auth.log.1 /var/log/auth.log /var/log/secure-* /var/log/secure 2>/dev/null \
    | awk '
    function top(arr, max, label,    r, k, best, bn) {
        for (r = 1; r <= max; r++) {
            best = ""; bn = 0
            for (k in arr) if (bn < arr[k] || (bn == arr[k] && k < best)) {bn = arr[k]; best = k}
            if (best == "") return
            print label, bn, best
            delete arr[best]
        }
    }
    {
        if (first == "") first = $1 " " $2 " " $3
        last = $1 " " $2 " " $3
        lines++
    }
    index($0, "sshd") == 0 {next}
    {
        for (i = 1; i <= NF; i++) if ($i == "Accepted" || $i == "Failed" || $i == "Invalid") break
        if (NF < i) next
        res = $i; src = "-"
        for (j = i; j < NF; j++) if ($j == "from") {src = $(j + 1); break}
        if (res == "Invalid") {method = "-"; user = "invalid"}
        else {method = $(i + 1); user = $(i + 3)}
        if (res == "Accepted") {acc[method " " user " " src]++; next}
        fail[res " " method]++
        if (!(src in fsrc)) nsrc++
        fsrc[src]++
        if (user != "invalid") fuser[user]++
    }
    END {
        print "## range"
        print "first", first
        print "last", last
        print "lines", lines + 0
        print "## accepted"
        top(acc, 200, "accepted")
        print "## failed"
        top(fail, 50, "failed")
        print "sources", nsrc + 0
        top(fsrc, 20, "source")
        top(fuser, 20, "user")
    }'
