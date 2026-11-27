# id: deep.web_traffic
# about: Per nginx access log: requests and bytes by day and hour, statuses, top segments.
# scope: both
# root: prefer
# cost: heavy
# timeout: 600
# limit: 4096
# needs: nginx

# One pass over each log and its rotations (zcat -f), combined format, keyed by the time
# in the line. A client address only counts distinct clients a day; it is never printed.
set -f
build=$(nginx -V 2>&1 | tr ' ' '\n')
prefix=$(printf '%s\n' "$build" | sed -n 's/^--prefix=//p' | head -n 1)
prefix=${prefix:-/usr/local/nginx}
named=$(find /etc/nginx /usr/local/etc/nginx /usr/local/nginx/conf \
    /usr/local/openresty/nginx/conf $IM_PRUNE -xdev -type f -print0 2>/dev/null \
    | xargs -0 -r grep -h -s -E '^[[:space:]]*access_log[[:space:]]' -- \
    | sed -e 's/#.*//' -e 's/;.*//' | awk '{print $2}' | tr -d "\"'")
named="$named $(printf '%s\n' "$build" | sed -n 's/^--http-log-path=//p')"
paths=
for p in $(printf '%s\n' $named | grep -v -E '^(off|stderr|syslog:|memory:)|[$]' | sort -u)
do
    case "$p" in
        /*) paths="$paths $p" ;;
        *) paths="$paths $prefix/$p" ;;
    esac
done
for p in $paths; do
    case "$p" in
        /var/log/*|/usr/local/nginx/logs/*|/usr/local/openresty/nginx/logs/*)
            echo "## log $p"
            find /var/log /usr/local/nginx/logs /usr/local/openresty/nginx/logs $IM_PRUNE \
                -xdev -type f -path "$p*" -print0 2>/dev/null \
                | xargs -0 -r zcat -f -- 2>/dev/null | LC_ALL=C awk '
                {
                    if (!match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9]+:/)) {bad++; next}
                    split(substr($0, RSTART + 1, RLENGTH - 2), t, /[\/:]/)
                    m = index("JanFebMarAprMayJunJulAugSepOctNovDec", t[2])
                    if (m == 0 || length(t[2]) != 3) {bad++; next}
                    d = sprintf("%s-%02d-%02d", t[3], (m + 2) / 3, t[1])
                    h = d " " t[4]
                    split($0, q, "\"")
                    split(q[2], r, " ")
                    split(q[3], sb, " ")
                    b = sb[2] + 0
                    u = r[2]
                    sub(/[?#].*/, "", u)
                    s = "-"
                    if (substr(u, 1, 1) == "/") {
                        split(u, p, "/")
                        s = substr(p[2], 1, 40)
                        if (s == "") s = "/"
                    }
                    n++
                    bytes += b
                    dn[d]++
                    db[d] += b
                    hn[h]++
                    hb[h] += b
                    st[sb[1]]++
                    sn[s]++
                    sz[s] += b
                    if (!((d, $1) in seen)) {seen[d, $1] = 1; dc[d]++}
                }
                END {
                    printf "total %d %.0f\n", n, bytes
                    printf "unparsed %d\n", bad
                    for (d in dn) printf "day %s %d %.0f %d\n", d, dn[d], db[d], dc[d]
                    for (h in hn) printf "hour %s %d %.0f\n", h, hn[h], hb[h]
                    for (c in st) printf "status %s %d\n", c, st[c]
                    for (k = 1; k <= 20; k++) {
                        pick = ""
                        for (s in sn) {
                            if ((s in done) || (pick != "" && (sn[s] < sn[pick] ||
                                (sn[s] == sn[pick] && pick < s)))) continue
                            pick = s
                        }
                        if (pick == "") break
                        done[pick] = 1
                        printf "segment %02d %d %.0f %s\n", k, sn[pick], sz[pick], pick
                    }
                }' | sort
            ;;
        *)
            echo "## log $p not read: outside /var/log and the nginx logs folders"
            ;;
    esac
done
