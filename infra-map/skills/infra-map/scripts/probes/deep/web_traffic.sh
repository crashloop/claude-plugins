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
# Keys are checked before counting (other when they fail), and an output guard withholds any
# line that still looks like an address. busybox zcat -f refuses plain text, and the lint
# lets no other reader feed one aggregator: such a log is reported unsupported.
set -f
zf=
if printf x | zcat -f >/dev/null 2>&1; then
    zf=1
fi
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
    case "$zf$p" in
        /var/log/*|/usr/local/nginx/logs/*|/usr/local/openresty/nginx/logs/*)
            echo "## log $p unsupported: zcat -f refuses plain text (busybox)"
            ;;
        1/var/log/*|1/usr/local/nginx/logs/*|1/usr/local/openresty/nginx/logs/*)
            echo "## log $p"
            find /var/log /usr/local/nginx/logs /usr/local/openresty/nginx/logs $IM_PRUNE \
                -xdev -type f -path "$p*" -print0 2>/dev/null \
                | xargs -0 -r zcat -f -- 2>/dev/null | LC_ALL=C awk '
                function out(line) {
                    if (line ~ /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ || index(line, ":")) withheld++
                    else print line
                }
                BEGIN {
                    ts = "\\[[0-9][0-9]/[A-Z][a-z][a-z]/[0-9][0-9][0-9][0-9]:[0-9][0-9]:"
                }
                {
                    if (!match($0, ts)) {bad++; next}
                    split(substr($0, RSTART + 1, RLENGTH - 2), t, /[\/:]/)
                    m = index("JanFebMarAprMayJunJulAugSepOctNovDec", t[2])
                    if (m == 0 || m % 3 != 1) {bad++; next}
                    d = sprintf("%s-%02d-%02d", t[3], (m + 2) / 3, t[1])
                    h = d " " t[4]
                    split($0, q, "\"")
                    split(q[2], r, " ")
                    split(q[3], sb, " ")
                    c = sb[1] ~ /^[1-5][0-9][0-9]$/ ? sb[1] : "other"
                    b = c != "other" && sb[2] ~ /^[0-9]+$/ ? sb[2] + 0 : 0
                    u = r[2]
                    sub(/[?#].*/, "", u)
                    s = "-"
                    if (substr(u, 1, 1) == "/") {
                        split(u, p, "/")
                        s = substr(p[2], 1, 40)
                        if (s == "") s = "/"
                        if (s ~ /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ || index(s, ":")) s = "other"
                    }
                    n++
                    bytes += b
                    dn[d]++
                    db[d] += b
                    hn[h]++
                    hb[h] += b
                    st[c]++
                    sn[s]++
                    sz[s] += b
                    if (!((d, $1) in seen)) {seen[d, $1] = 1; dc[d]++}
                }
                END {
                    out(sprintf("total %d %.0f", n, bytes))
                    out(sprintf("unparsed %d", bad))
                    for (d in dn) out(sprintf("day %s %d %.0f %d", d, dn[d], db[d], dc[d]))
                    for (h in hn) out(sprintf("hour %s %d %.0f", h, hn[h], hb[h]))
                    for (c in st) out(sprintf("status %s %d", c, st[c]))
                    for (k = 1; k <= 20; k++) {
                        pick = ""
                        for (s in sn) {
                            if ((s in done) || (pick != "" && (sn[s] < sn[pick] ||
                                (sn[s] == sn[pick] && pick < s)))) continue
                            pick = s
                        }
                        if (pick == "") break
                        done[pick] = 1
                        out(sprintf("segment %02d %d %.0f %s", k, sn[pick], sz[pick], pick))
                    }
                    printf "withheld %d\n", withheld
                }' | sort
            ;;
        *)
            echo "## log $p not read: outside /var/log and the nginx logs folders"
            ;;
    esac
done
