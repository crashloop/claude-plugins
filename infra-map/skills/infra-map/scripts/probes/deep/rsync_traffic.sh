# id: deep.rsync_traffic
# about: Bytes the rsync daemon sent, by day and hour, from its own log and rotations.
# scope: both
# root: prefer
# cost: heavy
# timeout: 300
# limit: 1024

# The log is the `log file` of rsyncd.conf; without one the daemon logs to syslog, which
# is not read. Rows: day or hour, transfers, bytes sent; times are the log's own.
if [ ! -e /etc/rsyncd.conf ] && [ ! -d /etc/rsyncd.d ]; then
    exit 127
fi
set -f
# busybox zcat -f refuses plain text, and the lint lets no other reader feed one aggregator:
# such a log is reported unsupported rather than counted as zero.
zf=
if printf x | zcat -f >/dev/null 2>&1; then
    zf=1
fi
logs=$(grep -h -s -E '^[[:space:]]*log file[[:space:]]*=' /etc/rsyncd.conf /etc/rsyncd.d/* \
    | sed 's/^[^=]*=[[:space:]]*//' | sort -u)
if [ -z "$logs" ]; then
    echo '## log syslog not read: rsyncd.conf names no log file'
fi
printf '%s\n' "$logs" | while read -r p; do
    case "$zf$p" in
        ''|1) ;;
        /var/log/*)
            echo "## log $p unsupported: zcat -f refuses plain text (busybox)"
            ;;
        1/var/log/*)
            echo "## log $p"
            find /var/log $IM_PRUNE -xdev -type f -path "$p*" -print0 2>/dev/null \
                | xargs -0 -r zcat -f -- 2>/dev/null | LC_ALL=C awk '
                / sent [0-9,]+ bytes/ {
                    if (!match($0, /^[0-9][0-9][0-9][0-9]\/[0-9][0-9]\/[0-9][0-9] [0-9][0-9]:/)) {
                        bad++
                        next
                    }
                    d = substr($0, 1, 4) "-" substr($0, 6, 2) "-" substr($0, 9, 2)
                    h = d " " substr($0, 12, 2)
                    s = 0
                    for (i = 1; i < NF; i++) {
                        if ($i == "sent") {s = $(i + 1); break}
                    }
                    gsub(/,/, "", s)
                    n++
                    sent += s
                    dn[d]++
                    ds[d] += s
                    hn[h]++
                    hs[h] += s
                }
                END {
                    printf "total %d %.0f\n", n, sent
                    printf "unparsed %d\n", bad
                    for (d in dn) printf "day %s %d %.0f\n", d, dn[d], ds[d]
                    for (h in hn) printf "hour %s %d %.0f\n", h, hn[h], hs[h]
                }' | sort
            ;;
        *)
            echo "## log $p not read: outside /var/log"
            ;;
    esac
done
