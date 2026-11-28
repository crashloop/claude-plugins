# id: base.logs
# about: Log rotation and journald settings; per log folder: files, bytes, oldest, newest.
# scope: both
# root: yes
# timeout: 30

echo '## logrotate'
grep -H -s -v -E '^[[:space:]]*(#|$)' /etc/logrotate.conf /etc/logrotate.d/* || true
echo '## journald'
grep -H -s -v -E '^[[:space:]]*(#|$)' /etc/systemd/journald.conf \
    /etc/systemd/journald.conf.d/* || true
# Tab separated: folder, file count, bytes, oldest and newest modification time (epoch
# seconds). stat, not find -printf, so busybox gives the same lines.
echo '## folders'
find /var/log $IM_PRUNE -xdev -type f -print0 2>/dev/null \
    | xargs -0 -r stat -c '%s %Y %n' -- | awk '
    {
        d = substr($0, index($0, " ") + 1); d = substr(d, index(d, " ") + 1)
        sub(/\/[^\/]*$/, "", d)
        n[d]++; s[d] += $1
        if (!(d in o) || $2 + 0 < o[d]) o[d] = $2 + 0
        if (w[d] < $2 + 0) w[d] = $2 + 0
    }
    END {for (d in n) printf "%s\t%.0f\t%.0f\t%.0f\t%.0f\n", d, n[d], s[d], o[d], w[d]}' \
    | sort
