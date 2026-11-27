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
# Tab separated: folder, file count, bytes, oldest and newest modification date.
echo '## folders'
find /var/log $IM_PRUNE -xdev -type f -printf '%h\t%s\t%TY-%Tm-%Td\n' 2>/dev/null | awk -F '\t' '
    {
        n[$1]++; s[$1] += $2
        if (!($1 in o) || $3 < o[$1]) o[$1] = $3
        if (w[$1] < $3) w[$1] = $3
    }
    END {for (d in n) print d "\t" n[d] "\t" s[d] "\t" o[d] "\t" w[d]}' | sort
