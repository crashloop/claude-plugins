# id: base.local_bin
# about: Locally installed programs: /usr/local/bin, /usr/local/sbin and two levels of /opt.
# scope: both

# GNU find: tab separated mode, uid, size, date, path, link target (empty for a file).
# Without -printf (busybox): ls -ldn lines. Owners stay numeric: no directory lookup.
if find / $IM_PRUNE -maxdepth 0 -printf '' >/dev/null 2>&1; then
    echo '## usr local'
    find /usr/local/bin /usr/local/sbin $IM_PRUNE -xdev -mindepth 1 -maxdepth 1 \
        -printf '%M\t%U\t%s\t%TY-%Tm-%Td\t%p\t%l\n' 2>/dev/null | sort -k 5 | head -n 500
    echo '## opt'
    find /opt $IM_PRUNE -xdev -mindepth 1 -maxdepth 2 \
        -printf '%M\t%U\t%s\t%TY-%Tm-%Td\t%p\t%l\n' 2>/dev/null | sort -k 5 | head -n 500
else
    echo '## usr local'
    find /usr/local/bin /usr/local/sbin $IM_PRUNE -xdev -mindepth 1 -maxdepth 1 -print0 \
        2>/dev/null | xargs -0 -r ls -ldn -- | head -n 500
    echo '## opt'
    find /opt $IM_PRUNE -xdev -mindepth 1 -maxdepth 2 -print0 2>/dev/null \
        | xargs -0 -r ls -ldn -- | head -n 500
fi
