# id: base.local_bin
# about: Locally installed programs: /usr/local/bin, /usr/local/sbin and two levels of /opt.
# scope: both

# Tab separated: mode, owner, size, date, path, link target (empty for a file).
echo '## usr local'
find /usr/local/bin /usr/local/sbin $IM_PRUNE -xdev -mindepth 1 -maxdepth 1 \
    -printf '%M\t%u\t%s\t%TY-%Tm-%Td\t%p\t%l\n' 2>/dev/null | sort -k 5 | head -n 500
echo '## opt'
find /opt $IM_PRUNE -xdev -mindepth 1 -maxdepth 2 \
    -printf '%M\t%u\t%s\t%TY-%Tm-%Td\t%p\t%l\n' 2>/dev/null | sort -k 5 | head -n 500
