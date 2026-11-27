# id: base.tmp
# about: Temp folders: entries by type, executable files, and the 50 newest entries.
# scope: both
# root: yes
# timeout: 30

# Owners are numeric (a name can need a directory lookup). Without GNU find -printf
# (busybox), files go through stat and the counts cover all entries without a type.
if find / $IM_PRUNE -maxdepth 0 -printf '' >/dev/null 2>&1; then
    echo '## counts'
    find /tmp /var/tmp /dev/shm $IM_PRUNE -xdev -mindepth 1 -printf '%H %y\n' 2>/dev/null \
        | sort | uniq -c
    echo '## executables'
    find /tmp /var/tmp /dev/shm $IM_PRUNE -xdev -type f -perm -100 \
        -printf '%M %U %s %TY-%Tm-%Td %p\n' 2>/dev/null | head -n 100
    echo '## newest'
    find /tmp /var/tmp /dev/shm $IM_PRUNE -xdev -mindepth 1 \
        -printf '%T@ %y %M %U %s %p\n' 2>/dev/null | sort -rn | head -n 50
else
    echo '## counts'
    find /tmp /var/tmp /dev/shm $IM_PRUNE -xdev -mindepth 1 -print 2>/dev/null | awk '
        {
            r = "/tmp"
            if (index($0, "/var/tmp/") == 1) r = "/var/tmp"
            if (index($0, "/dev/shm/") == 1) r = "/dev/shm"
            n[r]++
        }
        END {for (r in n) print n[r], r, "all"}' | sort -k 2
    # The lint lets no find under /dev feed xargs, so /dev/shm is left out here.
    echo '## executables'
    find /tmp /var/tmp $IM_PRUNE -xdev -perm -100 -type f -print0 2>/dev/null \
        | xargs -0 -r stat -c '%A %u %s %y %n' -- | head -n 100
    echo '## newest'
    find /tmp /var/tmp $IM_PRUNE -xdev -mindepth 1 -type f -print0 2>/dev/null \
        | xargs -0 -r stat -c '%Y f %A %u %s %n' -- | sort -rn | head -n 50
fi
