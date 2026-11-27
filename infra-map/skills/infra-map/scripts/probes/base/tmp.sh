# id: base.tmp
# about: Temp folders: entries by type, executable files, and the 50 newest entries.
# scope: both
# root: yes
# timeout: 30

echo '## counts'
find /tmp /var/tmp /dev/shm $IM_PRUNE -xdev -mindepth 1 -printf '%H %y\n' 2>/dev/null \
    | sort | uniq -c
echo '## executables'
find /tmp /var/tmp /dev/shm $IM_PRUNE -xdev -type f -perm /111 \
    -printf '%M %u %s %TY-%Tm-%Td %p\n' 2>/dev/null | head -n 100
echo '## newest'
find /tmp /var/tmp /dev/shm $IM_PRUNE -xdev -mindepth 1 \
    -printf '%T@ %y %M %u %s %p\n' 2>/dev/null | sort -rn | head -n 50
