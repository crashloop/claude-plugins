# id: deep.caps
# about: Files carrying capabilities (getcap) on the local file systems of the host.
# scope: host
# root: yes
# cost: heavy
# timeout: 600
# limit: 256
# needs: getcap

# getcap -r would cross into every mount: find feeds it one local file system at a time,
# the exclusions pruned. Container overlay trees are left to the container walks.
set -f
mounts=$(awk 'index($2, "\\") == 0 && ($3 == "ext2" || $3 == "ext3" || $3 == "ext4" ||
    $3 == "xfs" || $3 == "btrfs" || $3 == "zfs" || $3 == "f2fs") {print $2}' \
    /proc/self/mounts | sort -u)
for m in $mounts; do
    if ! im_skip "$m"; then
        find "/${m#/}" $IM_PRUNE -xdev -type f -print0 2>/dev/null \
            | xargs -0 -r getcap -- 2>/dev/null
    fi
done | sort -u
