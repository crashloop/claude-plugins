# id: deep.filelist
# about: One row per file of the local file systems: type, mode, owner, size and statx times.
# scope: both
# root: yes
# cost: heavy
# timeout: 900
# limit: 1048576
# mask: named
# needs: perl
# sidecar: filelist.pl

# The sidecar calls statx by its x86_64 number. Overlay counts only as the root of a
# container: on a host, overlay mounts are container trees walked inside each container.
case $(uname -m) in
    x86_64) ;;
    *)
        echo '## files unsupported: the sidecar reads statx by its x86_64 number'
        exit 0
        ;;
esac
# Container storage roots, and docker's data-root (the sidecar reads it from daemon.json),
# are pruned with the exclusions: the container streams already list those files.
set -f
# daemon.json only as a regular file of at most 64 KB: a device or FIFO would hang the read.
conf=$(find /etc/docker $IM_PRUNE -xdev -maxdepth 1 -name daemon.json -size -65k -type f \
    -print0 2>/dev/null | xargs -0 -r head -c 65536 --)
data=$(printf '%s\n' "$conf" | tr '\n' ' ' \
    | sed -n 's/.*"data-root"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | sed 's,/*$,,')
if [ -n "$conf" ]; then
    state=read
elif [ -e /etc/docker/daemon.json ] || [ -L /etc/docker/daemon.json ]; then
    state=ignored
else
    state=absent
fi
echo "## pruned $(printf '%s\n' $IM_EXCLUDE /var/lib/docker /var/lib/containerd \
    /var/lib/containers $data | tr '\n' ' ')(daemon.json $state)"
rootfs=$(awk '$2 == "/" {t = $3} END {print t}' /proc/self/mounts)
if [ "$rootfs" = overlay ]; then
    perl "$IM_SIDECAR" / ext2,ext3,ext4,xfs,btrfs,zfs,f2fs,overlay "$IM_EXCLUDE" \
        /etc/docker/daemon.json /var/lib/docker /var/lib/containerd /var/lib/containers
else
    perl "$IM_SIDECAR" / ext2,ext3,ext4,xfs,btrfs,zfs,f2fs "$IM_EXCLUDE" \
        /etc/docker/daemon.json /var/lib/docker /var/lib/containerd /var/lib/containers
fi
