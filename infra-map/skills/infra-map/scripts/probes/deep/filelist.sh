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
rootfs=$(awk '$2 == "/" {t = $3} END {print t}' /proc/self/mounts)
if [ "$rootfs" = overlay ]; then
    perl "$IM_SIDECAR" / ext2,ext3,ext4,xfs,btrfs,zfs,f2fs,overlay "$IM_EXCLUDE"
else
    perl "$IM_SIDECAR" / ext2,ext3,ext4,xfs,btrfs,zfs,f2fs "$IM_EXCLUDE"
fi
