# id: base.mounts
# about: Mounts (findmnt JSON, else /proc/mounts), space in KB and inodes of local mounts.
# scope: both

# df -l skips network mounts: a hung NFS server would stall the probe. A df without -l
# (busybox) runs only when /proc/mounts lists no network file system.
echo '## mounts'
findmnt -J 2>/dev/null || cat /proc/mounts
net=
if grep -q -E ' (nfs4?|cifs|smb3|smbfs|ceph|glusterfs|fuse\.sshfs|9p) ' /proc/mounts; then
    net=1
fi
space=$(df -P -T -k -l 2>/dev/null)
if [ -z "$space" ] && [ -z "$net" ]; then
    space=$(df -P -T -k 2>/dev/null)
fi
inodes=$(df -P -i -l 2>/dev/null)
if [ -z "$inodes" ] && [ -z "$net" ]; then
    inodes=$(df -P -i 2>/dev/null)
fi
if [ -n "$space" ]; then
    echo '## space'
    printf '%s\n' "$space"
else
    echo '## space unsupported: no df -l, and a network mount is present or df failed'
fi
if [ -n "$inodes" ]; then
    echo '## inodes'
    printf '%s\n' "$inodes"
else
    echo '## inodes unsupported: no df -l, and a network mount is present or df failed'
fi
