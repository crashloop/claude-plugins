# id: base.mounts
# about: Mounts (findmnt JSON, else /proc/mounts), space in KB and inodes of local mounts.
# scope: both

# df -l skips network mounts: a hung NFS server would stall the probe.
echo '## mounts'
findmnt -J 2>/dev/null || cat /proc/mounts
echo '## space'
df -P -T -k -l 2>/dev/null || df -P -T -k 2>/dev/null || true
echo '## inodes'
df -P -i -l 2>/dev/null || df -P -i 2>/dev/null || true
