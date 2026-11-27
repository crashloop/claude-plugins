# id: storage.swap
# about: Swap devices and their use, swap lines of /proc/meminfo and swap entries of fstab.
# scope: host

echo '## swaps'
cat /proc/swaps
echo '## meminfo'
grep -E '^Swap' /proc/meminfo || true
echo '## fstab'
grep -s -E '^[^#]*[[:space:]]swap[[:space:]]' /etc/fstab || true
