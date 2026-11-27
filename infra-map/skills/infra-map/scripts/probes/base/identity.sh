# id: base.identity
# about: Host name, OS release, kernel, boot time, cores, clock and time zone.
# scope: both

echo '## hostname'
# hostname -f is not used: it can ask DNS.
hostname 2>/dev/null || cat /proc/sys/kernel/hostname
cat /etc/hostname 2>/dev/null || true
echo '## os-release'
cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release 2>/dev/null || true
echo '## kernel'
uname -s -r -v -m
echo '## boot'
awk '$1 == "btime" {print "btime", $2}' /proc/stat
cat /proc/uptime
echo '## cores'
nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo || true
echo '## clock'
date '+%Y-%m-%dT%H:%M:%S%z %Z'
date -u '+%Y-%m-%dT%H:%M:%SZ'
echo '## zone'
cat /etc/timezone 2>/dev/null || true
readlink /etc/localtime 2>/dev/null || true
