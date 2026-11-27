# id: base.sysctl
# about: Kernel network switches: IP forwarding, SYN cookies, MPTCP; TCP socket count.
# scope: both

echo '## switches'
grep -H -s . /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv4/tcp_syncookies \
    /proc/sys/net/mptcp/enabled || true
echo '## tcp sockets'
grep -c . /proc/net/tcp || true
