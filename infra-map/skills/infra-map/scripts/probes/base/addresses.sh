# id: base.addresses
# about: Addresses and routes (JSON where ip has it, else plain) and the name servers.
# scope: both

if command -v ip >/dev/null 2>&1; then
    echo '## addr'
    ip -j addr 2>/dev/null || ip addr
    echo '## route'
    ip -j route 2>/dev/null || ip route
    echo '## route6'
    ip -j -6 route 2>/dev/null || ip -6 route 2>/dev/null || true
else
    echo '## proc route'
    cat /proc/net/route
    echo '## proc if_inet6'
    cat /proc/net/if_inet6 2>/dev/null || true
fi
echo '## resolv'
grep -H -s -E '^(nameserver|search|domain|options)' /etc/resolv.conf \
    /run/systemd/resolve/resolv.conf || true
