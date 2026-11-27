# id: base.listeners
# about: Listening TCP and UDP sockets with the owning process (ss, else /proc/net).
# scope: both
# root: prefer

if command -v ss >/dev/null 2>&1; then
    echo '## ss'
    ss -H -lntup 2>/dev/null || ss -lntup
else
    echo '## proc'
    grep -H -s -E '^ *[0-9]+: [0-9A-F]+:[0-9A-F]+ [0-9A-F]+:[0-9A-F]+ (0A|07) ' \
        /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 || true
fi
