# id: base.listeners
# about: Listening TCP and UDP sockets with the owning process (ss, else /proc/net).
# scope: both
# root: prefer

# ss asks the kernel's socket diag modules; when they are not loaded, the first ss would load
# them, so /proc/net is read instead.
if command -v ss >/dev/null 2>&1 && [ -d /sys/module/tcp_diag ] && [ -d /sys/module/udp_diag ]
then
    echo '## ss'
    ss -H -lntup 2>/dev/null || ss -lntup
else
    echo '## proc'
    grep -H -s -E '^ *[0-9]+: [0-9A-F]+:[0-9A-F]+ [0-9A-F]+:[0-9A-F]+ (0A|07) ' \
        /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 || true
fi
