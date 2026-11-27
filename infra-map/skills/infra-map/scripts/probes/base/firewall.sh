# id: base.firewall
# about: Firewall rules: iptables and ip6tables (filter and nat), ufw status, nft ruleset.
# scope: host
# root: yes
# limit: 1024

if command -v iptables >/dev/null 2>&1; then
    echo '## iptables filter'
    iptables -w -S 2>&1 || true
    echo '## iptables nat'
    iptables -w -t nat -S 2>&1 || true
fi
if command -v ip6tables >/dev/null 2>&1; then
    echo '## ip6tables filter'
    ip6tables -w -S 2>&1 || true
    echo '## ip6tables nat'
    ip6tables -w -t nat -S 2>&1 || true
fi
if command -v ufw >/dev/null 2>&1; then
    echo '## ufw'
    ufw status verbose 2>&1 || true
fi
if command -v nft >/dev/null 2>&1; then
    echo '## nft'
    nft list ruleset 2>&1 || true
fi
