# id: base.firewall
# about: Firewall rules: iptables and ip6tables (filter and nat), ufw status, nft ruleset.
# scope: host
# root: yes
# limit: 1024

# Listing a table that is not loaded makes the kernel load its modules. So each listing runs
# only when its table is loaded: legacy tables are named in /proc/net, nft needs nf_tables.
# -S -v adds the packet and byte counters to each rule.
backend=legacy
case $(readlink -f /usr/sbin/iptables /sbin/iptables 2>/dev/null) in
    *nft*) backend=nft ;;
esac
echo "## backend $backend"
if command -v iptables >/dev/null 2>&1; then
    echo '## iptables filter'
    if [ "$backend" = nft ] && [ -d /sys/module/nf_tables ]; then
        iptables -w -S -v 2>&1 || true
    elif [ "$backend" = legacy ] && grep -q -x filter /proc/net/ip_tables_names 2>/dev/null; then
        iptables -w -S -v 2>&1 || true
    else
        echo 'iptables filter table not loaded'
    fi
    echo '## iptables nat'
    if [ "$backend" = nft ] && [ -d /sys/module/nf_tables ]; then
        iptables -w -t nat -S -v 2>&1 || true
    elif [ "$backend" = legacy ] && grep -q -x nat /proc/net/ip_tables_names 2>/dev/null; then
        iptables -w -t nat -S -v 2>&1 || true
    else
        echo 'iptables nat table not loaded'
    fi
fi
if command -v ip6tables >/dev/null 2>&1; then
    echo '## ip6tables filter'
    if [ "$backend" = nft ] && [ -d /sys/module/nf_tables ]; then
        ip6tables -w -S 2>&1 || true
    elif [ "$backend" = legacy ] && grep -q -x filter /proc/net/ip6_tables_names 2>/dev/null
    then
        ip6tables -w -S 2>&1 || true
    else
        echo 'ip6tables filter table not loaded'
    fi
    echo '## ip6tables nat'
    if [ "$backend" = nft ] && [ -d /sys/module/nf_tables ]; then
        ip6tables -w -t nat -S 2>&1 || true
    elif [ "$backend" = legacy ] && grep -q -x nat /proc/net/ip6_tables_names 2>/dev/null; then
        ip6tables -w -t nat -S 2>&1 || true
    else
        echo 'ip6tables nat table not loaded'
    fi
fi
if command -v ufw >/dev/null 2>&1; then
    echo '## ufw'
    if [ "$backend" = nft ] && [ -d /sys/module/nf_tables ]; then
        ufw status verbose 2>&1 || true
    elif [ "$backend" = legacy ] && grep -q -x filter /proc/net/ip_tables_names 2>/dev/null \
        && { grep -q -x filter /proc/net/ip6_tables_names 2>/dev/null \
        || grep -s -q '^IPV6=no' /etc/default/ufw; }; then
        # ufw with IPV6=yes also lists ip6tables, so that table must be loaded too.
        ufw status verbose 2>&1 || true
    else
        echo 'ufw: iptables filter table not loaded'
    fi
fi
if command -v nft >/dev/null 2>&1; then
    echo '## nft'
    if [ -d /sys/module/nf_tables ]; then
        nft list ruleset 2>&1 || true
    else
        echo 'nft: nf_tables not loaded'
    fi
fi
