# id: base.pkg_history
# about: apt history, oldest file first: dates, command lines and actions; last 400 lines.
# scope: host
# root: yes

# The files are named oldest first; missing ones are skipped. Long lines are cut to 400.
zcat -f /var/log/apt/history.log.12.gz /var/log/apt/history.log.11.gz \
    /var/log/apt/history.log.10.gz /var/log/apt/history.log.9.gz \
    /var/log/apt/history.log.8.gz /var/log/apt/history.log.7.gz \
    /var/log/apt/history.log.6.gz /var/log/apt/history.log.5.gz \
    /var/log/apt/history.log.4.gz /var/log/apt/history.log.3.gz \
    /var/log/apt/history.log.2.gz /var/log/apt/history.log.1.gz \
    /var/log/apt/history.log.1 /var/log/apt/history.log 2>/dev/null \
    | grep -E -e '^(Start-Date|End-Date|Commandline|Requested-By): ' \
        -e '^(Install|Upgrade|Remove|Purge|Downgrade|Reinstall): ' \
    | cut -c1-400 | tail -n 400
