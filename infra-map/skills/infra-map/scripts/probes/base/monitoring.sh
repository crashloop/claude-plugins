# id: base.monitoring
# about: Time sync state, monitoring agents running or installed, vnstat traffic (JSON).
# scope: host
# limit: 4096

# timedatectl is not used: it starts systemd-timedated through D-Bus.
echo '## time sync'
if command -v systemctl >/dev/null 2>&1; then
    systemctl show --property=Id --property=ActiveState systemd-timesyncd.service \
        chrony.service chronyd.service ntp.service ntpd.service ntpsec.service 2>&1 || true
fi
if [ -e /run/systemd/timesync/synchronized ]; then
    echo 'timesyncd synchronized: yes'
fi
grep -H -s -E '^[[:space:]]*(server|pool|peer|NTP|FallbackNTP)[[:space:]=]' /etc/ntp.conf \
    /etc/ntpsec/ntp.conf /etc/chrony.conf /etc/chrony/chrony.conf /etc/chrony/sources.d/* \
    /etc/systemd/timesyncd.conf || true
echo '## agents running'
ps -e -o comm= 2>/dev/null | grep -x -E -e 'chronyd|ntpd|systemd-timesyn|openntpd|vnstatd' \
    -e 'node_exporter|prometheus|zabbix_agentd|zabbix_agent2|telegraf|collectd|netdata' \
    -e 'munin-node|atop|atopacctd|sadc|monit|nrpe|newrelic-infra|datadog-agent|agent' \
    -e 'filebeat|metricbeat|fluent-bit|td-agent|osqueryd|wazuh-agentd|ossec-agentd' \
    -e 'falco|auditd|falcon-sensor|elastic-agent|amazon-ssm-agen|google_guest_ag' \
    | sort | uniq -c || true
echo '## agents installed'
printf 'sar '; command -v sar || echo -
printf 'vnstat '; command -v vnstat || echo -
printf 'atop '; command -v atop || echo -
printf 'node_exporter '; command -v node_exporter || echo -
printf 'prometheus-node-exporter '; command -v prometheus-node-exporter || echo -
printf 'zabbix_agentd '; command -v zabbix_agentd || echo -
printf 'telegraf '; command -v telegraf || echo -
printf 'collectd '; command -v collectd || echo -
printf 'netdata '; command -v netdata || echo -
printf 'munin-node '; command -v munin-node || echo -
printf 'auditd '; command -v auditd || echo -
echo '## history folders'
ls -ld /var/log/sysstat /var/log/sa /var/lib/vnstat /var/log/atop /var/lib/netdata \
    /var/lib/munin 2>/dev/null || true
if command -v vnstat >/dev/null 2>&1; then
    echo '## vnstat'
    vnstat --json 2>&1 || true
fi
