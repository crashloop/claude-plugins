# id: base.cron
# about: Active lines of system and user cron tables; cron folder listings and access files.
# scope: both
# root: yes

echo '## tables'
grep -H -s -v -E '^[[:space:]]*(#|$)' /etc/crontab /etc/cron.d/* /etc/crontabs/* \
    /var/spool/cron/crontabs/* /var/spool/cron/* || true
echo '## listings'
find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly \
    /etc/crontabs /var/spool/cron $IM_PRUNE -xdev -mindepth 1 -maxdepth 2 \
    -printf '%M %u %s %TY-%Tm-%Td %p\n' 2>/dev/null || true
echo '## access'
stat -c '%U %a %s %n' /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny \
    2>/dev/null || true
