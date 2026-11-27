# id: base.units
# about: Running services, enabled unit files and failed units, from systemd.
# scope: host
# needs: systemctl

echo '## running'
systemctl list-units --type=service --state=running --all --no-pager --plain 2>&1 || true
echo '## enabled'
systemctl list-unit-files --state=enabled --no-pager 2>&1 || true
echo '## failed'
systemctl list-units --state=failed --all --no-pager --plain 2>&1 || true
