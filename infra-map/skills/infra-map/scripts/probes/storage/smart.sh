# id: storage.smart
# about: Per disk: SMART health, identity, attributes, error and self-test logs.
# scope: host
# root: yes
# needs: smartctl
# timeout: 30

# Only whole-disk names reach smartctl; -n standby leaves a sleeping disk asleep.
if command -v lsblk >/dev/null 2>&1; then
    for disk in $(lsblk -dn -o NAME); do
        case "$disk" in
            sd[a-z]|sd[a-z][a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme[0-9]n[0-9]|nvme[0-9][0-9]n[0-9])
                echo "## $disk"
                smartctl -n standby -H -i -A -l error -l selftest "/dev/$disk" 2>&1 || true
                ;;
        esac
    done
else
    echo '## disks unsupported: no lsblk'
fi
