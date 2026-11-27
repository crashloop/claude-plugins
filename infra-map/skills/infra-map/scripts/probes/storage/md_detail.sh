# id: storage.md_detail
# about: mdadm --detail of each array in /proc/mdstat; the last 40 kernel lines about arrays.
# scope: host
# root: yes
# needs: mdadm

# Only arrays that /proc/mdstat lists are opened: opening an unused md node creates it.
if [ -r /proc/mdstat ]; then
    while read -r name rest; do
        case "$name" in
            md[0-9]|md[0-9][0-9]|md[0-9][0-9][0-9])
                echo "## detail $name"
                mdadm --detail "/dev/$name" 2>&1 || true
                ;;
        esac
    done < /proc/mdstat
else
    echo '## detail'
    echo 'no /proc/mdstat: the md driver is not loaded'
fi
kern=$(dmesg -T 2>/dev/null) || kern=$(dmesg 2>/dev/null) || kern=
if [ -n "$kern" ]; then
    echo '## kernel'
    printf '%s\n' "$kern" | grep -i -E '(^|[^a-z])md[0-9]|raid' | tail -n 40 || true
else
    echo '## kernel unsupported: dmesg printed nothing'
fi
