# id: svc.openvpn
# about: OpenVPN processes, configs without key blocks, isolation, certificates, client totals.
# scope: both
# root: prefer
# needs: openvpn

set -f
if command -v pgrep >/dev/null 2>&1; then
    echo '## processes'
    pgrep -a -x openvpn || echo 'not running'
else
    echo '## processes unsupported: no pgrep'
fi
# An inline block (<key>, <tls-auth>, <ca> and the like) is left out whole, on the target.
echo '## configs'
for n in '*.conf' '*.ovpn'; do
    find /etc/openvpn $IM_PRUNE -xdev -maxdepth 3 -type f -name "$n" -print0 2>/dev/null \
        | xargs -0 -r awk '
            skip {if ($0 ~ /^[ \t]*<\//) skip = 0; next}
            /^[ \t]*<[a-z][a-z0-9-]*[^a-z0-9-][ \t]*$/ {
                print FILENAME ": " $1 " block left out"; skip = 1; next
            }
            /^[ \t]*[#;]/ || /^[ \t]*$/ {next}
            {print FILENAME ": " $0}'
done
echo '## isolation'
for n in '*.conf' '*.ovpn'; do
    find /etc/openvpn $IM_PRUNE -xdev -maxdepth 3 -type f -name "$n" -print0 2>/dev/null \
        | xargs -0 -r grep -H -E -e '^[[:space:]]*(client-to-client|duplicate-cn|topology)' \
            -e '^[[:space:]]*(server|server-bridge|push|client-config-dir|ccd-exclusive)' --
done
# A path in a config is relative to its folder. Only client totals leave a status file.
refs=$(for n in '*.conf' '*.ovpn'; do
    find /etc/openvpn $IM_PRUNE -xdev -maxdepth 3 -type f -name "$n" -print0 2>/dev/null \
        | xargs -0 -r awk '
            $1 == "ca" || $1 == "cert" || $1 == "extra-certs" || $1 == "status" {
                print $1, FILENAME, $2
            }'
done)
printf '%s\n' "$refs" | sort -u | while read -r kind file path; do
    case "$path" in
        ''|/*) ;;
        *) path=${file%/*}/$path ;;
    esac
    case "$path" in
        /var/run/*) path=/run/${path#/var/run/} ;;
    esac
    case "$kind:$path" in
        *:)
            ;;
        status:/var/log/*|status:/run/*|status:/etc/openvpn/*|status:/tmp/*)
            echo "## status $path"
            find /var/log /run /etc/openvpn /tmp $IM_PRUNE -xdev -maxdepth 3 -type f \
                -path "$path" -print0 2>/dev/null | xargs -0 -r awk -F '[,\t]' '
                $1 == "HEADER" && $2 == "CLIENT_LIST" {
                    for (i = 3; i <= NF; i++) {
                        if ($i == "Bytes Received") r = i - 1
                        if ($i == "Bytes Sent") s = i - 1
                    }
                    next
                }
                $1 == "CLIENT_LIST" && r {n++; rx += $r; tx += $s; next}
                $1 == "Common Name" {v1 = 1; next}
                $1 == "ROUTING TABLE" {v1 = 0; next}
                v1 && NF == 5 {n++; rx += $3; tx += $4}
                END {printf "clients %d bytes_received %.0f bytes_sent %.0f\n", n, rx, tx}'
            ;;
        status:*)
            echo "## status $path not read: outside /var/log, /run, /etc/openvpn and /tmp"
            ;;
        *:/etc/*)
            if command -v openssl >/dev/null 2>&1; then
                echo "## certificate $path"
                find /etc $IM_PRUNE -xdev -type f -path "$path" -print0 2>/dev/null \
                    | xargs -0 -r cat -- | openssl x509 -noout -subject -issuer -dates 2>&1 \
                    || true
            else
                echo "## certificate $path unsupported: no openssl"
            fi
            ;;
        *)
            echo "## certificate $path not read: outside /etc"
            ;;
    esac
done
