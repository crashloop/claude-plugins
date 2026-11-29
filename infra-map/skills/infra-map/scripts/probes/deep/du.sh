# id: deep.du
# about: The 200 largest folders, two levels deep, of /, docker root, bind parents, mounts.
# scope: both
# root: yes
# cost: heavy
# timeout: 600
# limit: 1024

# Sizes in KB come from find, which honours the exclusions (du cannot): one file system
# per start, a hard-linked file counted once per link. Rows: KB, then the path from the start.
if ! find / $IM_PRUNE -maxdepth 0 -printf '' >/dev/null 2>&1; then
    echo '## sizes unsupported: needs GNU find -printf'
    exit 0
fi
set -f
starts=/
if command -v docker >/dev/null 2>&1; then
    # daemon.json only as a regular file of at most 64 KB: a device or FIFO would hang.
    conf=$(find /etc/docker $IM_PRUNE -xdev -maxdepth 1 -name daemon.json -size -65k -type f \
        -print0 2>/dev/null | xargs -0 -r head -c 65536 --)
    data=$(printf '%s\n' "$conf" | tr '\n' ' ' \
        | sed -n 's/.*"data-root"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | sed 's,/*$,,')
    if [ -z "$conf" ] && { [ -e /etc/docker/daemon.json ] || [ -L /etc/docker/daemon.json ]; }; then
        echo '## daemon.json ignored: not a regular file of at most 64 KB'
    fi
    starts="$starts ${data:-/var/lib/docker}"
    ids=$(docker ps -q --no-trunc 2>/dev/null)
    if [ -n "$ids" ]; then
        starts="$starts $(docker inspect --type container \
            --format '{{range .Mounts}}{{if eq .Type "bind"}}{{println .Source}}{{end}}{{end}}' \
            -- $ids 2>/dev/null | sed -e 's,/[^/]*$,,' -e 's,^$,/,' | sort -u)"
    fi
fi
# Each local block file system is a start of its own: -xdev keeps the walk above out of it.
# A mount point with an octal escape (a blank in its name) is left out, as in deep.caps.
starts="$starts $(awk 'index($2, "\\") == 0 && ($3 == "ext2" || $3 == "ext3" ||
    $3 == "ext4" || $3 == "xfs" || $3 == "btrfs" || $3 == "zfs" || $3 == "f2fs") {print $2}' \
    /proc/self/mounts | sort -u)"
seen=' '
for s in $starts; do
    case "$seen" in
        *" $s "*) s= ;;
    esac
    case "$s" in
        /*)
            seen="$seen$s "
            if im_skip "$s"; then
                echo "## start $s excluded"
            elif [ -d "$s" ]; then
                echo "## start $s"
                find "/${s#/}" $IM_PRUNE -xdev -printf '%y\t%k\t%P\n' 2>/dev/null \
                    | awk -F '\t' '
                        {
                            t += $2
                            n = split($3, p, "/")
                            if (2 <= n || (n == 1 && $1 == "d")) k[p[1]] += $2
                            if (3 <= n || (n == 2 && $1 == "d")) k[p[1] "/" p[2]] += $2
                        }
                        END {
                            printf "%.0f\t.\n", t
                            for (d in k) printf "%.0f\t%s\n", k[d], d
                        }' | sort -rn | head -n 200
            fi
            ;;
    esac
done
