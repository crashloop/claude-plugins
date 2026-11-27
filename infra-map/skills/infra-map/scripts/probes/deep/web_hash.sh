# id: deep.web_hash
# about: sha256sum of every file up to 1 MB under each nginx web root.
# scope: both
# root: yes
# cost: heavy
# timeout: 900
# limit: 65536
# mask: named
# needs: nginx

# Web roots as deep.web_php finds them. sha256sum reads only what a find under a literal
# web folder feeds it, filtered to the root; a root on another mount than that folder,
# where -xdev stops, is reported and not read.
set -f
build=$(nginx -V 2>&1 | tr ' ' '\n')
prefix=$(printf '%s\n' "$build" | sed -n 's/^--prefix=//p' | head -n 1)
prefix=${prefix:-/usr/local/nginx}
named=$(find /etc/nginx /usr/local/etc/nginx /usr/local/nginx/conf \
    /usr/local/openresty/nginx/conf $IM_PRUNE -xdev -type f -print0 2>/dev/null \
    | xargs -0 -r grep -h -s -E '^[[:space:]]*(root|alias)[[:space:]]' -- \
    | sed -e 's/#.*//' -e 's/;.*//' | awk '{print $2}' | tr -d "\"'" | sort -u)
roots=
for r in $named; do
    case "$r" in
        *'$'*|*'*'*|*'?'*|*'['*|*'\'*) echo "## root $r not read: a variable or a glob" ;;
        /*) roots="$roots ${r%/}" ;;
        *) roots="$roots $prefix/${r%/}" ;;
    esac
done
mounts=$(awk 'index($2, "\\") == 0 {print $2}' /proc/self/mounts)
for r in $(printf '%s\n' $roots | sort -u); do
    start=
    case "$r/" in
        /var/www/*) start=/var/www ;;
        /srv/*) start=/srv ;;
        /usr/share/nginx/*) start=/usr/share/nginx ;;
        /usr/local/nginx/*) start=/usr/local/nginx ;;
        /usr/local/openresty/*) start=/usr/local/openresty ;;
        /opt/*) start=/opt ;;
        /home/*) start=/home ;;
    esac
    cross=
    for m in $mounts; do
        case "$m" in
            "$start"/*)
                case "$r/" in
                    "$m"/*) cross=$m ;;
                esac
                ;;
        esac
    done
    if [ -z "$start" ]; then
        echo "## root $r not read: outside the web folders read"
    elif im_skip "$r"; then
        echo "## root $r excluded"
    elif [ -n "$cross" ]; then
        echo "## root $r not read: $cross is another mount than $start"
    elif [ ! -d "$r" ]; then
        echo "## root $r absent"
    else
        echo "## root $r"
        case "$start" in
            /var/www)
                find /var/www $IM_PRUNE -xdev -type f -path "$r/*" -size -1025k -print0 \
                    2>/dev/null | xargs -0 -r sha256sum -- 2>/dev/null
                ;;
            /srv)
                find /srv $IM_PRUNE -xdev -type f -path "$r/*" -size -1025k -print0 \
                    2>/dev/null | xargs -0 -r sha256sum -- 2>/dev/null
                ;;
            /usr/share/nginx)
                find /usr/share/nginx $IM_PRUNE -xdev -type f -path "$r/*" -size -1025k \
                    -print0 2>/dev/null | xargs -0 -r sha256sum -- 2>/dev/null
                ;;
            /usr/local/nginx)
                find /usr/local/nginx $IM_PRUNE -xdev -type f -path "$r/*" -size -1025k \
                    -print0 2>/dev/null | xargs -0 -r sha256sum -- 2>/dev/null
                ;;
            /usr/local/openresty)
                find /usr/local/openresty $IM_PRUNE -xdev -type f -path "$r/*" -size -1025k \
                    -print0 2>/dev/null | xargs -0 -r sha256sum -- 2>/dev/null
                ;;
            /opt)
                find /opt $IM_PRUNE -xdev -type f -path "$r/*" -size -1025k -print0 \
                    2>/dev/null | xargs -0 -r sha256sum -- 2>/dev/null
                ;;
            /home)
                find /home $IM_PRUNE -xdev -type f -path "$r/*" -size -1025k -print0 \
                    2>/dev/null | xargs -0 -r sha256sum -- 2>/dev/null
                ;;
        esac
    fi
done
