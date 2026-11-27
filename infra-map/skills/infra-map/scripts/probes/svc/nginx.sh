# id: svc.nginx
# about: nginx -V; nginx.conf and the files its include lines name, two levels deep.
# scope: both
# root: prefer
# needs: nginx
# limit: 1024

# Level 0 is nginx.conf, 1 its includes, 2 theirs. Files are read by find -path under /etc
# and the nginx folders of /usr/local, a link followed one step; comment lines left out.
echo '## nginx -V'
raw=$(nginx -V 2>&1)
printf '%s\n' "$raw"
build=$(printf '%s\n' "$raw" | tr ' ' '\n')
prefix=$(printf '%s\n' "$build" | sed -n 's/^--prefix=//p' | head -n 1)
conf=$(printf '%s\n' "$build" | sed -n 's/^--conf-path=//p' | head -n 1)
prefix=${prefix:-/usr/local/nginx}
conf=${conf:-conf/nginx.conf}
case "$conf" in
    /*) ;;
    *) conf=$prefix/$conf ;;
esac
dir=${conf%/*}
set -f
pats=$conf
seen=' '
level=0
while [ -n "$pats" ] && [ "$level" -le 2 ]; do
    found=
    for p in $pats; do
        case "$seen" in
            *" $p "*) p= ;;
        esac
        case "$p" in
            '') ;;
            /etc/*|/usr/local/etc/*|/usr/local/nginx/*|/usr/local/openresty/*)
                seen="$seen$p "
                echo "## level $level $p"
                paths=$p
                for l in $(find /etc /usr/local/etc /usr/local/nginx /usr/local/openresty \
                    $IM_PRUNE -xdev -type l -path "$p" -print 2>/dev/null); do
                    t=$(ls -ldn -- "$l" | sed 's/^.* -> //')
                    case "$t" in
                        /*) ;;
                        *) t=${l%/*}/$t ;;
                    esac
                    t=$(printf '%s\n' "$t" | sed -e ':a' -e 's,/[^/][^/]*/\.\./,/,' -e 'ta')
                    echo "link $l -> $t"
                    paths="$paths $t"
                done
                text=$(for q in $paths; do
                    find /etc /usr/local/etc /usr/local/nginx /usr/local/openresty $IM_PRUNE \
                        -xdev -type f -path "$q" -print0 2>/dev/null \
                        | xargs -0 -r grep -s -H -v -E '^[[:space:]]*(#|$)' --
                done)
                if [ -n "$text" ]; then
                    printf '%s\n' "$text"
                else
                    echo 'no file'
                fi
                found="$found $(printf '%s\n' "$text" | sed -e 's/^[^:]*://' -e 's/#.*//' \
                    | grep -o -E '(^|[;{[:space:]])include[[:space:]]+[^;[:space:]]+' \
                    | awk '{print $NF}' | tr -d "\"'")"
                ;;
            *)
                seen="$seen$p "
                echo "## level $level $p not read: outside the folders read"
                ;;
        esac
    done
    pats=
    for i in $found; do
        case "$i" in
            /*) pats="$pats $i" ;;
            *) pats="$pats $dir/$i" ;;
        esac
    done
    level=$(expr "$level" + 1)
done
