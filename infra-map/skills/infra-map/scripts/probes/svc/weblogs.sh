# id: svc.weblogs
# about: Per nginx log in the config: files, bytes, and the first and last time it holds.
# scope: both
# root: prefer
# needs: nginx
# timeout: 30

# Logs come from the access_log and error_log lines in the nginx folders, and the build
# defaults. Of the lines, only a time leaves: first of the oldest file, last of the newest.
set -f
build=$(nginx -V 2>&1 | tr ' ' '\n')
prefix=$(printf '%s\n' "$build" | sed -n 's/^--prefix=//p' | head -n 1)
prefix=${prefix:-/usr/local/nginx}
named=$(find /etc/nginx /usr/local/etc/nginx /usr/local/nginx/conf \
    /usr/local/openresty/nginx/conf $IM_PRUNE -xdev -type f -print0 2>/dev/null \
    | xargs -0 -r grep -h -s -E '^[[:space:]]*(access_log|error_log)[[:space:]]' -- \
    | sed -e 's/#.*//' -e 's/;.*//' | awk '{print $2}' | tr -d "\"'")
named="$named $(printf '%s\n' "$build" | sed -n -e 's/^--http-log-path=//p' \
    -e 's/^--error-log-path=//p')"
paths=
for p in $(printf '%s\n' $named | grep -v -E '^(off|stderr|syslog:|memory:)|[$]' | sort -u)
do
    case "$p" in
        /*) paths="$paths $p" ;;
        *) paths="$paths $prefix/$p" ;;
    esac
done
for p in $paths; do
    case "$p" in
        /var/log/*|/usr/local/nginx/logs/*|/usr/local/openresty/nginx/logs/*)
            echo "## log $p"
            files=$(find /var/log /usr/local/nginx/logs /usr/local/openresty/nginx/logs \
                $IM_PRUNE -xdev -type f -path "$p*" -print0 2>/dev/null \
                | xargs -0 -r stat -c '%Y %s %n' -- | sort -n)
            if [ -z "$files" ]; then
                echo 'no file'
            else
                printf '%s\n' "$files" | awk '{n++; b += $2} END {print "files", n, "bytes", b}'
                printf '%s\n' "$files"
                oldest=$(printf '%s\n' "$files" | head -n 1 | cut -d ' ' -f 3-)
                newest=$(printf '%s\n' "$files" | tail -n 1 | cut -d ' ' -f 3-)
                # zcat for compressed files only: busybox zcat -f refuses plain text.
                {
                    echo first
                    case "$oldest" in
                        *.gz)
                            find /var/log /usr/local/nginx/logs \
                                /usr/local/openresty/nginx/logs $IM_PRUNE -xdev -type f \
                                -path "$oldest" -print0 2>/dev/null \
                                | xargs -0 -r zcat -f -- 2>/dev/null | head -n 1
                            ;;
                        *)
                            find /var/log /usr/local/nginx/logs \
                                /usr/local/openresty/nginx/logs $IM_PRUNE -xdev -type f \
                                -path "$oldest" -print0 2>/dev/null \
                                | xargs -0 -r head -n 1 --
                            ;;
                    esac
                    echo last
                    case "$newest" in
                        *.gz)
                            find /var/log /usr/local/nginx/logs \
                                /usr/local/openresty/nginx/logs $IM_PRUNE -xdev -type f \
                                -path "$newest" -print0 2>/dev/null \
                                | xargs -0 -r zcat -f -- 2>/dev/null | tail -n 1
                            ;;
                        *)
                            find /var/log /usr/local/nginx/logs \
                                /usr/local/openresty/nginx/logs $IM_PRUNE -xdev -type f \
                                -path "$newest" -print0 2>/dev/null \
                                | xargs -0 -r tail -n 1 --
                            ;;
                    esac
                } | awk '
                    $0 == "first" || $0 == "last" {k = $0; next}
                    match($0, /\[[0-9]+\/[A-Za-z]+\/[0-9]+:[0-9:]+ [-+][0-9]+\]/) {
                        print k, substr($0, RSTART + 1, RLENGTH - 2); next
                    }
                    match($0, /^[0-9]+\/[0-9]+\/[0-9]+ [0-9:]+/) {
                        print k, substr($0, RSTART, RLENGTH); next
                    }
                    match($0, /[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9:]+/) {
                        print k, substr($0, RSTART, RLENGTH); next
                    }
                    {print k, "unknown format"}'
            fi
            ;;
        *)
            echo "## log $p not read: outside /var/log and the nginx logs folders"
            ;;
    esac
done
