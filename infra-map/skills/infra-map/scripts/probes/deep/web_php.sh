# id: deep.web_php
# about: Per nginx web root: PHP files, PHP changed in 30 days, PHP in upload or temp folders.
# scope: both
# root: prefer
# cost: heavy
# timeout: 600
# limit: 4096
# needs: nginx

# Web roots are the root and alias lines of the nginx folders; one with a variable is
# skipped. Each walk starts at the root and stays on its file system.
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
        *'$'*) echo "## root $r not read: it holds a variable" ;;
        /*) roots="$roots ${r%/}" ;;
        *) roots="$roots $prefix/${r%/}" ;;
    esac
done
for r in $(printf '%s\n' $roots | sort -u); do
    if [ "$r" = / ] || [ -z "$r" ]; then
        echo '## root / not read: the whole file system'
    elif im_skip "$r"; then
        echo "## root $r excluded"
    elif [ ! -d "$r" ]; then
        echo "## root $r absent"
    else
        echo "## root $r"
        n=$(find "/${r#/}" $IM_PRUNE -xdev -type f -name '*.php' -print 2>/dev/null | wc -l)
        echo "php files $n"
        recent=$(find "/${r#/}" $IM_PRUNE -xdev -type f -name '*.php' -mtime -30 -print \
            2>/dev/null)
        echo "php changed in 30 days $(printf '%s' "$recent" | grep -c '^' || true)"
        if [ -n "$recent" ]; then
            printf '%s\n' "$recent" | head -n 20
        fi
        odd=$(find "/${r#/}" $IM_PRUNE -xdev -type f -name '*.ph*' \( -path '*/upload*' \
            -o -path '*/cache/*' -o -path '*/tmp/*' -o -path '*/temp/*' \) -print 2>/dev/null)
        echo "php in upload, cache and temp folders $(printf '%s' "$odd" | grep -c '^' || true)"
        if [ -n "$odd" ]; then
            printf '%s\n' "$odd" | head -n 20
        fi
    fi
done
