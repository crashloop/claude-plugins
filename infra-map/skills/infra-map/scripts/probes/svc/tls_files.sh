# id: svc.tls_files
# about: Per certificate in the nginx config: subject, issuer, dates; key files: mode, owner.
# scope: both
# root: yes
# mask: named
# needs: nginx openssl

# Only certificate metadata is printed; a key file is only listed (ls), never opened.
# Certificates are read through find -path under /etc, a link followed one step.
set -f
refs=$(find /etc/nginx /usr/local/etc/nginx /usr/local/nginx/conf \
    /usr/local/openresty/nginx/conf $IM_PRUNE -xdev -type f -print0 2>/dev/null \
    | xargs -0 -r grep -h -s -E \
        '^[[:space:]]*ssl_((trusted|client)_)?certificate(_key)?[[:space:]]' -- \
    | sed -e 's/#.*//' -e 's/;.*//' | awk '{print $1, $2}' | tr -d "\"'" | sort -u)
printf '%s\n' "$refs" | while read -r kind path; do
    case "$path" in
        /*|''|*'$'*|data:*|engine:*) ;;
        *) path=/etc/nginx/$path ;;
    esac
    case "$kind:$path" in
        *:|*'$'*|*:data:*|*:engine:*)
            ;;
        ssl_certificate_key:*)
            echo "## key $path"
            if im_skip "$path"; then
                echo 'excluded'
            else
                ls -ldnL -- "$path" 2>&1 || true
            fi
            ;;
        *:/etc/*)
            echo "## certificate $path"
            real=$path
            if [ -L "$path" ]; then
                real=$(ls -ldn -- "$path" | sed 's/^.* -> //')
                case "$real" in
                    /*) ;;
                    *) real=${path%/*}/$real ;;
                esac
                real=$(printf '%s\n' "$real" | sed -e ':a' -e 's,/[^/][^/]*/\.\./,/,' -e 'ta')
                echo "link $path -> $real"
            fi
            find /etc $IM_PRUNE -xdev -type f -path "$real" -print0 2>/dev/null \
                | xargs -0 -r cat -- | openssl x509 -noout -subject -issuer -dates \
                -fingerprint -sha256 2>&1 || true
            ;;
        *)
            echo "## certificate $path not read: outside /etc"
            ;;
    esac
done
