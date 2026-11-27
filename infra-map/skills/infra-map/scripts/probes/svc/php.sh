# id: svc.php
# about: PHP version and modules, the settings known bugs depend on, and the FPM pool files.
# scope: both
# needs: php

echo '## version'
php -v 2>&1 || true
echo '## modules'
php -m 2>&1 || true
echo '## cli settings'
php -i 2>/dev/null | grep -E -e '^Loaded Configuration File ' \
    -e '^(cgi\.fix_pathinfo|opcache\.enable|auto_(prepend|append)_file) ' \
    -e '^session\.(upload_progress\.enabled|serialize_handler|save_handler) ' || true
# The FPM settings live in its own php.ini; the docker images keep it in /usr/local/etc/php.
echo '## ini settings'
grep -H -s -E \
    -e '^[[:space:]]*(cgi\.fix_pathinfo|opcache\.enable|auto_(prepend|append)_file)[[:space:]]*=' \
    -e '^[[:space:]]*session\.(upload_progress\.enabled|serialize_handler)[[:space:]]*=' \
    -e '^[[:space:]]*session\.save_handler[[:space:]]*=' \
    /etc/php/*/fpm/php.ini /etc/php/*/fpm/conf.d/*.ini /usr/local/etc/php/php.ini \
    /usr/local/etc/php/conf.d/*.ini /etc/php.ini /etc/php.d/*.ini || true
echo '## pool files'
grep -H -s -v -E '^[[:space:]]*(;|$)' /etc/php/*/fpm/pool.d/*.conf \
    /usr/local/etc/php-fpm.d/*.conf /etc/php-fpm.d/*.conf || true
