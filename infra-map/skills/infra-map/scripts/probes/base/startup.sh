# id: base.startup
# about: Shell start-up file lines that download, decode, open a socket or run eval.
# scope: both
# root: yes

echo '## system'
grep -H -n -s -E -e 'curl|wget|fetch |nc |ncat|socat|/dev/tcp|/dev/udp|base64|xxd' \
    -e 'openssl enc|eval|python[23]? -c|perl -e|bash -i|sh -i' /etc/profile /etc/bash.bashrc \
    /etc/bashrc /etc/environment /etc/profile.d/* /etc/zsh/zshrc /etc/zsh/zprofile \
    | cut -c1-300 || true
# Every dot file of a home is searched; only the start-up files among them are printed.
echo '## homes'
find /root /home $IM_PRUNE -xdev -maxdepth 2 -type f -name '.*' -print0 2>/dev/null \
    | xargs -0 -r grep -H -n -s -E -e 'curl|wget|fetch |nc |ncat|socat|/dev/tcp|/dev/udp' \
        -e 'base64|xxd|openssl enc|eval|python[23]? -c|perl -e|bash -i|sh -i' -- \
    | grep -E '^[^:]*/\.(profile|bash_profile|bash_login|bashrc|zshrc|zprofile|zlogin|kshrc):' \
    | cut -c1-300
