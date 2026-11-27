"""Tests for the read-only lint of probe bodies."""
import subprocess
import sys

import pytest

import probelint
import probes

HERE = probes.Path(__file__).parent
FIXTURES = HERE / 'fixtures' / 'probes'
SHIPPED = probes.read_allowed(probes.DEFAULT_ALLOWED)


def probe(body, cost='light', limit=None):
    """Builds a probe around a body, without a file."""
    return probes.Probe(id='t.x', about='x', scope='host', root='no', cost=cost,
                        timeout=10, mask='full', needs=(),
                        limit=limit or (256 if cost == 'light' else 65536), sidecar=None,
                        body=body, path=HERE / 'x.sh')


def problems(body, **kw):
    return probelint.lint(probe(body, **kw), SHIPPED)


def test_fixture_probes_pass_the_lint():
    allowed = probes.read_allowed(FIXTURES / 'allowed.txt')
    for item in probes.load_probes([FIXTURES], allowed):
        assert probelint.lint(item, allowed) == [], item.id


def test_shipped_probes_pass_the_lint():
    root = probes.DEFAULT_ALLOWED.parent
    for item in probes.load_probes([root]):
        assert probelint.lint(item, SHIPPED) == [], item.id


@pytest.mark.parametrize('body', [
    'rm -f /tmp/x', 'echo x > /tmp/x', 'cat /etc/hosts | tee /tmp/h', "sed -i s/a/b/ /etc/x",
    'find / -name x -delete', 'systemctl restart nginx', 'docker exec c ls', 'docker rm c',
    'curl http://x', 'mysql -e "DROP TABLE t"', 'smartctl -t short /dev/sda',
    "awk '{print > \"/tmp/x\"}' f", "perl -e 'unlink q(/tmp/x)'", 'ip link set eth0 down',
    'sysctl -w a=b', 'kill 1', 'cat <<EOF\nx\nEOF', 'x=$(touch /tmp/x)', 'nginx -t',
    'cat /var/log/nginx/access.log'])
def test_writes_and_actions_are_refused(body):
    assert problems(body)


@pytest.mark.parametrize('body', [
    'cat /etc/os-release 2>/dev/null', 'ss -H -lntup 2>&1 | head -200 || true',
    "awk -F: '{print $1}' /etc/passwd", 'find /etc -mtime -30 -type f $IM_PRUNE -print',
    'docker ps -a --format "{{json .}}"', 'mysql -N -B -e "SHOW DATABASES"',
    "zcat -f /var/log/auth.log* | awk '/Accepted/{n++} END{print n}'"])
def test_read_only_bodies_pass(body):
    assert problems(body) == []


@pytest.mark.parametrize('body', [
    'eval "ls"', 'exec ls', 'source /etc/profile', '. "$IM_SIDECAR"', '$cmd /etc',
    '"$cmd" /etc', 'x=rm; $x -f /y', 'f() { ls; }', 'echo `rm -f /x`', 'echo "$(rm -f /x)"',
    'echo ${x:-$(rm -f /x)}', 'if true; then rm -f /x; fi', 'while read l; do rm "$l"; done',
    'case $a in x) rm -f /y;; esac', 'echo $(case a in a) rm -f /y;; esac)',
    'true && rm -f /x', '! rm -f /x', '{ rm -f /x; }', '(rm -f /x)', 'for f in a; do rm; done',
    'nice -n 5 rm -f /x', 'ionice -c3 rm /x', 'xargs rm', 'command rm /x', 'r\\m /x',
    "'rm' /x", 'PATH=/tmp ls', 'IFS=x', 'read PATH', 'cat >> /tmp/x', 'cat >| /tmp/x',
    'cat <> /tmp/x', 'ls &> /tmp/x', 'ls >&/tmp/x', 'cat <<-EOF\nx\nEOF', 'echo $((1+$(rm)))',
    'until false; do ls; done', 'echo "unterminated', 'fi rm', 'ls)', "echo 'x",
    'unset IM_PRUNE', 'IM_EXCLUDE=/x', 'local IM_PRUNE', 'for IM_PRUNE in a; do :; done',
    'IFS=: cat /etc/x', 'ls a#$(rm)', 'cat <<<x', 'r""m /x', 'echo $(echo "$(rm)")',
    'for i in $(rm); do :; done', 'case $(rm) in *) :;; esac', '2>/dev/null rm',
    'nice -n 5 -- rm', 'command -p rm', 'ls > "$f"',
])
def test_shell_tricks_are_refused(body):
    assert problems(body), body


@pytest.mark.parametrize('body', [
    'sed -n -i.bak p /etc/x', "sed 's/a/b/w /tmp/x' /etc/x", "sed '1e id' /etc/x",
    "sed 's/a/id/e' /etc/x", 'sed -f /tmp/s /etc/x', "sed -n \"$s\" /etc/x", 'sed -n p $f',
    'find / -exec ls {} +', 'find / -execdir ls ;', 'find / -ok ls ;', 'find / -fprint /tmp/x',
    'find / -fls /tmp/x', 'find / $x', 'find "$d" -print', 'find / -fprintf /tmp/x %p',
    "awk '{system(\"id\")}' f", "awk '{print | \"sh\"}' f", "awk '{\"id\" | getline x}' f",
    "awk '{printf \"%s\", $1 > \"/tmp/x\"}' f", 'awk -f /tmp/p f', 'awk "$prog" f',
    "awk '{print $1 >> \"/tmp/x\"}' f", "awk 'BEGIN{print `id`}'",
    "perl -pi -e 's/a/b/' /etc/x", "perl -e 'system(q(id))'", "perl -e 'exec q(id)'",
    "perl -e 'print `id`'", "perl -e 'open(F, \">/tmp/x\")'", "perl -e 'open F, \"|id\"'",
    "perl -e 'open(F, $p)'", "perl -e 'rename q(a), q(b)'", "perl -e 'mkdir q(a)'",
    "perl -e 'eval q(1)'", 'perl /tmp/x.pl', 'perl -MIO::Socket -e 1', "perl -e 'qx(id)'",
    "perl -e 'kill 9, 1'", "perl -e 'chmod 0777, q(x)'",
    'docker stats', 'docker -H tcp://x ps', 'docker system prune', 'docker network rm n',
    'docker volume create v', 'docker $sub', 'docker container ls',
    'systemctl stop x', 'systemctl', 'systemctl -H host status', 'systemctl "$verb" x',
    'systemctl daemon-reload', 'systemctl enable --now x',
    'mysql -e "SELECT 1; DROP TABLE t"', 'mysql -e "SELECT 1 INTO OUTFILE \'/tmp/x\'"',
    'mysql', 'mysql -e "$q"', 'mysql --init-command="DROP TABLE t" -e "SELECT 1"',
    'mysql -e "system rm /x"', 'mysql -e "SHOW TABLES\\! rm"', 'mysql --pager=sh -e "SHOW x"',
    'mysqladmin shutdown', 'mysqladmin status flush-hosts', 'mysqladmin',
    'rabbitmqctl stop_app', 'rabbitmqctl delete_user x', 'rabbitmqctl',
    'smartctl -s on /dev/sda', 'smartctl -X /dev/sda', 'smartctl -o on /dev/sda',
    'smartctl -S on /dev/sda', 'smartctl --test=long /dev/sda', 'smartctl -aX /dev/sda',
    'mdadm --stop /dev/md0', 'mdadm --detail --fail /dev/md0 /dev/sda', 'mdadm /dev/md0',
    'iptables -F', 'iptables -A INPUT -j DROP', 'ip6tables -L -Z', 'iptables',
    'nft flush ruleset', 'nft -f /tmp/x', 'nft list ruleset \\; flush ruleset', 'ufw enable',
    'ufw', 'sysctl -p', 'sysctl --system', 'sysctl a=b', 'sysctl -qw a=b',
    'ip addr add 10.0.0.1/24 dev eth0', 'ip route flush all', 'ip -batch /tmp/x',
    'ip netns exec n ls', 'ip a a 10.0.0.1/24 dev eth0', 'ip link s eth0 up',
    'ip route replace default via 1.2.3.4', 'ip link del x',
    'dpkg -i x.deb', 'dpkg --purge x', 'dpkg', 'nginx -s reload', 'nginx', 'nginx -T',
    'php x.php', 'php -r "unlink(1);"', 'openssl s_client -connect x:443',
    'openssl x509 -in a -out b', 'openssl x509 -req -in a -signkey k', 'openssl genrsa',
    'ssh-keygen -R host', 'ssh-keygen -t ed25519 -f /tmp/k', 'sshd', 'sshd -D',
    'dmesg -c', 'dmesg -C', 'dmesg -n 1', 'dmesg -D', 'dmesg -E', 'dmesg --clear',
    'timedatectl set-time 10:00', 'timedatectl set-ntp false', 'timedatectl -H x status',
    'date -s 10:00', 'date --set=10:00', 'hostname newname', 'hostname -F /tmp/x',
    'sort -o /tmp/x f', 'sort --output=/tmp/x f', 'sort -T /tmp f',
    'sort --compress-program=sh f', 'uniq f /tmp/out', 'ss -K dst 1.2.3.4',
    'swapon /dev/sda2', 'swapon -a', 'supervisorctl stop all', 'supervisorctl',
    'lastlog -C -u x', 'lastlog --set -u x', 'ionice -p 1 -c 3', 'vnstat --remove -i x',
    'xargs sed -n p', 'xargs -I{} find {} -print', 'xargs -Z ls',
    "sed -n '/x/w /tmp/x' f", "sed 's|a|b|e' f", 'sed -e p -i f', 'sed --in-place=b p f',
    "awk 'BEGIN{c=\"id\"; while ((c | getline l) > 0) n++}'", "awk '{print $0 > FILENAME}' f",
    "perl -e 'open(my $f, \"-|\", \"id\")'", "perl -e '*x = \\&CORE::system'",
    "perl -e 's/(.*)/$1/ee'", "perl -e 'do q(/tmp/x)'", 'perl -MPOSIX -e 1',
    "perl -e 'ioctl(STDIN, 1, 0)'", 'perl -ne 1 "$f"', 'perl -ne 1 /var/x/*',
    'mysql -h db.example.org -e "SELECT 1"', 'mysql -e "SELECT 1" --tee=/tmp/x',
    'rabbitmqctl -n rabbit@far status', 'supervisorctl -c /tmp/c status',
])
def test_command_rules_are_enforced(body):
    assert problems(body), body


@pytest.mark.parametrize('body', [
    'docker inspect $(docker ps -q)', 'docker stats --no-stream', 'docker system df',
    'docker network ls', 'docker volume inspect v', 'docker images --format "{{.ID}}"',
    'systemctl list-units --type=service --no-pager', 'systemctl is-active nginx',
    'systemctl show -p ActiveState nginx', 'systemctl status --no-pager nginx',
    'systemctl -t service list-units', 'mysql -N -B -e "SELECT user FROM mysql.user"',
    "mysql -e 'show variables;'", 'mysqladmin status', 'mysqladmin -u r variables',
    'rabbitmqctl list_vhosts', 'smartctl -a /dev/sda', 'smartctl -H -i -d sat /dev/sda',
    'mdadm --detail /dev/md0', 'mdadm -D --scan', 'mdadm --examine /dev/sda1',
    'iptables -S', 'iptables -nvL INPUT', 'ip6tables -t nat -L -n', 'nft list ruleset',
    'nft -a list ruleset', 'ufw status verbose', 'sysctl -a', 'sysctl net.ipv4.ip_forward',
    'ip -br addr', 'ip route', 'ip -j addr show', 'ip route get 1.1.1.1', 'ip -4 -o a',
    'dpkg -l', "dpkg -S /bin/ls", 'dpkg --print-architecture', 'nginx -V 2>&1',
    'php -v', 'php -m', 'openssl version', 'openssl x509 -in /etc/ssl/a.pem -noout -enddate',
    'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub', 'sshd -T', 'dmesg -T',
    'dmesg --level=err,warn', 'timedatectl', 'timedatectl status', 'timedatectl show',
    'date -u +%s', 'hostname -f', 'hostname', 'sort -t: -k3n /etc/passwd',
    'sort | uniq -c', 'uniq -c', 'swapon --show', 'swapon -s', 'supervisorctl status',
    'lastlog -b 90', 'ionice -c3 nice -n 19 du -sh /srv', 'xargs -0 -r stat -c %s',
    'command -v docker >/dev/null', 'LC_ALL=C sort /etc/group', 'x=$(hostname -f); echo "$x"',
    'for f in /etc/*.conf; do stat -c %n "$f"; done', 'if [ -r /etc/x ]; then cat /etc/x; fi',
    'case "$a" in x|y) echo x;; (z) echo z;; *) :;; esac', '. /etc/os-release',
    'while read -r l; do echo "$l"; done < /etc/hosts', "echo '$(rm -f /x)'",
    'echo "a\\$(rm)"', "grep -c x /var/log/syslog", 'tail -n 20 /var/log/syslog',
    "grep x /var/log/syslog | sort | uniq -c", 'wc -l < /var/log/syslog',
    'im_skip /srv || ls /srv', 'set -e; unset x; local y=1', 'echo $# $? $@ ${#x}',
    '# rm -f /x\nls # rm', 'ls \\\n  -la', 'test -d /x && exit 0', '[ "$x" = 1 ] || return 1',
    "perl -lne 'print $1 if /^(\\w+)/' /etc/passwd", "perl -F: -lane 'print $F[0]' /etc/group",
    "awk '/a|b/{n++} END{print n+0}' /etc/x", "sed -n '1!G;h;$p' /etc/x",
    "sed ':a;N;$!ba;s/\\n/ /g' /etc/x", "sed -E 's/#.*//; /^$/d' /etc/x",
    'while IFS=: read -r u _ id _; do echo "$u"; done < /etc/passwd',
    'systemctl status --no-pager -- "$u"', 'mysql -h localhost -e "SELECT 1"',
    'ls >/dev/null 2>&1', 'ls 1>&-', "openssl x509 -in \"$f\" -noout -subject",
])
def test_read_only_forms_pass(body):
    assert problems(body) == [], body


def test_log_reads_need_a_small_limit_and_an_aggregator():
    assert problems("grep x /var/log/syslog | awk '{n++} END{print n}'", limit=512)
    assert problems("grep x /var/log/syslog | awk '{n++} END{print n}'", cost='heavy') == []
    assert problems('cat "$logfile"')
    assert problems('sort /var/log/x | uniq')
    assert problems('ls /var/log | xargs cat')
    assert problems('while read l; do echo "$l"; done < /var/log/x')
    assert problems('ls -la /var/log; stat /var/log/x; du -s /var/log; find /var/log') == []


def test_problems_name_the_line():
    found = problems('ls\nrm -f /x\n')
    assert found == ['line 2: command not allowed: rm']


def run_cli(*args):
    return subprocess.run([sys.executable, '-I', str(HERE / 'probelint.py'), *map(str, args)],
                          capture_output=True, text=True, timeout=30, check=False)


def test_cli_on_folder_and_file(tmp_path):
    done = run_cli(FIXTURES)
    assert (done.returncode, done.stdout) == (0, '')
    bad = tmp_path / 'p' / 'a.sh'
    bad.parent.mkdir()
    bad.write_text('# id: p.a\n# about: x\n# scope: host\n\nls\nrm /x\nsleep 1\n',
                   encoding='utf-8')
    done = run_cli(bad)
    assert done.returncode == 1
    assert done.stdout.splitlines() == [f'{bad}: line 6: command not allowed: rm',
                                        f'{bad}: line 7: command not allowed: sleep']
    (tmp_path / 'allowed.txt').write_text('ls\nrm # test only\nsleep # test only\n',
                                          encoding='utf-8')
    assert run_cli(tmp_path).returncode == 0
