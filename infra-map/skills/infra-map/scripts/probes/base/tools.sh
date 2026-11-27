# id: base.tools
# about: Which of 40 known tools exist: one line per tool, its path or -.
# scope: both

printf 'awk '; command -v awk || echo -
printf 'sed '; command -v sed || echo -
printf 'grep '; command -v grep || echo -
printf 'perl '; command -v perl || echo -
printf 'python3 '; command -v python3 || echo -
printf 'gzip '; command -v gzip || echo -
printf 'pigz '; command -v pigz || echo -
printf 'zstd '; command -v zstd || echo -
printf 'xz '; command -v xz || echo -
printf 'bzip2 '; command -v bzip2 || echo -
printf 'find '; command -v find || echo -
printf 'stat '; command -v stat || echo -
printf 'ss '; command -v ss || echo -
printf 'netstat '; command -v netstat || echo -
printf 'ip '; command -v ip || echo -
printf 'iptables '; command -v iptables || echo -
printf 'nft '; command -v nft || echo -
printf 'ufw '; command -v ufw || echo -
printf 'docker '; command -v docker || echo -
printf 'podman '; command -v podman || echo -
printf 'systemctl '; command -v systemctl || echo -
printf 'journalctl '; command -v journalctl || echo -
printf 'dpkg '; command -v dpkg || echo -
printf 'rpm '; command -v rpm || echo -
printf 'apk '; command -v apk || echo -
printf 'sshd '; command -v sshd || echo -
printf 'ssh-keygen '; command -v ssh-keygen || echo -
printf 'sudo '; command -v sudo || echo -
printf 'crontab '; command -v crontab || echo -
printf 'atq '; command -v atq || echo -
printf 'vnstat '; command -v vnstat || echo -
printf 'sar '; command -v sar || echo -
printf 'lsblk '; command -v lsblk || echo -
printf 'findmnt '; command -v findmnt || echo -
printf 'smartctl '; command -v smartctl || echo -
printf 'mdadm '; command -v mdadm || echo -
printf 'lvs '; command -v lvs || echo -
printf 'nginx '; command -v nginx || echo -
printf 'mysql '; command -v mysql || echo -
printf 'psql '; command -v psql || echo -
