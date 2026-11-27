# id: deep.pkg_verify
# about: Packaged files whose content or metadata changed (dpkg --verify).
# scope: both
# root: yes
# cost: heavy
# timeout: 900
# limit: 4096
# needs: dpkg

# dpkg --verify reads the package database and hashes each packaged file; it writes nothing.
# A changed file makes it exit non-zero, which is a finding, not a failure.
dpkg --verify 2>/dev/null || true
