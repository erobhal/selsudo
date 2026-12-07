#!/bin/bash
# Live test of `selsudo generate --force` in a clean Rocky VM (enforcing). Run with
#   FORCE=1 tools/live-test.sh el9 tests/live/forced.yaml tests/live/forced.sh
#
# A forced sensitive path keeps its type and the role reaches every file of it (shadow_t), but nothing
# else; the role guard still holds for it. A forced system directory keeps etc_t, and that role is left out
# of the guard: it reads root-only etc_t files, and still nothing with another type. check warns about both.
set -uo pipefail
# shellcheck source=tests/live/lib.sh
. /tmp/selsudo-lib.sh

echo "--- setup"
require_enforcing
set -e
# Another application's password: root-only, etc_t. The role guard is what keeps roles from it.
echo secret | sudo tee /etc/otherapp.conf >/dev/null
sudo chmod 600 /etc/otherapp.conf
sudo restorecon /etc/otherapp.conf
echo plain | sudo tee /etc/plain.conf >/dev/null       # world-readable, etc_t
sudo restorecon /etc/plain.conf
sudo sh -c 'echo secret > /root/secret.txt'
sudo groupadd shadowreaders
sudo groupadd etcreaders
sudo useradd -G shadowreaders dave
sudo useradd -G etcreaders erin
ssh_login dave erin
install_selsudo selsudo_forced
set +e
stat -c '%C %n' /etc /etc/shadow /etc/otherapp.conf /etc/plain.conf /etc/hostname

echo "--- the build records what was forced"
equals "the module says it was built with --force" 1 \
    "$(grep -c '^# Accepted with --force; each would have been refused without it:' "$OUTDIR/policy/selsudo_forced.te")"
equals "etcreader_t is left out of selsudo_role_domain" 0 \
    "$(grep -c '^typeattribute etcreader_t selsudo_role_domain;' "$OUTDIR/policy/selsudo_forced.te")"
equals "shadowreader_t keeps selsudo_role_domain" 1 \
    "$(grep -c '^typeattribute shadowreader_t selsudo_role_domain;' "$OUTDIR/policy/selsudo_forced.te")"
equals "/etc keeps etc_t (no relabel)" "etc_t" "$(stat -c %C /etc | cut -d: -f3)"

echo "--- login and sudo"
equals "sudo switches dave to shadowreader_t" "shadowreader_u:shadowreader_r:shadowreader_t" \
    "$(ctx dave 'sudo id -Z')"
equals "sudo switches erin to etcreader_t" "etcreader_u:etcreader_r:etcreader_t" "$(ctx erin 'sudo id -Z')"
if [ "$fail" -ne 0 ]; then
    echo "ABORTED: the roles cannot be reached, so denials below would mean nothing"
    sudo grep -E 'AVC|SELINUX_ERR' /var/log/audit/audit.log | tail -15
    echo "RESULT: $pass passed, $fail failed"; exit 2
fi

echo "--- shadowreader: shadow_t, nothing more"
check ok   "dave: read /etc/shadow"                       dave 'sudo cat /etc/shadow'
check ok   "dave: read /etc/gshadow (same type, as documented)" dave 'sudo cat /etc/gshadow'
check deny "dave: append to /etc/shadow"                  dave 'sudo bash -c "echo x >> /etc/shadow"'
check deny "dave: read root-only etc_t (the guard holds)" dave 'sudo cat /etc/otherapp.conf'
check deny "dave: read /root/secret.txt"                  dave 'sudo cat /root/secret.txt'

echo "--- etcreader: every etc_t file, nothing with another type"
check ok   "erin: read /etc/plain.conf (etc_t)"           erin 'sudo cat /etc/plain.conf'
check ok   "erin: read root-only etc_t (no guard, as documented)" erin 'sudo cat /etc/otherapp.conf'
check deny "erin: write /etc/plain.conf (read only)"      erin 'sudo bash -c "echo x >> /etc/plain.conf"'
check deny "erin: read /etc/hostname (own type, not etc_t; the NOTE lists such rules)" erin 'sudo cat /etc/hostname'
check deny "erin: read /etc/shadow (shadow_t)"            erin 'sudo cat /etc/shadow'
check deny "erin: read /root/secret.txt"                  erin 'sudo cat /root/secret.txt'
check deny "erin: setenforce 0"                           erin 'sudo setenforce 0'

echo "--- check"
out=$(sudo python3 /tmp/selsudo-check.py 2>&1); rc=$?
echo "$out" | grep -v '^OK'
equals "check has no ERROR" 0 "$rc"
equals "check warns about both forced paths (5 warnings)" 5 "$(echo "$out" | grep -c '^WARN  selsudo_forced (forced.yaml) was built with --force')"

result
