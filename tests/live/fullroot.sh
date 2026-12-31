#!/bin/bash
# Live test of a full_root role with a deny list in a clean Rocky VM (enforcing). Run with
#   tools/live-test.sh el9 tests/live/fullroot.yaml tests/live/fullroot.sh
#
# The role does what root does, apart from its deny paths: no reading, writing, listing, moving or
# relabeling them, and no setenforce or new policy. check finds nothing wrong.
set -uo pipefail
# shellcheck source=tests/live/lib.sh
. /tmp/selsudo-lib.sh

echo "--- setup"
require_enforcing
set -e
sudo mkdir -p /etc/opssecret
echo key | sudo tee /etc/opssecret/key >/dev/null
sudo chmod 600 /etc/opssecret/key
sudo mkdir -p /etc/opsplain
echo key | sudo tee /etc/opsplain/key >/dev/null
echo secret | sudo tee /etc/otherapp.conf >/dev/null
sudo chmod 600 /etc/otherapp.conf
sudo restorecon /etc/otherapp.conf
sudo sh -c 'echo secret > /root/secret.txt'
sudo groupadd ops-admins
sudo useradd -G ops-admins frank
ssh_login frank
install_selsudo selsudo_ops
set +e
stat -c '%C %n' /etc/shadow /etc/opssecret /etc/opssecret/key

echo "--- login and sudo"
equals "frank logs in confined" "ops_u:selsudo_login_r:selsudo_login_t" "$(ctx frank)"
equals "sudo switches frank to ops_t" "ops_u:ops_r:ops_t" "$(ctx frank 'sudo id -Z')"
equals "/etc/opssecret got a type of its own" "selsudo_etc_opssecret_t" "$(stat -c %C /etc/opssecret/key | cut -d: -f3)"
if [ "$fail" -ne 0 ]; then
    echo "ABORTED: the role cannot be reached, so denials below would mean nothing"
    sudo grep -E 'AVC|SELINUX_ERR' /var/log/audit/audit.log | tail -15
    echo "RESULT: $pass passed, $fail failed"; exit 2
fi

echo "--- full root"
check ok   "frank: read /root/secret.txt"                 frank 'sudo cat /root/secret.txt'
check ok   "frank: read another app's root-only etc_t"     frank 'sudo cat /etc/otherapp.conf'
check ok   "frank: create and delete in /etc"              frank 'sudo bash -c "touch /etc/fr-test && rm /etc/fr-test"'
check ok   "frank: read /etc/sudoers"                      frank 'sudo cat /etc/sudoers'
check ok   "frank: restart a service (chronyd)"            frank 'sudo systemctl restart chronyd'
check ok   "frank: install a file in /usr/local/bin"       frank 'sudo install -m 755 /bin/true /usr/local/bin/fr-true && sudo rm /usr/local/bin/fr-true'
check ok   "frank: add a file to /etc/sudoers.d and remove it" frank 'sudo bash -c "echo \# > /etc/sudoers.d/fr-test && rm /etc/sudoers.d/fr-test"'
check ok   "frank: ls -l /etc/opssecret/key (getattr stays)" frank 'sudo ls -ld /etc/opssecret'

echo "--- denied"
check deny "frank: read /etc/shadow"                       frank 'sudo cat /etc/shadow'
check deny "frank: append to /etc/shadow"                  frank 'sudo bash -c "echo x >> /etc/shadow"'
check deny "frank: move /etc/shadow away"                  frank 'sudo mv /etc/shadow /root/shadow'
check deny "frank: relabel /etc/shadow (chcon)"            frank 'sudo chcon -t etc_t /etc/shadow'
check deny "frank: add an account (useradd writes /etc/shadow)" frank 'sudo useradd fr-test'
check deny "frank: read /etc/opssecret/key"                frank 'sudo cat /etc/opssecret/key'
check deny "frank: list /etc/opssecret"                    frank 'sudo ls /etc/opssecret'
check deny "frank: create in /etc/opssecret"               frank 'sudo touch /etc/opssecret/new'
equals "/etc/opsplain, a directory denied without (/.*)?, is labeled" "selsudo_etc_opsplain_t" "$(stat -c %C /etc/opsplain | cut -d: -f3)"
check deny "frank: read /etc/opsplain/key"                 frank 'sudo cat /etc/opsplain/key'
check deny "frank: list /etc/opsplain"                     frank 'sudo ls /etc/opsplain'
check deny "frank: relabel /etc/opssecret/key (chcon)"     frank 'sudo chcon -t etc_t /etc/opssecret/key'
check deny "frank: setenforce 0"                           frank 'sudo setenforce 0'
check deny "frank: remove the deny guard (semodule)"       frank 'sudo semodule -r selsudo_deny_guard'

echo "--- deny_types: user_tmp_t, also for files created after the install"
# A file frank makes in /tmp, as a Kerberos cache would be: his own, mode 0600, created after the install.
check ok   "frank: create /tmp/fr-ticket (no sudo)"        frank 'umask 077; echo ticket > /tmp/fr-ticket'
echo "  /tmp/fr-ticket: $(stat -c '%U %a %C' /tmp/fr-ticket 2>&1)"
equals "/tmp/fr-ticket has user_tmp_t" "user_tmp_t" "$(stat -c %C /tmp/fr-ticket | cut -d: -f3)"
check ok   "frank: read his own /tmp/fr-ticket (no sudo)"  frank 'cat /tmp/fr-ticket'
check deny "frank: read /tmp/fr-ticket with sudo"          frank 'sudo cat /tmp/fr-ticket'
check deny "frank: copy /tmp/fr-ticket with sudo"          frank 'sudo cp /tmp/fr-ticket /root/fr-ticket'
check deny "frank: relabel /tmp/fr-ticket (chcon)"         frank 'sudo chcon -t tmp_t /tmp/fr-ticket'
# Renewed: deleted and made again, as a new cache file is. A rule on the path would miss this one.
check ok   "frank: renew /tmp/fr-ticket (no sudo)"         frank 'rm -f /tmp/fr-ticket; umask 077; echo renewed > /tmp/fr-ticket'
check deny "frank: read the renewed /tmp/fr-ticket with sudo" frank 'sudo cat /tmp/fr-ticket'
check ok   "frank: ls -l /tmp/fr-ticket with sudo (getattr stays)" frank 'sudo ls -l /tmp/fr-ticket'
# What the role itself makes in /tmp gets another type, so it can still work there.
echo "  a file the role makes in /tmp: $(as_user frank 'sudo bash -c "touch /tmp/fr-role; stat -c %C /tmp/fr-role; rm -f /tmp/fr-role"' 2>&1)"
check ok   "frank: work in /tmp as the role"               frank 'sudo bash -c "echo x > /tmp/fr-role && cat /tmp/fr-role && rm /tmp/fr-role"'
sudo rm -f /tmp/fr-ticket
equals "still enforcing" Enforcing "$(getenforce)"
equals "the deny guard is still installed" 1 "$(sudo semodule -l | grep -cx selsudo_deny_guard)"

echo "--- check"
out=$(sudo python3 /tmp/selsudo-check.py 2>&1); rc=$?
echo "$out" | grep -v '^OK'
equals "check finds nothing wrong" 0 "$rc"
sudo semanage permissive -a selsudo_login_sudo_t
out=$(sudo python3 /tmp/selsudo-check.py 2>&1)
equals "check reports the permissive sudo domain" 1 "$(echo "$out" | grep -c '^ERROR selsudo_login_sudo_t is a permissive')"
sudo semanage permissive -d selsudo_login_sudo_t
sudo groupadd itstaff
sudo usermod -aG itstaff frank
sudo semanage login -a -s staff_u %itstaff
out=$(sudo python3 /tmp/selsudo-check.py 2>&1)
equals "check reports a member who is in another mapped group" 1 "$(echo "$out" | grep -c '^WARN .*frank is in ops-admins and also in itstaff')"
sudo semanage login -d %itstaff
sudo semodule -r selsudo_deny_guard >/dev/null 2>&1
out=$(sudo python3 /tmp/selsudo-check.py 2>&1)
equals "check reports a missing deny guard" 1 "$(echo "$out" | grep -c '^ERROR selsudo_deny_guard is not installed')"

result
