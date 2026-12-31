#!/bin/bash
# Live test of the Puppet module puppet/selsudo (resources only, docs/DESIGN.md section 8.2) with OpenVox and
# puppet-selinux, in a clean Rocky VM (enforcing). Expects the output of `selsudo generate
# examples/myapp.yaml` in /tmp/selsudo-out, puppet/ in /tmp/selsudo-puppet and
# tests/live/puppet-site.pp in /tmp/selsudo-site.pp.
#
# Without arguments: masterless (`puppet apply`). With the address of an OpenVox server (tools/live-test.sh
# starts one when PUPPETSERVER=1): `puppet agent -t` against it, so the catalog is compiled on the server,
# file() reads the check file there and the agent fetches the files over puppet:///.
#
# Checks: the first run installs in the right order (guard before any mapping, sudoers after the
# mappings), the roles work, a second run changes nothing, purging selinux_login keeps selsudo's mappings,
# and ensure => absent removes everything in reverse order and restores the old labels.
set -uo pipefail
SERVER=${1:-}
# shellcheck source=tests/live/lib.sh
. /tmp/selsudo-lib.sh
PUPPET=/opt/puppetlabs/bin/puppet
MODS=/etc/puppetlabs/code/environments/production/modules
EL=$(rpm -E %rhel)
LOG=/tmp/puppet.log
apply() {  # apply present|absent: prints puppet's detailed exit code (0 no change, 2 changes, 4 or 6 failures)
    echo "selsudo_test_ensure=$1" | sudo tee /etc/puppetlabs/facter/facts.d/selsudo_test.txt >/dev/null
    # The log is written by the test user on purpose, so the checks below can read it without sudo.
    # shellcheck disable=SC2024
    if [ -n "$SERVER" ]; then
        sudo "$PUPPET" agent -t --color=false > "$LOG" 2>&1
    else
        sudo "$PUPPET" apply --detailed-exitcodes --color=false /tmp/selsudo-site.pp > "$LOG" 2>&1
    fi
    echo $?
}
show_log() { sed 's/^/  | /' "$LOG" | head -40; }
before() {  # before "description" pattern1 pattern2: pattern1 appears in the run's log before pattern2
    local a b
    a=$(grep -n -m1 -E "$2" "$LOG" | cut -d: -f1)
    b=$(grep -n -m1 -E "$3" "$LOG" | cut -d: -f1)
    if [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ]; then echo "PASS  $1"; pass=$((pass + 1))
    else echo "FAIL  $1 (lines '${a:-none}' and '${b:-none}')"; fail=$((fail + 1)); fi
}
mapped() { sudo semanage login -l -C -n | awk '{print $1}' | grep -qx -- "$1" && echo yes || echo no; }
installed() { sudo semodule -l | grep -qx "$1" && echo yes || echo no; }

require_enforcing
set -e
sudo dnf -q -y install "https://yum.voxpupuli.org/openvox8-release-el-$EL.noarch.rpm" >/dev/null
sudo dnf -q -y install openvox-agent >/dev/null
sudo mkdir -p /etc/puppetlabs/facter/facts.d
if [ -n "$SERVER" ]; then
    echo "--- setup: OpenVox agent against the server at $SERVER"
    # The server's certificate is for "puppet".
    echo "$SERVER puppet" | sudo tee -a /etc/hosts >/dev/null
    sudo "$PUPPET" config set server puppet --section main
else
    echo "--- setup: OpenVox masterless, puppet-selinux, the selsudo module"
    sudo "$PUPPET" module install --version "${PUPPET_SELINUX_VERSION:?set by tools/live-test.sh}" \
        puppet-selinux >/dev/null
    sudo cp -r /tmp/selsudo-puppet/selsudo "$MODS/"
    sudo mkdir -p "$MODS/profile/files/selsudo"
    sudo cp -r "$OUTDIR" "$MODS/profile/files/selsudo/el$EL"
fi
myapp_files
sudo groupadd myapp-admins
sudo groupadd myapp-logreaders
sudo groupadd stray
for u in alice bob carol; do sudo useradd "$u"; done
sudo usermod -aG myapp-admins alice
sudo usermod -g myapp-logreaders bob
ssh_login alice bob carol
# A mapping nobody declared in Puppet, for the purge.
sudo semanage login -a -s user_u -r s0 %stray
# The module writes the rules as they are (with password); the test needs sudo -n.
echo 'Defaults:%myapp-admins,%myapp-logreaders !authenticate' > /tmp/zz-test
sudo visudo -cf /tmp/zz-test >/dev/null
sudo install -m 0440 /tmp/zz-test /etc/sudoers.d/zz-test
# The fragment selsudo 0.2.0 wrote, which 0.4.0 removes before any mapping changes.
echo '%myapp-admins ALL=(root) ROLE=appadmin_r TYPE=appadmin_t ALL' > /tmp/old-fragment
sudo install -m 0440 /tmp/old-fragment /etc/sudoers.d/selsudo_myapp
rules_left() { sudo sh -c 'ls /etc/selsudo/sudoers.d/selsudo_myapp_* 2>/dev/null' | grep -q . && echo yes || echo no; }
set +e

echo "--- first run"
rc=$(apply present)
equals "first run makes changes without failures" 2 "$rc"
[ "$rc" = 2 ] || show_log
before "guard installed before any group mapping" 'Selmodule\[selsudo_login_guard\]' 'Selinux_login\[%myapp'
before "role module installed before the group mappings" 'install-module-selsudo_myapp' 'Selinux_login\[%myapp'
before "group mapping before its sudoers rule" 'Selinux_login\[%myapp-logreaders\]' \
    'File\[/etc/selsudo/sudoers.d/selsudo_myapp_applog_myapp_logreaders\]'
equals "the 0.2.0 fragment is gone" no "$(sudo test -e /etc/sudoers.d/selsudo_myapp && echo yes || echo no)"
equals "one rule per group, built from the check file" \
    "Defaults:%myapp-admins role=appadmin_r, type=appadmin_t
%myapp-admins ALL=(root) ROLE=appadmin_r TYPE=appadmin_t ALL" \
    "$(sudo grep -v '^#' /etc/selsudo/sudoers.d/selsudo_myapp_appadmin_myapp_admins)"
equals "the check file is readable by root only" "640 root root" "$(sudo stat -c '%a %U %G' /etc/selsudo/selsudo_myapp.json)"
equals "SELinux still enforcing" Enforcing "$(getenforce)"
equals "selsudo_login installed" yes "$(installed selsudo_login)"
equals "selsudo_login_guard installed" yes "$(installed selsudo_login_guard)"
equals "selsudo_deny_guard installed" yes "$(installed selsudo_deny_guard)"
before "deny guard installed before any group mapping" 'Selmodule\[selsudo_deny_guard\]' 'Selinux_login\[%myapp'
equals "selsudo_myapp installed" yes "$(installed selsudo_myapp)"
equals "purge removed the undeclared mapping %stray" no "$(mapped %stray)"
equals "purge kept %myapp-admins" yes "$(mapped %myapp-admins)"
sudo python3 /tmp/selsudo-check.py; rc=$?
equals "check finds nothing wrong" 0 "$rc"

echo "--- the roles work"
equals "alice logs in as appadmin_u" "appadmin_u:selsudo_login_r:selsudo_login_t" "$(ctx alice)"
equals "bob (primary group) logs in as applog_u" "applog_u:selsudo_login_r:selsudo_login_t" "$(ctx bob)"
equals "carol stays unconfined" "unconfined_u:unconfined_r:unconfined_t" "$(ctx carol)"
equals "sudo switches alice to appadmin_r:appadmin_t" "appadmin_u:appadmin_r:appadmin_t" "$(ctx alice 'sudo id -Z')"
check ok   "alice: modify /etc/myapp/app.conf"   alice 'sudo bash -c "echo x >> /etc/myapp/app.conf"'
check deny "alice: read /etc/shadow"             alice 'sudo cat /etc/shadow'
check ok   "bob: read /var/log/myapp/app.log"    bob   'sudo cat /var/log/myapp/app.log'
check deny "alice: sudo -u from the login domain (guarded)"   alice \
    'sudo -r selsudo_login_r -t selsudo_login_t /usr/bin/sudo -u carol id'

echo "--- second run"
rc=$(apply present)
equals "second run changes nothing" 0 "$rc"
[ "$rc" = 0 ] || grep Notice "$LOG" | head -20

echo "--- a label no run has restored (a run that skipped the relabel) is restored by the next one"
sudo chcon -t etc_t /etc/sudo.conf
rc=$(apply present)
equals "the run with a wrong label on /etc/sudo.conf makes changes without failures" 2 "$rc"
[ "$rc" = 2 ] || show_log
equals "/etc/sudo.conf has its own type again" selsudo_sudo_conf_t "$(stat -c %C /etc/sudo.conf | cut -d: -f3)"

echo "--- removal"
rc=$(apply absent)
equals "removal makes changes without failures" 2 "$rc"
[ "$rc" = 2 ] || show_log
# The rules go with /etc/selsudo when the login class is removed too, or on their own otherwise.
before "sudoers removed before the group mappings" 'File\[/etc/selsudo(/sudoers\.d/selsudo_myapp_[a-z_]+)?\]' \
    'Selinux_login\[%myapp'
before "group mappings removed before the modules" 'Selinux_login\[%myapp' 'Selmodule\[selsudo_myapp\]'
before "guard removed before the login module" 'Selmodule\[selsudo_login_guard\]' 'Selmodule\[selsudo_login\]'
equals "selsudo_myapp removed" no "$(installed selsudo_myapp)"
equals "selsudo_login_guard removed" no "$(installed selsudo_login_guard)"
equals "selsudo_deny_guard removed" no "$(installed selsudo_deny_guard)"
equals "selsudo_login removed" no "$(installed selsudo_login)"
equals "mapping %myapp-admins removed" no "$(mapped %myapp-admins)"
equals "sudoers rules removed" no "$(rules_left)"
equals "/etc/myapp labeled etc_t again" etc_t "$(stat -c %C /etc/myapp | cut -d: -f3)"
equals "alice unconfined again" "unconfined_u:unconfined_r:unconfined_t" "$(ctx alice)"
check deny "alice: no sudo rule left"            alice 'sudo -n true'
rc=$(apply absent)
equals "removal run again changes nothing" 0 "$rc"

echo "--- a role file deleted from the code instead of set absent"
rc=$(apply present)
equals "installed again" 2 "$rc"
equals "alice confined again" "appadmin_u:selsudo_login_r:selsudo_login_t" "$(ctx alice)"
rc=$(apply undeclared)
equals "run without the selsudo::roles declaration makes changes without failures" 2 "$rc"
[ "$rc" = 2 ] || show_log
equals "its sudoers rules purged" no "$(rules_left)"
equals "its group mapping purged (selinux_login purge)" no "$(mapped %myapp-admins)"
equals "alice logs in unconfined" "unconfined_u:unconfined_r:unconfined_t" "$(ctx alice)"
check deny "alice: no unrestricted root through sudo -r unconfined_r" alice \
    'sudo -n -r unconfined_r -t unconfined_t id'
echo "INFO  left behind until removed by hand: module selsudo_myapp installed=$(installed selsudo_myapp)"

if [ -z "$SERVER" ]; then
    echo "--- selsudo::site: everything from roles.list (masterless; selsudo lint writes the list)"
    LIST="$MODS/profile/files/selsudo/roles.list"
    sudo rm -f "$LIST"
    rc=$(apply site)
    equals "without roles.list the catalog fails" yes "$([ "$rc" != 0 ] && [ "$rc" != 2 ] && echo yes || echo no)"
    equals "the failure names roles.list" 1 "$(grep -c 'roles.list not found' "$LOG")"
    equals "a failed catalog changed nothing" no "$(mapped %myapp-admins)"
    echo "myapp present" | sudo tee "$LIST" >/dev/null
    rc=$(apply site)
    equals "myapp present: installs without failures" 2 "$rc"
    [ "$rc" = 2 ] || show_log
    equals "mapping %myapp-admins back" yes "$(mapped %myapp-admins)"
    equals "alice confined through selsudo::site" "appadmin_u:selsudo_login_r:selsudo_login_t" "$(ctx alice)"
    rc=$(apply site)
    equals "selsudo::site run again changes nothing" 0 "$rc"
    [ "$rc" = 0 ] || grep Notice "$LOG" | head -20
    echo "myapp maybe" | sudo tee "$LIST" >/dev/null
    rc=$(apply site)
    equals "a malformed line fails the catalog" yes "$([ "$rc" != 0 ] && [ "$rc" != 2 ] && echo yes || echo no)"
    equals "the failure quotes the line" 1 "$(grep -c "'myapp maybe' is not" "$LOG")"
    echo "myapp absent" | sudo tee "$LIST" >/dev/null
    rc=$(apply site)
    equals "myapp absent: removes without failures" 2 "$rc"
    [ "$rc" = 2 ] || show_log
    equals "selsudo_myapp removed through selsudo::site" no "$(installed selsudo_myapp)"
    equals "mapping %myapp-admins removed" no "$(mapped %myapp-admins)"
    equals "sudoers rules removed" no "$(rules_left)"
    equals "selsudo_login stays" yes "$(installed selsudo_login)"
    equals "alice unconfined again" "unconfined_u:unconfined_r:unconfined_t" "$(ctx alice)"
    sudo rm -f "$LIST"
fi

result
