#!/bin/bash
# Live test in a clean Rocky VM (enforcing), run as `tester` with sudo. Expects the output of
# `selsudo generate examples/myapp.yaml` in /tmp/selsudo-out and check.py in /tmp/selsudo-check.py.
#
# Installs the way Puppet should (README section 4), then checks: login context, the roles work,
# forbidden access is denied, the sudo -u attack from the login domain (works without the guard, refused
# with it), sudo -r
# unconfined_r refused, a private TLS key and another application's root-only /etc file denied, other users'
# terminals closed and the own one usable, group membership added and removed, and check.
set -uo pipefail
# shellcheck source=tests/live/lib.sh
. /tmp/selsudo-lib.sh

echo "--- setup"
require_enforcing
set -e
myapp_files
sudo sh -c 'echo secret > /root/secret.txt'
sudo openssl genrsa -out /etc/pki/tls/private/selsudo-test.key 2048 2>/dev/null
sudo restorecon /etc/pki/tls/private/selsudo-test.key
sudo groupadd myapp-admins
sudo groupadd myapp-logreaders
for u in alice bob carol; do sudo useradd "$u"; done
sudo usermod -aG myapp-admins alice
sudo usermod -g myapp-logreaders bob          # primary group
ssh_login alice bob carol
echo "--- install in the order Puppet uses (modules in one semodule transaction here)"
install_selsudo selsudo_myapp
set +e
stat -c '%C %n' /etc/myapp /var/log/myapp /etc/systemd/system/myapp.service

echo "--- check on a correct installation"
sudo python3 /tmp/selsudo-check.py; rc=$?
equals "check finds nothing wrong" 0 "$rc"

echo "--- login and sudo"
equals "alice logs in as appadmin_u:selsudo_login_r:selsudo_login_t" \
    "appadmin_u:selsudo_login_r:selsudo_login_t" "$(ctx alice)"
equals "bob (primary group) logs in as applog_u" "applog_u:selsudo_login_r:selsudo_login_t" "$(ctx bob)"
equals "carol (no role group) stays unconfined" "unconfined_u:unconfined_r:unconfined_t" "$(ctx carol)"
equals "sudo switches alice to appadmin_r:appadmin_t" "appadmin_u:appadmin_r:appadmin_t" \
    "$(ctx alice 'sudo id -Z')"
equals "sudo runs as root" 0 "$(as_user alice 'sudo id -u' 2>&1)"
if [ "$fail" -ne 0 ]; then
    echo "ABORTED: the roles cannot be reached, so denials below would mean nothing"
    sudo grep -E 'AVC|SELINUX_ERR' /var/log/audit/audit.log | tail -15
    echo "RESULT: $pass passed, $fail failed"; exit 2
fi

echo "--- everyday work outside sudo"
check ok   "alice: runs a script from her home"       alice 'echo "echo hi" > ~/t.sh && chmod +x ~/t.sh && ~/t.sh'
check ok   "alice: ping"                              alice 'ping -c1 -W2 127.0.0.1'
check ok   "alice: id of another account"             alice 'id bob'

echo "--- allowed through sudo"
check ok   "alice: read /etc/myapp/app.conf"          alice 'sudo cat /etc/myapp/app.conf'
check ok   "alice: modify /etc/myapp/app.conf"        alice 'sudo bash -c "echo x >> /etc/myapp/app.conf"'
check ok   "alice: create and delete in /etc/myapp"   alice 'sudo bash -c "touch /etc/myapp/new && rm /etc/myapp/new"'
check ok   "alice: read /var/log/myapp/app.log"       alice 'sudo cat /var/log/myapp/app.log'
check ok   "alice: start myapp.service"               alice 'sudo systemctl start myapp.service'
check ok   "alice: status myapp.service"              alice 'sudo systemctl status myapp.service'
check ok   "alice: stop myapp.service"                alice 'sudo systemctl stop myapp.service'
check ok   "bob: read /var/log/myapp/app.log"         bob   'sudo cat /var/log/myapp/app.log'

echo "--- forbidden through sudo"
check deny "alice: write /var/log/myapp/app.log"      alice 'sudo bash -c "echo x >> /var/log/myapp/app.log"'
check deny "alice: read /etc/shadow"                  alice 'sudo cat /etc/shadow'
check deny "alice: create a file in /etc"             alice 'sudo touch /etc/selsudo-test'
check deny "alice: modify /etc/sudoers"               alice 'sudo bash -c "echo x >> /etc/sudoers"'
check deny "alice: setenforce 0"                      alice 'sudo setenforce 0'
check deny "alice: read /root/secret.txt"             alice 'sudo cat /root/secret.txt'
check deny "alice: stop crond.service"                alice 'sudo systemctl stop crond.service'
check deny "bob: read /etc/myapp/app.conf"            bob   'sudo cat /etc/myapp/app.conf'
check deny "bob: write /var/log/myapp/app.log"        bob   'sudo bash -c "echo x >> /var/log/myapp/app.log"'

echo "--- private TLS key"
root_check ok "plain root reads the key (the attack works where nothing stops it)" \
    'cat /etc/pki/tls/private/selsudo-test.key'
check deny "alice: read the private TLS key"          alice 'sudo cat /etc/pki/tls/private/selsudo-test.key'

echo "--- another application's root-only file in /etc"
sudo sh -c 'echo dbpassword=s3cret > /etc/otherapp.conf && chmod 600 /etc/otherapp.conf && restorecon /etc/otherapp.conf'
root_check ok "plain root reads it (the attack works where nothing stops it)" 'cat /etc/otherapp.conf'
check deny "alice: read /etc/otherapp.conf (etc_t, 0600)" alice 'sudo cat /etc/otherapp.conf'
check ok   "alice: ls -l of her own tree still names owners" alice 'sudo ls -l /etc/myapp | grep -q root'

echo "--- terminals"
tty_user() {  # tty_user account "command": like as_user, with a terminal
    ssh -tt -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes \
        -o LogLevel=ERROR "$1@localhost" "$2" < /dev/null
}
tty_user carol 'sleep 60' > /dev/null 2>&1 &
sleep 3
carol_tty=$(ps -u carol -o tty= | awk '/pts/{print; exit}')
equals "carol holds a terminal" yes "$([ -n "$carol_tty" ] && echo yes)"
root_check ok "plain root opens carol's terminal (the attack works where nothing stops it)" \
    "exec 3< /dev/$carol_tty"
check deny "alice: open carol's terminal" alice "sudo sh -c 'exec 3< /dev/$carol_tty'"
equals "alice: writes to her own terminal (/dev/tty)" 0 \
    "$(tty_user alice 'sudo sh -c "echo hi > /dev/tty"' > /dev/null 2>&1; echo $?)"
equals "alice: less on her own terminal" 0 \
    "$(tty_user alice 'TERM=xterm sudo less -FX /etc/myapp/app.conf' > /dev/null 2>&1; echo $?)"

echo "--- escape through sudo -r (the SELinux user is the limit)"
check deny "alice: sudo -r unconfined_r -t unconfined_t" alice 'sudo -r unconfined_r -t unconfined_t id'
check deny "alice: sudo -r sysadm_r -t sysadm_t"         alice 'sudo -r sysadm_r -t sysadm_t id'

echo "--- root in the login domain, then sudo -u <anyone>"
SUDO_U_ATTACK='sudo -r selsudo_login_r -t selsudo_login_t /usr/bin/sudo -u carol cat /home/carol/.ssh/authorized_keys'
sudo semodule -r selsudo_login_guard
check ok   "without the guard the attack works (red)"  alice "$SUDO_U_ATTACK"
sudo semodule -i "$OUTDIR/policy/selsudo_login_guard.cil" \
    || { echo "ABORTED: the guard could not be put back"; result; exit 2; }
check deny "with the guard it is refused"               alice "$SUDO_U_ATTACK"
check deny "with the guard: plain sudo -t selsudo_login_t" alice 'sudo -r selsudo_login_r -t selsudo_login_t id'

echo "--- a site rule without ROLE= runs in the role (the group's Defaults line, 0.9.0)"
echo '%myapp-admins ALL=(nobody) NOPASSWD: /usr/bin/id' > /tmp/site-sudoers
sudo install -m 0440 /tmp/site-sudoers /etc/sudoers.d/zz-site
equals "alice: sudo -u nobody under a site rule runs in appadmin_t" "appadmin_u:appadmin_r:appadmin_t" \
    "$(ctx alice 'sudo -n -u nobody /usr/bin/id -Z')"
sudo rm -f /etc/sudoers.d/zz-site

echo "--- group membership"
sudo usermod -aG myapp-admins carol
equals "carol added: confined from the next login" "appadmin_u:selsudo_login_r:selsudo_login_t" "$(ctx carol)"
check ok   "carol: sudo reaches the role"              carol 'sudo cat /etc/myapp/app.conf'
sudo gpasswd -d carol myapp-admins >/dev/null
equals "carol removed: unconfined again" "unconfined_u:unconfined_r:unconfined_t" "$(ctx carol)"
check deny "carol removed: no sudo rule"               carol 'sudo -n true'

echo "--- check finds deployment errors"
echo 'carol ALL=(root) ROLE=appadmin_r TYPE=appadmin_t NOPASSWD: ALL' > /tmp/bad-sudoers
sudo install -m 0440 /tmp/bad-sudoers /etc/sudoers.d/zz-bad
sudo chcon -t etc_t /etc/myapp
out=$(sudo python3 /tmp/selsudo-check.py 2>&1)
equals "check reports ROLE= for an unmapped account as an error" yes "$(echo "$out" | grep -q 'ERROR /etc/sudoers.d/zz-bad: ROLE= for carol' && echo yes)"
equals "check warns about a stale label" yes "$(echo "$out" | grep -q 'WARN  /etc/myapp: labeled etc_t' && echo yes)"
check ok   "that misconfiguration really gives carol unconfined root (why check warns)" carol \
    'sudo -r unconfined_r -t unconfined_t cat /etc/shadow'
sudo rm -f /etc/sudoers.d/zz-bad
sudo restorecon -R /etc/myapp
sudo semanage login -d %myapp-logreaders
sudo python3 /tmp/selsudo-check.py >/dev/null 2>&1; rc=$?
equals "check fails when a group mapping is missing" 1 "$rc"

echo "--- denials of the role domains during the test (for review; the denied checks above cause some)"
sudo ausearch --input-logs -m AVC -ts boot < /dev/null 2>/dev/null | grep -E 'scontext=[^ ]*:(appadmin|applog)_t' \
    | sed -E 's/.*(denied +\{[^}]*\}).* comm=("[^"]*").*( name="[^"]*")?.* tcontext=[^:]*:[^:]*:([^:]*):.*/\1 \2 \3 \4/' \
    | sort | uniq -c | sed 's/^/INFO  /'

result
