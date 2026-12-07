#!/bin/bash
# needs: ldap
# Live test with groups from LDAP through SSSD, in a clean Rocky VM (enforcing). tools/live-test.sh starts
# the throwaway LDAP server (tests/live/ldap-server.sh) and passes its address and rootdn password.
# Expects the output of `selsudo generate examples/myapp.yaml` in /tmp/selsudo-out.
#
# Checks: role groups that exist only in LDAP (secondary and primary group) give the right SELinux user
# and sudo role; a membership change in LDAP reaches the next login, with and without flushing SSSD's
# cache; with LDAP unreachable or SSSD stopped, no member gets root outside the role; check works.
set -uo pipefail
LDAP=${1:?give the LDAP server address}
LDAP_PW=${2:?give the rootdn password}
# shellcheck source=tests/live/lib.sh
. /tmp/selsudo-lib.sh

ldap_modify() {  # LDIF on stdin, as the rootdn
    ldapmodify -x -H "ldap://$LDAP" -D cn=admin,dc=lab -y /tmp/ldap-pw >/dev/null
}
member() {  # member add|delete account group: the change must reach LDAP, or the checks after it mean nothing
    printf 'dn: cn=%s,ou=groups,dc=lab\nchangetype: modify\n%s: memberUid\nmemberUid: %s\n' "$3" "$1" "$2" \
        | ldap_modify || { echo "ABORTED: ldapmodify failed"; result; exit 2; }
}
no_root_outside_role() {  # no_root_outside_role "description" account: sudo gives the role or nothing
    local got
    got=$(as_user "$2" 'sudo -n id -Z' 2>/dev/null | tr -d '\0' | cut -d: -f1-3)
    case $got in
        appadmin_u:appadmin_r:appadmin_t|"") echo "PASS  $1 (${got:-no sudo or no login})"; pass=$((pass + 1)) ;;
        *) echo "FAIL  $1: sudo gave $got"; fail=$((fail + 1)) ;;
    esac
}

echo "--- setup: SSSD against LDAP at $LDAP"
require_enforcing
set -e
sudo dnf -q -y install sssd-ldap openldap-clients >/dev/null
printf '%s' "$LDAP_PW" > /tmp/ldap-pw; chmod 600 /tmp/ldap-pw
sudo tee /etc/sssd/sssd.conf >/dev/null <<EOF
[sssd]
services = nss, pam
domains = lab

[domain/lab]
id_provider = ldap
auth_provider = none
access_provider = permit
ldap_uri = ldap://$LDAP
ldap_search_base = dc=lab
ldap_schema = rfc2307
# Test only: plain LDAP, identity lookups only (logins use SSH keys).
ldap_id_use_start_tls = false
ldap_auth_disable_tls_never_use_in_production = true
cache_credentials = false
EOF
sudo chmod 600 /etc/sssd/sssd.conf
sudo authselect select sssd --force >/dev/null
sudo systemctl enable --now sssd >/dev/null 2>&1
for _ in $(seq 30); do getent group myapp-admins >/dev/null && break; sleep 2; done
set +e
equals "myapp-admins comes from LDAP" yes "$(getent -s sss group myapp-admins >/dev/null && echo yes)"
equals "myapp-admins is not a local group" no "$(grep -q '^myapp-admins:' /etc/group && echo yes || echo no)"
equals "erin's primary group is myapp-logreaders (gidNumber)" myapp-logreaders "$(id -gn erin)"
set -e
myapp_files
ssh_login dave erin frank
echo "--- install in the order Puppet uses (modules in one semodule transaction here)"
install_selsudo selsudo_myapp
set +e

echo "--- check on a correct installation"
sudo python3 /tmp/selsudo-check.py; rc=$?
equals "check finds nothing wrong" 0 "$rc"

echo "--- login and sudo with LDAP groups"
equals "dave (LDAP secondary group) logs in as appadmin_u" "appadmin_u:selsudo_login_r:selsudo_login_t" \
    "$(ctx dave)"
equals "erin (LDAP primary group) logs in as applog_u" "applog_u:selsudo_login_r:selsudo_login_t" "$(ctx erin)"
equals "frank (no role group) stays unconfined" "unconfined_u:unconfined_r:unconfined_t" "$(ctx frank)"
equals "sudo switches dave to appadmin_r:appadmin_t" "appadmin_u:appadmin_r:appadmin_t" \
    "$(ctx dave 'sudo id -Z')"
if [ "$fail" -ne 0 ]; then
    echo "ABORTED: the roles cannot be reached, so the rest would mean nothing"
    sudo grep -E 'AVC|SELINUX_ERR' /var/log/audit/audit.log | tail -15
    result; exit 2
fi
check ok   "dave: modify /etc/myapp/app.conf"          dave 'sudo bash -c "echo x >> /etc/myapp/app.conf"'
check deny "dave: read /etc/shadow"                    dave 'sudo cat /etc/shadow'
check ok   "erin: read /var/log/myapp/app.log"         erin 'sudo cat /var/log/myapp/app.log'
check deny "erin: read /etc/myapp/app.conf"            erin 'sudo cat /etc/myapp/app.conf'
check deny "frank: no sudo rule"                       frank 'sudo -n true'

echo "--- membership changed in LDAP"
member add frank myapp-admins
echo "INFO  frank added in LDAP, next login without a cache flush: $(ctx frank)"
sudo sss_cache -E
equals "frank added: confined after the cache is flushed" "appadmin_u:selsudo_login_r:selsudo_login_t" \
    "$(ctx frank)"
check ok   "frank added: sudo reaches the role"        frank 'sudo cat /etc/myapp/app.conf'
member delete frank myapp-admins
echo "INFO  frank removed in LDAP, next login without a cache flush: $(ctx frank)"
echo "INFO  frank removed in LDAP, sudo without a cache flush: $(ctx frank 'sudo -n id -Z')"
sudo sss_cache -E
equals "frank removed: unconfined after the cache is flushed" "unconfined_u:unconfined_r:unconfined_t" \
    "$(ctx frank)"
check deny "frank removed: no sudo rule"               frank 'sudo -n true'

echo "--- LDAP unreachable (SSSD offline, expired cache)"
sudo ip route add blackhole "$LDAP/32"
sudo sss_cache -E
echo "INFO  dave with LDAP unreachable: $(ctx dave)"
equals "dave stays appadmin_u from the cache" "appadmin_u:selsudo_login_r:selsudo_login_t" "$(ctx dave)"
no_root_outside_role "dave: no root outside the role while offline" dave
sudo ip route del blackhole "$LDAP/32"

echo "--- SSSD stopped"
sudo systemctl stop sssd
echo "INFO  dave with SSSD stopped: $(ctx dave)"
no_root_outside_role "dave: no root outside the role with SSSD stopped" dave
sudo systemctl start sssd

result
