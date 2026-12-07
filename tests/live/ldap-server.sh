#!/bin/sh
# Throwaway OpenLDAP for tests/live/sssd.sh, run by tools/live-test.sh in an alpine container on the
# test VMs' network (SELSUDO_NETWORK). Accounts and groups exist only here, never in the VM's /etc/passwd or /etc/group.
# LDAP_PW (the rootdn password) comes from the environment and is generated per run.
set -eu
: "${LDAP_PW:?}"
apk add -q openldap openldap-back-mdb >/dev/null
mkdir -p /run/openldap /var/lib/openldap/openldap-data
cat > /etc/openldap/slapd.conf <<CONF
include /etc/openldap/schema/core.schema
include /etc/openldap/schema/cosine.schema
include /etc/openldap/schema/inetorgperson.schema
include /etc/openldap/schema/nis.schema
pidfile /run/openldap/slapd.pid
modulepath /usr/lib/openldap
moduleload back_mdb.so
access to * by * read
database mdb
maxsize 10485760
suffix "dc=lab"
rootdn "cn=admin,dc=lab"
rootpw $LDAP_PW
directory /var/lib/openldap/openldap-data
CONF
person() {  # person uid uidNumber gidNumber
    printf 'dn: uid=%s,ou=people,dc=lab\nobjectClass: account\nobjectClass: posixAccount\n' "$1"
    printf 'uid: %s\ncn: %s\nuidNumber: %s\ngidNumber: %s\n' "$1" "$1" "$2" "$3"
    printf 'homeDirectory: /home/%s\nloginShell: /bin/bash\n\n' "$1"
}
group() {  # group cn gidNumber [memberUid...]
    printf 'dn: cn=%s,ou=groups,dc=lab\nobjectClass: posixGroup\ncn: %s\ngidNumber: %s\n' "$1" "$1" "$2"
    shift 2
    for m in "$@"; do printf 'memberUid: %s\n' "$m"; done
    printf '\n'
}
{
    printf 'dn: dc=lab\nobjectClass: dcObject\nobjectClass: organization\ndc: lab\no: lab\n\n'
    printf 'dn: ou=people,dc=lab\nobjectClass: organizationalUnit\nou: people\n\n'
    printf 'dn: ou=groups,dc=lab\nobjectClass: organizationalUnit\nou: groups\n\n'
    person dave 20001 20001         # secondary member of myapp-admins
    person erin 20002 20102         # primary group myapp-logreaders (gidNumber only, no memberUid)
    person frank 20003 20003        # no role group until the test adds him
    group dave 20001
    group frank 20003
    group myapp-admins 20101 dave
    group myapp-logreaders 20102
} > /tmp/data.ldif
slapadd -q -f /etc/openldap/slapd.conf -l /tmp/data.ldif
echo "ldap ready"
exec slapd -f /etc/openldap/slapd.conf -h ldap:/// -d 256
