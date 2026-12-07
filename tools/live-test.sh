#!/bin/bash
# Live test: generates and builds in the build container, starts a clean VM, runs the test, discards the VM.
#   tools/live-test.sh el9 examples/myapp.yaml tests/live/myapp.sh
#   tools/live-test.sh el9 examples/myapp.yaml tests/live/sssd.sh   # "# needs: ldap": throwaway LDAP too
#   PUPPETSERVER=1 tools/live-test.sh el9 examples/myapp.yaml tests/live/puppet.sh   # against an OpenVox server
#   FORCE=1 tools/live-test.sh el9 tests/live/forced.yaml tests/live/forced.sh   # generate --force
# Needs the test VM container and base images from tools/lab.sh. Settings: tools/lib.sh.
set -euo pipefail
# shellcheck source=tools/lib.sh
. "$(dirname "$0")/lib.sh"
target=${1:?give el9 or el10}
roles=${2:?give a role file}
test=${3:?give a test script}
ldap=selsudo-ldap-$target
ps=selsudo-puppet-$target
# The command is one string, interpreted only by the VM's shell (vm-ssh, testvm/bin).
vm() { dock exec -i "$SELSUDO_TESTVM" vm-ssh "$target" "$*"; }
ip_of() { dock inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }

cd "$repo"
rm -rf out
echo "--- build ($target)"
force=""
[ "${FORCE:-}" = 1 ] && force="--force"
OUT=out tools/remote.sh "$target" "selsudo generate $force $roles"
[ -d "out/$target/policy" ] || { echo "build failed: no out/$target/policy"; exit 1; }

# One trap, set before anything is created; it removes whatever was started.
started=()
cleanup() {
    local c
    for c in "${started[@]}"; do dock rm -f "$c" > /dev/null 2>&1 || true; done
    dock exec "$SELSUDO_TESTVM" vm-stop "$target" > /dev/null 2>&1 || true
}
trap cleanup EXIT

args=""
if grep -q '^# needs: ldap' "$test"; then
    # Throwaway LDAP server on the VMs' network (tests/live/ldap-server.sh), new password per run.
    pw=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
    dock rm -f "$ldap" > /dev/null 2>&1 || true
    started+=("$ldap")
    dock create --name "$ldap" --network "$SELSUDO_NETWORK" -e "LDAP_PW=$pw" "$LDAP_TEST_IMAGE" \
        sh /ldap-server.sh > /dev/null
    tar -c -C tests/live ldap-server.sh | dock cp - "$ldap:/"
    dock start "$ldap" > /dev/null
    ready=""
    for _ in $(seq 60); do
        dock logs "$ldap" 2>&1 | grep -q '^ldap ready' && { ready=1; break; }
        sleep 2
    done
    [ -n "$ready" ] || { echo "LDAP server not ready after 120 s"; exit 1; }
    ip=$(ip_of "$ldap")
    echo "--- LDAP at $ip"
    args="$ip $pw"
fi
if [ "${PUPPETSERVER:-}" = 1 ]; then
    # Throwaway OpenVox server on the VMs' network (environment cache off: the code arrives after the start):
    # the selsudo module, the generated output as
    # profile/files/selsudo/<target>, tests/live/puppet-site.pp as site.pp, and puppet-selinux.
    code=out/server-code/environments/production
    mkdir -p "$code/manifests" "$code/modules/profile/files/selsudo"
    cp tests/live/puppet-site.pp "$code/manifests/site.pp"
    cp -r puppet/selsudo "$code/modules/"
    cp -r "out/$target" "$code/modules/profile/files/selsudo/$target"
    dock rm -f "$ps" > /dev/null 2>&1 || true
    started+=("$ps")
    dock run -d --name "$ps" --network "$SELSUDO_NETWORK" --hostname puppet \
        -e CERTNAME=puppet -e DNS_ALT_NAMES=puppet -e AUTOSIGN=true -e USE_OPENVOXDB=false \
        -e OPENVOXSERVER_ENVIRONMENT_TIMEOUT=0 \
        "$OPENVOX_SERVER_IMAGE" > /dev/null
    ready=""
    for _ in $(seq 60); do
        status=$(dock exec "$ps" curl -sk https://localhost:8140/status/v1/simple 2>/dev/null || true)
        [ "$status" = running ] && { ready=1; break; }
        sleep 5
    done
    [ -n "$ready" ] || { echo "OpenVox server not ready after 300 s"; exit 1; }
    tar -c -C out/server-code . | dock cp - "$ps:/etc/puppetlabs/code/"
    dock exec -u root "$ps" chown -R puppet:puppet /etc/puppetlabs/code
    dock exec -u root "$ps" puppet module install --environment production --version "$PUPPET_SELINUX_VERSION" \
        puppet-selinux \
        > /dev/null
    ip=$(ip_of "$ps")
    echo "--- OpenVox server at $ip"
    args="$ip"
fi

dock exec "$SELSUDO_TESTVM" vm-start "$target"
tar -c -C "out/$target" . | vm "mkdir -p /tmp/selsudo-out && tar -x -C /tmp/selsudo-out"
vm "cat > /tmp/selsudo-check.py" < src/selsudo/check.py
vm "cat > /tmp/selsudo-lib.sh" < tests/live/lib.sh
vm "cat > /tmp/selsudo-site.pp" < tests/live/puppet-site.pp
tar -c -C puppet . | vm "mkdir -p /tmp/selsudo-puppet && tar -x -C /tmp/selsudo-puppet"
vm "PUPPET_SELINUX_VERSION=$PUPPET_SELINUX_VERSION bash -s -- $args" < "$test"
