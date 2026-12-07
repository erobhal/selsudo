#!/bin/bash
# Manages the Compose demo (demo/compose.yaml) on local Docker or on SELSUDO_HOST (tools/lib.sh).
#
#   demo/compose.sh build     build both images (from the repository's current files)
#   demo/compose.sh up        create or update the containers
#   demo/compose.sh status    containers and published ports
#   demo/compose.sh logs [admin|vms]
#   demo/compose.sh down      remove the containers; volumes (LDAP, Puppet CA, VM disks) stay
#
# First tools/lab.sh build, and tools/lab.sh up + fetch el9 + fetch el10 for the base images.
# Settings: demo/.env (see demo/.env.example) and tools/local.env. DEMO_BIND defaults to SELSUDO_HOST's
# host, else 127.0.0.1. The compose file and build contexts are sent on stdin, so nothing is written to a
# remote host.
set -euo pipefail
# shellcheck source=tools/lib.sh
. "$(dirname "$0")/../tools/lib.sh"
# shellcheck source=/dev/null
[ -f "$repo/demo/.env" ] && . "$repo/demo/.env"
host=${SELSUDO_HOST#*@}
DEMO_BIND=${DEMO_BIND:-${host:-127.0.0.1}}
SETTINGS=(DEMO_BIND DEMO_PORT_SSH DEMO_PORT_EL9 DEMO_PORT_EL10 DEMO_PORT_WEB DEMO_SUBNET DEMO_ADMIN_IP
          DEMO_VMS_IP DEMO_ADMIN_MEMORY DEMO_VMS_MEMORY DEMO_VMS_CPUS DEMO_VM_MEMORY SELSUDO_WEB
          SELSUDO_WEB_LOGIN SELSUDO_VM_IMAGES)

compose() {
    local v vars=()
    for v in "${SETTINGS[@]}"; do
        if [ -n "${!v:-}" ]; then vars+=("$v=${!v}"); fi
    done
    # Your public key (never the private one) may log in as demoadmin.
    if [ -f "$SELSUDO_KEY.pub" ]; then
        vars+=("EXTRA_AUTHORIZED_KEY=$(tr -d "'\r\n" < "$SELSUDO_KEY.pub")")
    fi
    on_host env "${vars[@]}" docker compose -f - "$@" < "$repo/demo/compose.yaml"
}

case ${1:-} in
    build)
        cd "$repo"
        net=${DEMO_BUILD_NETWORK:-default}
        tar -c --exclude=__pycache__ src examples puppet demo/admin \
            | dock build --network "$net" --build-arg "BUILD_IMAGE=$SELSUDO_BUILD_IMAGE" \
                --build-arg "PUPPET_SELINUX_VERSION=$PUPPET_SELINUX_VERSION" \
                -t selsudo-web-admin:latest -f demo/admin/Dockerfile -
        tar -c -C demo/vms . \
            | dock build --network "$net" --build-arg "TESTVM_IMAGE=$SELSUDO_TESTVM_IMAGE" -t selsudo-web-vms:latest -
        ;;
    up) compose up -d --no-build; compose ps ;;
    status) compose ps -a ;;
    logs) compose logs --tail 60 ${2:+"$2"} ;;
    down) compose down ;;
    *) awk 'NR > 1 && !/^#/ {exit} NR > 1 {sub(/^# ?/, ""); print}' "$0" >&2; exit 1 ;;
esac
