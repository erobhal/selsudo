#!/bin/bash
# Sets up the build images and the test VM container that tools/remote.sh, tools/live-test.sh and the demo
# use, on local Docker or on SELSUDO_HOST (tools/lib.sh). Nothing here is needed to use selsudo itself.
#
#   tools/lab.sh build          build images selsudo-build-el9/-el10 and selsudo-testvm
#   tools/lab.sh up             network, volumes and the test VM container (needs /dev/kvm on the host)
#   tools/lab.sh fetch el9|el10 download a Rocky base image into the images volume, checksum verified
#   tools/lab.sh status         the container and the base images
#   tools/lab.sh down           remove the container; network and volumes stay
#
# Names and sizes: SELSUDO_* in tools/lib.sh, plus TESTVM_MEMORY (default 8g) and TESTVM_CPUS (default 4).
set -euo pipefail
# shellcheck source=tools/lib.sh
. "$(dirname "$0")/lib.sh"

case ${1:-} in
build)
    for el in 9 10; do
        dock build --build-arg "EL=$el" -t "$SELSUDO_BUILD_IMAGE-el$el" - < "$repo/build/Dockerfile"
    done
    tar -c -C "$repo/testvm" . | dock build -t "$SELSUDO_TESTVM_IMAGE" -
    ;;
up)
    dock network inspect "$SELSUDO_NETWORK" > /dev/null 2>&1 || dock network create "$SELSUDO_NETWORK" > /dev/null
    dock volume create "$SELSUDO_VM_IMAGES" > /dev/null
    dock volume create "$SELSUDO_KEYS" > /dev/null
    dock rm -f "$SELSUDO_TESTVM" > /dev/null 2>&1 || true
    dock run -d --name "$SELSUDO_TESTVM" --hostname "$SELSUDO_TESTVM" --restart unless-stopped \
        --network "$SELSUDO_NETWORK" --device /dev/kvm \
        --memory "${TESTVM_MEMORY:-8g}" --cpus "${TESTVM_CPUS:-4}" \
        -v "$SELSUDO_VM_IMAGES:/images" -v "$SELSUDO_KEYS:/keys" "$SELSUDO_TESTVM_IMAGE" > /dev/null
    echo "$SELSUDO_TESTVM is running. Base images: tools/lab.sh fetch el9 (and el10)"
    ;;
fetch)
    dock exec "$SELSUDO_TESTVM" fetch-image "${2:?give el9 or el10}"
    ;;
status)
    dock ps -a --filter "name=^$SELSUDO_TESTVM\$" --format '{{.Names}}  {{.Status}}'
    dock exec "$SELSUDO_TESTVM" sh -c 'ls -l /images/*.qcow2 2>/dev/null || echo "no base images yet"'
    ;;
down)
    dock rm -f "$SELSUDO_TESTVM" > /dev/null && echo "$SELSUDO_TESTVM removed"
    ;;
*)
    awk 'NR > 1 && !/^#/ {exit} NR > 1 {sub(/^# ?/, ""); print}' "$0" >&2
    exit 1
    ;;
esac
