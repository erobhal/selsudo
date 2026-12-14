# Shared settings and helpers for the scripts in tools/ and demo/. Sourced, not run.
#
# Docker runs locally by default. With SELSUDO_HOST (user@host) every docker command goes to that host over
# SSH instead, so a workstation without Docker can use a Docker server. Nothing is written to the host's
# file system: files are streamed to containers on stdin.
#
# Settings come from the environment or from the git-ignored file tools/local.env (see local.env.example).
# shellcheck shell=bash

# shellcheck disable=SC2034  # used by the scripts that source this file
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=/dev/null
[ -f "$repo/tools/local.env" ] && . "$repo/tools/local.env"

SELSUDO_HOST=${SELSUDO_HOST:-}                          # empty: local Docker
SELSUDO_KEY=${SELSUDO_KEY:-$HOME/.ssh/id_ed25519}       # SSH key for SELSUDO_HOST
SELSUDO_DOCKER=${SELSUDO_DOCKER:-docker}                # "sudo docker" if you are not in the docker group
SELSUDO_BUILD_IMAGE=${SELSUDO_BUILD_IMAGE:-selsudo-build}       # + -el9 / -el10 (build/Dockerfile)
SELSUDO_TESTVM_IMAGE=${SELSUDO_TESTVM_IMAGE:-selsudo-testvm}   # testvm/Dockerfile
SELSUDO_TESTVM=${SELSUDO_TESTVM:-selsudo-testvm}               # the running test VM container
SELSUDO_NETWORK=${SELSUDO_NETWORK:-selsudo-lab}                # its network; live-test servers join it
SELSUDO_VM_IMAGES=${SELSUDO_VM_IMAGES:-selsudo-vm-images}      # volume with the Rocky base images
SELSUDO_KEYS=${SELSUDO_KEYS:-selsudo-lab-keys}                 # volume with the test VMs' SSH key
# Versions the tests and the demo use, in one place. The images are pinned by digest: the ones the live
# tests last passed with.
PUPPET_SELINUX_VERSION=6.1.0
OPENVOX_SERVER_IMAGE=ghcr.io/openvoxproject/openvoxserver:8@sha256:411d8db52af5e64c0dad87f4973648b01439e01ea0714e27a2105b1fb9e3ace7
LDAP_TEST_IMAGE=alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
export SELSUDO_BUILD_IMAGE SELSUDO_TESTVM_IMAGE SELSUDO_TESTVM SELSUDO_NETWORK SELSUDO_VM_IMAGES SELSUDO_KEYS \
    PUPPET_SELINUX_VERSION OPENVOX_SERVER_IMAGE LDAP_TEST_IMAGE

# Runs a command on the Docker host: here, or on SELSUDO_HOST with every argument quoted, so arguments
# arrive as given (spaces, quotes and {{ }} included). stdin and stdout pass through. The remote account's
# shell must be bash: printf %q can quote in bash's own $'...' form.
on_host() {
    if [ -z "$SELSUDO_HOST" ]; then
        "$@"
    else
        ssh -i "$SELSUDO_KEY" -o BatchMode=yes -o IdentitiesOnly=yes "$SELSUDO_HOST" "$(printf '%q ' "$@")"
    fi
}

# The docker command, as words. Its last word is the docker program; the words before it (such as sudo) run it.
read -r -a docker_cmd <<< "$SELSUDO_DOCKER"

dock() { on_host "${docker_cmd[@]}" "$@"; }

# Runs docker with extra environment variables: dock_env VAR=value ... -- docker arguments. The variables are
# set just before the docker program, after sudo if there is one, because sudo removes the caller's environment.
dock_env() {
    local n=$((${#docker_cmd[@]} - 1)) vars=()
    while [ "$1" != -- ]; do vars+=("$1"); shift; done
    shift
    on_host "${docker_cmd[@]:0:n}" env "${vars[@]}" "${docker_cmd[n]}" "$@"
}
