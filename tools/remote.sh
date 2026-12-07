#!/bin/bash
# Runs a command in a build container with the repository's current files: the code is streamed on stdin to
# a container that is removed afterwards, on local Docker or on SELSUDO_HOST (tools/lib.sh).
#
#   tools/remote.sh el9 "pytest -q"
#   OUT=out tools/remote.sh el9 "selsudo generate examples/myapp.yaml"   # copies out/ back afterwards
#
# The build images come from tools/lab.sh build (build/Dockerfile).
set -euo pipefail
# shellcheck source=tools/lib.sh
. "$(dirname "$0")/lib.sh"
target=${1:?give el9 or el10}
shift
cmd=${*:-pytest -q}

script="mkdir -p /workspace && tar -x -C /workspace && cd /workspace \
 && export PYTHONPATH=/workspace/src PATH=/workspace/tools/bin:\$PATH"
if [ -n "${OUT:-}" ]; then
    # Logs go to stderr, out/ as a tar stream on stdout.
    script="$script && { ($cmd) 1>&2; rc=\$?; tar -c $OUT 2>/dev/null; exit \$rc; }"
else
    script="$script && ($cmd)"
fi

tar -c -C "$repo" --exclude=.git --exclude=out --exclude=__pycache__ --exclude=.pytest_cache \
    --exclude=.venv --exclude=tools/local.env --exclude=demo/.env . \
  | dock run --rm -i --network none "$SELSUDO_BUILD_IMAGE-$target" bash -c "$script" \
  | if [ -n "${OUT:-}" ]; then tar -x -C "$repo"; else cat; fi
