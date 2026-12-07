#!/bin/bash
# Fails unless the tag equals "v" + the version in the code. CI runs it on every tag push.
#
#   tools/check-tag.sh v0.1.0
#
# tests/test_version.py checks that pyproject.toml and src/selsudo/__init__.py agree, so one file is enough here.
set -euo pipefail
tag=${1:?give the tag, for example v0.1.0}
repo=$(cd "$(dirname "$0")/.." && pwd)
code=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$repo/src/selsudo/__init__.py")
if [ -z "$code" ] || [ "$tag" != "v$code" ]; then
    echo "::error::tag $tag does not match the code version '$code' (expected v$code)"
    exit 1
fi
echo "tag $tag matches the code version $code"
