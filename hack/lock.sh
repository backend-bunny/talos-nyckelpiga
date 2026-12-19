#!/usr/bin/env bash
# Regenerate the Wolfi-only lock for both architectures without executing
# foreign binaries. Our static @local package has no runtime dependencies;
# build.sh's merge rejects any new dependencies absent from this lock.
# Usage: hack/lock.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source hack/lib.sh
ARCHS=(x86_64 aarch64)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

sed '/^[[:space:]]*- .*@local/d' apko.yaml > "$tmp/runtime.yaml"
apko lock "$tmp/runtime.yaml" --arch "$(apko_archs)" --output "$tmp/fresh.lock.json"
python3 hack/lockfile.py strip "$tmp/fresh.lock.json" apko.lock.json apko.yaml
echo "wrote apko.lock.json"
