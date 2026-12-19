#!/usr/bin/env bash
# Build the image exactly as CI does:
#   ephemeral melange key -> melange build + test -> apko build from the lock.
# Outputs out/{image.tar,build.lock.json,sbom-*.spdx.json,notices.{json,md}}.
# Usage: IMAGE_ARCHS=$(uname -m) hack/build.sh
#        hack/build.sh --from-packages (assemble tested native CI packages)
set -euo pipefail
cd "$(dirname "$0")/.."
source hack/lib.sh
if [[ $# -gt 1 || ( $# == 1 && $1 != --from-packages ) ]]; then
  echo "usage: hack/build.sh [--from-packages]" >&2
  exit 1
fi
if [[ $# == 0 && -z ${IMAGE_ARCHS:-} ]]; then
  ARCHS=("$(uname -m)")
fi

hack/check-version.sh
if [[ ! -f apko.lock.json ]]; then
  echo "error: apko.lock.json is missing; run: task lock" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rm -rf out && mkdir -p out

if [[ $# == 0 ]]; then
  echo "::group::melange build + test"
  pub=melange-${ARCHS[0]}.rsa.pub
  build_package "$tmp" "$tmp/$pub"
  cp "$tmp/$pub" "packages/$pub"
  echo "::endgroup::"
fi
package_keyring

echo "::group::resolve + check lock"
fresh_lock "$tmp/fresh.lock.json"
python3 hack/lockfile.py merge apko.lock.json "$tmp/fresh.lock.json" apko.yaml out/build.lock.json
echo "::endgroup::"

echo "::group::apko build"
mapfile -t annotations < <(version_annotation)
apko build apko.yaml "$IMAGE:build" out/image.tar \
  --arch "$(apko_archs)" --lockfile out/build.lock.json \
  "${PACKAGE_KEYRING[@]}" "${annotations[@]}" \
  --sbom-path out
echo "::endgroup::"

echo "::group::license notices"
# Licenses and notice files of every Rust crate in the binary.
targets=()
for arch in "${ARCHS[@]}"; do
  targets+=("$arch-unknown-linux-musl")
done
python3 hack/notices.py out/notices.json out/notices.md "${targets[@]}"
echo "::endgroup::"

echo "built out/image.tar"
