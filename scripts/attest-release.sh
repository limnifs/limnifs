#!/usr/bin/env bash
# Emit a signed SLSA Provenance v1 attestation for LimniFS release
# artifacts (#661).
#
# Usage:
#   scripts/attest-release.sh <limni-bin> <dist-dir> <tag> <version> \
#                             <commit> <key.pem> <out-bundle>
#
# Environment:
#   SOURCE_DATE_EPOCH  build timestamp pin (default: HEAD commit time)
#   BUILDER_ID         builder id URI (default: release workflow URI)
#   INVOCATION_ID      build invocation id (optional)
#   SOURCE_URI         source URI (default: git+https://github.com/limnifs/limnifs)
#   BUILD_COMMAND      recipe command template (optional)
#   BUILD_REPRODUCED   "true" or "false" (optional)
#   REPRODUCIBILITY_DIFF  explanation when BUILD_REPRODUCED=false (optional)
set -euo pipefail

if [ "$#" -ne 7 ]; then
  echo "usage: $0 <limni-bin> <dist-dir> <tag> <version> <commit> <key.pem> <out-bundle>" >&2
  exit 2
fi

limni="$1"
dist="$2"
tag="$3"
version="$4"
commit="$5"
key="$6"
out="$7"

source_date_epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
builder_id="${BUILDER_ID:-https://github.com/limnifs/limnifs/.github/workflows/release.yml}"
source_uri="${SOURCE_URI:-git+https://github.com/limnifs/limnifs}"

args=(
  attest-release
  --dist "$dist"
  --sign-key "$key"
  --out "$out"
  --tag "$tag"
  --version "$version"
  --commit "$commit"
  --builder-id "$builder_id"
  --source-date-epoch "$source_date_epoch"
  --source-uri "$source_uri"
  --source-digest "gitCommit:${commit}"
)
if [ -n "${INVOCATION_ID:-}" ]; then
  args+=(--invocation-id "$INVOCATION_ID")
fi
if [ -n "${BUILD_COMMAND:-}" ]; then
  args+=(--command "$BUILD_COMMAND")
fi
if [ -n "${BUILD_REPRODUCED:-}" ]; then
  args+=(--build-reproduced "$BUILD_REPRODUCED")
fi
if [ -n "${REPRODUCIBILITY_DIFF:-}" ]; then
  args+=(--reproducibility-diff "$REPRODUCIBILITY_DIFF")
fi

exec "$limni" "${args[@]}"
