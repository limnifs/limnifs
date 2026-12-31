#!/usr/bin/env bash
# Rebuild the limni release binary twice from clean target directories
# with the same SOURCE_DATE_EPOCH and compare SHA-256 digests (#661).
#
# Usage:
#   scripts/check-reproducible-release.sh [target-triple]
#
# Exit 0 when the two builds are byte-identical. Exit 1 otherwise,
# printing both digests (the difference to explain and record in the
# release attestation's --build-reproduced / --reproducibility-diff).
#
# Notes:
# - Two separate CARGO_TARGET_DIR trees are used so the second build is
#   a genuine rebuild, not a cargo no-op.
# - The immutable reproducible inputs in this repository are the `.lim`
#   images built with a pinned SOURCE_DATE_EPOCH (writer mtimes pinned,
#   metadata normalized; see limnifs-write/tests/reproducible_imaging.rs)
#   and the Rust binaries built with the same toolchain/target. Release
#   `.tar.gz`/`.zip` archives also embed packing mtimes and are not
#   expected to be byte-identical across independent packagings.
set -euo pipefail

target="${1:-}"
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH="$epoch"
# Remap the checkout path so build-script/embedding paths match across
# builders (same convention as reproducible Rust builds).
src_root="$(pwd)"
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${src_root}=/limnifs"
export CARGO_PROFILE_RELEASE_DEBUG=false

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

build() {
  local target_dir="$1"
  local dest="$2"
  local args=(build --release --locked --bin limni --features tar,sparse-index,xattr,mount-windows)
  if [ -n "$target" ]; then
    args+=(--target "$target")
  fi
  CARGO_TARGET_DIR="$target_dir" cargo "${args[@]}" >/dev/null
  local bin="$target_dir/release/limni"
  if [ -n "$target" ]; then
    bin="$target_dir/$target/release/limni"
  fi
  cp "$bin" "$dest"
}

build "$tmp/target-a" "$tmp/limni-a"
build "$tmp/target-b" "$tmp/limni-b"

digest() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

a="$(digest "$tmp/limni-a")"
b="$(digest "$tmp/limni-b")"
echo "build A: $a"
echo "build B: $b"
if [ "$a" = "$b" ]; then
  echo "reproducible: limni binary builds byte-identical (SOURCE_DATE_EPOCH=$epoch${target:+, target=$target})"
  exit 0
fi
echo "NOT reproducible: the two limni builds differ; explain the diff and record it" >&2
echo "with 'limni attest-release --build-reproduced false --reproducibility-diff <explanation>'" >&2
exit 1
