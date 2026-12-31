#!/usr/bin/env bash
# Build liblimnifs and compile + run the C ABI smoke test.
#
# Usage: limnifs-capi/tests/c/run.sh [debug|release]
# Requires: cargo (with the workspace lockfile) and a C compiler (CC).
set -euo pipefail

profile="${1:-debug}"
case "$profile" in
  debug) cargo_profile_args=() ;;
  release) cargo_profile_args=(--release) ;;
  *) echo "usage: $0 [debug|release]" >&2; exit 2 ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$root"

cargo build --locked -p limnifs-capi "${cargo_profile_args[@]}"

libdir="$root/target/$profile"
out="$root/target/c-smoke"
mkdir -p "$out"

cc="${CC:-cc}"
"$cc" -std=c11 -Wall -Wextra -Werror \
  -I "$root/limnifs-capi/include" \
  "$root/limnifs-capi/tests/c/smoke.c" \
  -L "$libdir" -llimnifs \
  -Wl,-rpath,"$libdir" \
  -o "$out/smoke"

work="$(mktemp -d "${TMPDIR:-/tmp}/limnifs-c-smoke.XXXXXX")"
trap 'rm -rf "$work"' EXIT

"$out/smoke" "$work"
