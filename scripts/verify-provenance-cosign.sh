#!/usr/bin/env bash
# Independent-verifier check for #661: a Sigstore-format provenance
# bundle produced by `limni limn --sign-bundle` must verify with cosign
# (the independent Sigstore verifier) offline, key-based, and a tampered
# image must fail the same check.
#
# Usage:
#   scripts/verify-provenance-cosign.sh [limni-bin]
#
# Environment:
#   COSIGN   cosign binary (default: `cosign` on PATH; pinned in CI by
#            sigstore/cosign-installer)
#
# No network is needed: the bundle is key-based (no Fulcio certificate,
# no Rekor entry), so cosign is invoked with --insecure-ignore-tlog.
set -euo pipefail

limni="${1:-target/debug/limni}"
cosign="${COSIGN:-cosign}"

if [ ! -x "$limni" ]; then
  echo "verify-provenance-cosign: missing or non-executable limni binary: $limni" >&2
  exit 2
fi
if ! command -v "$cosign" >/dev/null 2>&1; then
  echo "verify-provenance-cosign: cosign not found: $cosign" >&2
  exit 2
fi

epoch="${SOURCE_DATE_EPOCH:-1700000000}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/src/sub" "$tmp/keys"
printf 'sigstore independent verification fixture\n' > "$tmp/src/hello.txt"
printf 'cosign checks the DSSE PAE signature, in-toto subject digest, predicate type\n' \
  > "$tmp/src/sub/notes.txt"

"$limni" sign-keygen --out-dir "$tmp/keys" >/dev/null

# Emit an image provenance bundle (default predicate) and a SLSA
# Provenance v1 bundle.
SOURCE_DATE_EPOCH="$epoch" "$limni" limn "$tmp/src" "$tmp/out.lim" \
  --sign-bundle "$tmp/keys/signing.pem" >/dev/null
SOURCE_DATE_EPOCH="$epoch" "$limni" limn "$tmp/src" "$tmp/slsa.lim" \
  --sign-bundle "$tmp/keys/signing.pem" --bundle-predicate slsa >/dev/null

verify_bundle() {
  # $1 bundle, $2 image blob, $3 predicateType URI
  "$cosign" verify-blob-attestation \
    --key "$tmp/keys/signing-pub.pem" \
    --bundle "$1" \
    --insecure-ignore-tlog \
    --type "$3" \
    "$2"
}

verify_bundle "$tmp/out.lim.sigstore.json" "$tmp/out.lim" \
  "https://limnifs.org/attestation/image-provenance/v1"
echo "cosign verified image provenance bundle OK"

verify_bundle "$tmp/slsa.lim.sigstore.json" "$tmp/slsa.lim" \
  "https://slsa.dev/provenance/v1"
echo "cosign verified SLSA Provenance v1 bundle OK"

# Negative control: the same bundle must not verify a tampered image
# (the statement's subject sha256 no longer matches the blob bytes).
cp "$tmp/out.lim" "$tmp/tampered.lim"
printf 'x' | dd of="$tmp/tampered.lim" bs=1 conv=notrunc 2>/dev/null
if "$cosign" verify-blob-attestation \
    --key "$tmp/keys/signing-pub.pem" \
    --bundle "$tmp/out.lim.sigstore.json" \
    --insecure-ignore-tlog \
    --type "https://limnifs.org/attestation/image-provenance/v1" \
    "$tmp/tampered.lim" >/dev/null 2>&1; then
  echo "cosign unexpectedly verified a tampered image" >&2
  exit 1
fi
echo "cosign rejected the tampered image OK"
