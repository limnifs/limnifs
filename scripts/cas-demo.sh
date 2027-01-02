#!/usr/bin/env bash
# Local demonstration of the content-addressed build cache endpoint
# (`limni serve --cas`, #695): two simulated CI jobs sharing one cache.
#
# Usage:
#   scripts/cas-demo.sh [limni-bin] [image.lim]
#
# With no image argument a tiny image is built from a temporary tree.
# The script starts `limni serve <image> --cas <dir>` on a loopback
# ephemeral port, drives job 1 (miss -> upload -> verify), job 2 (hit
# -> duplicate upload deduplicated) and the rejection cases (wrong
# digest, malformed path, missing bearer token, oversized upload,
# WebDAV PUT still refused), and exits non-zero if any check fails.
set -euo pipefail

limni="${1:-target/debug/limni}"
image_arg="${2:-}"
if [ ! -x "$limni" ]; then
  echo "cas-demo: missing or non-executable limni binary: $limni (run: cargo build -p limni)" >&2
  exit 2
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "cas-demo: curl is required" >&2
  exit 2
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256_hex() { sha256sum "$1" | awk '{print $1}'; }
else
  sha256_hex() { shasum -a 256 "$1" | awk '{print $1}'; }
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/cas-demo.XXXXXX")"
server_pid=""
cleanup() {
  if [ -n "$server_pid" ] && kill -0 "$server_pid" 2>/dev/null; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

if [ -z "$image_arg" ]; then
  mkdir -p "$work/src"
  printf 'hello from the limnifs cas demo\n' > "$work/src/hello.txt"
  "$limni" limn "$work/src" "$work/image.lim" >/dev/null
  image="$work/image.lim"
else
  image="$image_arg"
fi

token="demo-secret-token"
cas_dir="$work/cas-store"
log="$work/server.log"
"$limni" serve "$image" --bind 127.0.0.1:0 \
  --cas "$cas_dir" --cas-max-mb 1 --cas-quota-mb 4 --cas-token "$token" \
  >"$log" 2>&1 &
server_pid=$!

# Wait for the server to print its loopback URL.
url=""
for _ in $(seq 1 100); do
  url=$(sed -n 's|.*http://\([0-9.]*:[0-9]*\)/cas/.*|\1|p' "$log" | head -n 1 || true)
  if [ -n "$url" ]; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    echo "cas-demo: server exited early:" >&2
    cat "$log" >&2
    exit 1
  fi
  sleep 0.1
done
if [ -z "$url" ]; then
  echo "cas-demo: server did not print a URL:" >&2
  cat "$log" >&2
  exit 1
fi
base="http://$url"
auth="Authorization: Bearer $token"
echo "cas-demo: serving $image at $base (CAS dir $cas_dir)"

pass=0
fail=0
check() {
  # check <label> <actual> <expected>
  if [ "$2" = "$3" ]; then
    echo "  PASS  $1"
    pass=$((pass + 1))
  else
    echo "  FAIL  $1: expected [$3], got [$2]"
    fail=$((fail + 1))
  fi
}

# ---------------------------------------------------------------- job 1
artifact="$work/artifact.tar"
printf 'job-1 build output\n' > "$artifact"
i=1
while [ "$i" -le 2000 ]; do
  printf 'compiled unit %s ok\n' "$i" >> "$artifact"
  i=$((i + 1))
done
digest="$(sha256_hex "$artifact")"
target="$base/cas/sha256/$digest"

echo "Job 1 — cache miss, upload, verify:"
code=$(curl -sS -o "$work/get-miss" -w '%{http_code}' -H "$auth" "$target")
check "GET before PUT is a miss (404)" "$code" "404"

code=$(curl -sS -D "$work/put1.headers" -o /dev/null -w '%{http_code}' \
  -X PUT -H "$auth" --data-binary @"$artifact" "$target")
check "PUT stores the artifact (201)" "$code" "201"
if command grep -qi '^X-Cas-Dedup: stored' "$work/put1.headers"; then
  check "PUT reports X-Cas-Dedup: stored" "stored" "stored"
else
  check "PUT reports X-Cas-Dedup: stored" "missing" "stored"
fi

code=$(curl -sS -I -o "$work/head.headers" -w '%{http_code}' -H "$auth" "$target")
check "HEAD hits (200)" "$code" "200"
command grep -qi "^Content-Length: $(wc -c < "$artifact" | tr -d ' ')" "$work/head.headers" \
  && check "HEAD reports the entry size" "ok" "ok" \
  || check "HEAD reports the entry size" "wrong" "ok"

code=$(curl -sS -o "$work/get1" -w '%{http_code}' -H "$auth" "$target")
check "GET hits (200)" "$code" "200"
if cmp -s "$artifact" "$work/get1"; then
  check "job 1 download is byte-exact" "same" "same"
else
  check "job 1 download is byte-exact" "different" "same"
fi

code=$(curl -sS -o "$work/range" -w '%{http_code}' \
  -H "$auth" -H 'Range: bytes=0-5' "$target")
check "range GET is 206" "$code" "206"
check "range GET returns the requested 6 bytes" "$(wc -c < "$work/range" | tr -d ' ')" "6"

# ---------------------------------------------------------------- job 2
echo "Job 2 — cache hit and duplicate-PUT dedup:"
code=$(curl -sS -o "$work/get2" -w '%{http_code}' -H "$auth" "$target")
check "GET is a cache hit (200)" "$code" "200"
if cmp -s "$artifact" "$work/get2"; then
  check "job 2 download is byte-exact" "same" "same"
else
  check "job 2 download is byte-exact" "different" "same"
fi

code=$(curl -sS -D "$work/put2.headers" -o /dev/null -w '%{http_code}' \
  -X PUT -H "$auth" --data-binary @"$artifact" "$target")
check "duplicate PUT is deduplicated (200)" "$code" "200"
if command grep -qi '^X-Cas-Dedup: hit' "$work/put2.headers"; then
  check "duplicate PUT reports X-Cas-Dedup: hit" "hit" "hit"
else
  check "duplicate PUT reports X-Cas-Dedup: hit" "missing" "hit"
fi
entries=$(find "$cas_dir/sha256" -type f | wc -l | tr -d ' ')
check "one stored entry after two PUTs" "$entries" "1"

# ---------------------------------------------------------- rejections
echo "Rejections:"
wrong_target="$base/cas/sha256/0000000000000000000000000000000000000000000000000000000000000000"
code=$(curl -sS -o "$work/wrong" -w '%{http_code}' \
  -X PUT -H "$auth" --data-binary @"$artifact" "$wrong_target")
check "wrong digest is rejected (400)" "$code" "400"

code=$(curl -sS -o /dev/null -w '%{http_code}' -H "$auth" "$base/cas/md5/$digest")
check "malformed algorithm is rejected (400)" "$code" "400"

code=$(curl -sS -o /dev/null -w '%{http_code}' "$target")
check "missing bearer token is rejected (401)" "$code" "401"

big="$work/too-big.bin"
dd if=/dev/zero of="$big" bs=1048576 count=1 2>/dev/null
printf 'x' >> "$big"
big_digest="$(sha256_hex "$big")"
code=$(curl -sS -o "$work/too-big.out" -w '%{http_code}' \
  -X PUT -H "$auth" --data-binary @"$big" "$base/cas/sha256/$big_digest")
check "oversized upload is rejected (413)" "$code" "413"

code=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT --data-binary 'nope' \
  "$base/hello.txt")
check "WebDAV PUT is still refused (405)" "$code" "405"

echo "cas-demo: $pass passed, $fail failed"
if [ "$fail" -ne 0 ]; then
  exit 1
fi
