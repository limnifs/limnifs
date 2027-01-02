#!/usr/bin/env python3
"""Standalone stdlib validator for LimniFS OCFL 1.1 / BagIt 1.0 exports (#693).

Usage:
    python3 scripts/validate-ocfl-bagit.py ocfl  <object_root>
    python3 scripts/validate-ocfl-bagit.py bagit <bag_root>

Validates structure, required files, inventory/manifest digests,
complete payload coverage, path safety, optional tag fixity, and
(OCFL) the BLAKE3 fixity log's shape. BLAKE3 digest values themselves
are verified by the Rust importer (Python stdlib has no BLAKE3).
Exits 0 on success and prints a summary; exits 1 with a message on the
first violation.
"""

import hashlib
import json
import os
import sys


def fail(message):
    print(f"INVALID: {message}", file=sys.stderr)
    sys.exit(1)


def safe_rel_path(path, what):
    if not path or path.startswith("/") or path.endswith("/") or "\\" in path:
        fail(f"{what}: unsafe path {path!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        fail(f"{what}: control character in path {path!r}")
    for segment in path.split("/"):
        if segment in ("", ".", ".."):
            fail(f"{what}: unsafe path {path!r}")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_ocfl(root):
    if not os.path.isdir(root):
        fail(f"not a directory: {root}")
    decl = os.path.join(root, "0=ocfl_object_1.1")
    if not os.path.isfile(decl):
        fail("missing 0=ocfl_object_1.1")
    with open(decl, "r", encoding="utf-8") as handle:
        if handle.read() != "ocfl_object_1.1\n":
            fail("0=ocfl_object_1.1 content must be 'ocfl_object_1.1\\n'")
    for name in sorted(os.listdir(root)):
        ok = (
            name in ("inventory.json", "logs", "extensions", "0=ocfl_object_1.1")
            or name.startswith("inventory.json.")
            or (name.startswith("v") and name[1:].isdigit() and len(name) > 1)
        )
        if not ok:
            fail(f"unexpected entry in object root: {name}")
    inv_path = os.path.join(root, "inventory.json")
    with open(inv_path, "rb") as handle:
        inv_bytes = handle.read()
    try:
        inv = json.loads(inv_bytes)
    except json.JSONDecodeError as error:
        fail(f"inventory.json: {error}")
    if not isinstance(inv, dict):
        fail("inventory.json must be a JSON object")
    allowed = {
        "id",
        "type",
        "digestAlgorithm",
        "head",
        "manifest",
        "versions",
        "contentDirectory",
        "fixity",
    }
    extra = set(inv) - allowed
    if extra:
        fail(f"unknown inventory keys: {sorted(extra)}")
    for key in ("id", "type", "digestAlgorithm", "head", "manifest", "versions"):
        if key not in inv:
            fail(f"inventory missing required key {key}")
    if inv["type"] != "https://ocfl.io/1.1/spec/#inventory":
        fail(f"wrong inventory type {inv['type']!r}")
    alg = inv["digestAlgorithm"]
    if alg not in ("sha256", "sha512"):
        fail(f"unsupported digestAlgorithm {alg!r}")
    head = inv["head"]
    if not (head.startswith("v") and head[1:].isdigit()):
        fail(f"invalid head {head!r}")
    inv_hash = hashlib.sha256(inv_bytes).hexdigest() if alg == "sha256" else hashlib.sha512(inv_bytes).hexdigest()
    sidecar = os.path.join(root, f"inventory.json.{alg}")
    if not os.path.isfile(sidecar):
        fail(f"missing {sidecar}")
    with open(sidecar, "r", encoding="utf-8") as handle:
        parts = handle.read().split()
    if len(parts) != 2 or parts[1] != "inventory.json":
        fail("inventory sidecar must be '<digest>  inventory.json'")
    if parts[0].lower() != inv_hash:
        fail("root inventory digest sidecar mismatch")
    version_dir = os.path.join(root, head)
    if not os.path.isdir(version_dir):
        fail(f"missing head version directory {head}")
    v_inv = os.path.join(version_dir, "inventory.json")
    if not os.path.isfile(v_inv) or open(v_inv, "rb").read() != inv_bytes:
        fail("version inventory.json must equal root inventory.json")
    v_sidecar = os.path.join(version_dir, f"inventory.json.{alg}")
    if not os.path.isfile(v_sidecar):
        fail("missing version inventory digest sidecar")
    with open(v_sidecar, "r", encoding="utf-8") as handle:
        parts = handle.read().split()
    if len(parts) != 2 or parts[1] != "inventory.json" or parts[0].lower() != inv_hash:
        fail("version inventory digest sidecar mismatch")
    manifest = inv["manifest"]
    if not isinstance(manifest, dict):
        fail("manifest must be an object")
    content_paths = set()
    for digest, paths in manifest.items():
        if not isinstance(digest, str) or not all(c in "0123456789abcdefABCDEF" for c in digest):
            fail(f"manifest digest is not hex: {digest!r}")
        if len(digest) != (64 if alg == "sha256" else 128):
            fail(f"manifest digest length mismatch: {digest!r}")
        if not isinstance(paths, list) or not paths:
            fail(f"manifest entry {digest} must be a non-empty array")
        for path in paths:
            safe_rel_path(path, "manifest")
            disk = os.path.join(root, path)
            if not os.path.isfile(disk):
                fail(f"manifest content path missing: {path}")
            actual = sha256_file(disk) if alg == "sha256" else hashlib.sha512(open(disk, "rb").read()).hexdigest()
            if actual.lower() != digest.lower():
                fail(f"manifest digest mismatch for {path}")
            content_paths.add(path)
    versions = inv["versions"]
    if head not in versions or not isinstance(versions[head], dict):
        fail("versions lacks head entry")
    head_version = versions[head]
    if not isinstance(head_version.get("created"), str) or "T" not in head_version["created"]:
        fail("head version lacks RFC 3339 created")
    state = head_version.get("state")
    if not isinstance(state, dict):
        fail("head version lacks state")
    logical_paths = []
    for digest, logical in state.items():
        if digest.lower() not in {k.lower() for k in manifest}:
            fail(f"state digest {digest} not in manifest")
        if not isinstance(logical, list) or not logical:
            fail(f"state entry {digest} must be non-empty array")
        for path in logical:
            safe_rel_path(path, "state")
            logical_paths.append(path)
    if len(logical_paths) != len(set(logical_paths)):
        fail("duplicate logical path in state")
    logical_paths.sort()
    for a, b in zip(logical_paths, logical_paths[1:]):
        if b.startswith(a + "/"):
            fail(f"conflicting logical paths {a!r} and {b!r}")
    blog = os.path.join(root, "logs", "limnifs-blake3.txt")
    if os.path.isfile(blog):
        logged = set()
        with open(blog, "r", encoding="utf-8") as handle:
            for line in handle.read().splitlines():
                if "  " not in line:
                    fail("malformed limnifs-blake3.txt line")
                digest, path = line.split("  ", 1)
                if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                    fail(f"invalid BLAKE3 digest in log: {digest!r}")
                if path not in state_logical(state):
                    fail(f"BLAKE3 log names unknown path {path!r}")
                if path in logged:
                    fail(f"duplicate BLAKE3 log entry {path!r}")
                logged.add(path)
        if logged != set(logical_paths):
            fail("BLAKE3 log does not cover the head state")
    print(
        f"OCFL OK: id={inv['id']} head={head} files={len(logical_paths)} "
        f"digests={len(manifest)} logic={alg}"
    )


def state_logical(state):
    return {path for paths in state.values() for path in paths}


def bagit_unescape(path):
    out = bytearray()
    i = 0
    raw = path.encode("utf-8")
    while i < len(raw):
        if raw[i] == 0x25:
            try:
                out.append(int(raw[i + 1 : i + 3].decode("ascii"), 16))
            except ValueError:
                fail(f"invalid percent escape in {path!r}")
            i += 3
        else:
            out.append(raw[i])
            i += 1
    return out.decode("utf-8")


def parse_manifest(text, what):
    entries = []
    seen = set()
    for line in text.splitlines():
        if not line:
            continue
        if line[0].isspace():
            fail(f"{what}: malformed line {line!r}")
        parts = line.split(None, 1)
        if len(parts) != 2:
            fail(f"{what}: malformed line {line!r}")
        digest, path = parts[0], parts[1].lstrip()
        if len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
            fail(f"{what}: invalid sha256 digest {digest!r}")
        if path in seen:
            fail(f"{what}: duplicate path {path!r}")
        seen.add(path)
        entries.append((digest.lower(), path))
    return entries


def validate_bagit(root):
    if not os.path.isdir(root):
        fail(f"not a directory: {root}")
    bagit = os.path.join(root, "bagit.txt")
    if not os.path.isfile(bagit):
        fail("missing bagit.txt")
    with open(bagit, "r", encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    fields = {}
    for line in lines:
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    if fields.get("BagIt-Version") != "1.0":
        fail("BagIt-Version must be 1.0")
    if fields.get("Tag-File-Character-Encoding", "").lower() != "utf-8":
        fail("Tag-File-Character-Encoding must be UTF-8")
    manifest_path = os.path.join(root, "manifest-sha256.txt")
    if not os.path.isfile(manifest_path):
        fail("missing manifest-sha256.txt")
    with open(manifest_path, "r", encoding="utf-8") as handle:
        entries = parse_manifest(handle.read(), "manifest-sha256.txt")
    listed = set()
    total = 0
    data_root = os.path.join(root, "data")
    if not os.path.isdir(data_root):
        fail("missing data/ directory")
    for digest, raw in entries:
        if not raw.startswith("data/"):
            fail(f"manifest path must start with data/: {raw!r}")
        rel = bagit_unescape(raw[len("data/") :])
        safe_rel_path(rel, "manifest")
        if rel in listed:
            fail(f"duplicate payload path {rel!r}")
        listed.add(rel)
        disk = os.path.join(data_root, rel)
        if not os.path.isfile(disk) or os.path.islink(disk):
            fail(f"payload file missing: {rel}")
        total += os.path.getsize(disk)
        if sha256_file(disk) != digest:
            fail(f"payload digest mismatch for {rel}")
    actual_files = set()
    for dirpath, dirnames, filenames in os.walk(data_root):
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, data_root).replace(os.sep, "/")
            actual_files.add(rel)
    if actual_files != listed:
        fail(f"payload/manifest mismatch: extra={sorted(actual_files - listed)} missing={sorted(listed - actual_files)}")
    tag_manifest = os.path.join(root, "tagmanifest-sha256.txt")
    if os.path.isfile(tag_manifest):
        with open(tag_manifest, "r", encoding="utf-8") as handle:
            tags = parse_manifest(handle.read(), "tagmanifest-sha256.txt")
        for digest, path in tags:
            if path.startswith("data/"):
                fail(f"tagmanifest lists payload path {path!r}")
            safe_rel_path(path, "tagmanifest")
            disk = os.path.join(root, path)
            if not os.path.isfile(disk):
                fail(f"tagmanifest file missing: {path}")
            if sha256_file(disk) != digest:
                fail(f"tag digest mismatch for {path}")
    info_path = os.path.join(root, "bag-info.txt")
    if os.path.isfile(info_path):
        with open(info_path, "r", encoding="utf-8") as handle:
            info = {}
            for line in handle.read().splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    info[key.strip()] = value.strip()
        if "Payload-Oxum" in info:
            expected = f"{total}.{len(listed)}"
            if info["Payload-Oxum"] != expected:
                fail(f"Payload-Oxum mismatch: declared {info['Payload-Oxum']}, computed {expected}")
    print(f"BagIt OK: files={len(listed)} bytes={total}")


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("ocfl", "bagit"):
        print("usage: validate-ocfl-bagit.py <ocfl|bagit> <dir>", file=sys.stderr)
        sys.exit(2)
    if sys.argv[1] == "ocfl":
        validate_ocfl(sys.argv[2])
    else:
        validate_bagit(sys.argv[2])


if __name__ == "__main__":
    main()
