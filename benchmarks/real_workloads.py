#!/usr/bin/env python3
"""Real-workload benchmark data recipe + runner (limnifs#466).

Builds the real, pinned input corpora for the layered/versioned workloads
and drives `limnifs-bench realworkloads`:

  1. OCI image layers  — three successive versions of the public
     `python:3.12.x-slim-bookworm` linux/amd64 image pulled from Docker Hub
     (registry-1.docker.io).  Each version's rootfs is the ordered, whiteout-
     aware extraction of its layer blobs.  Layer blob digests/sizes from the
     pinned platform manifests are recorded for the published-blob baseline.
  2. Package mirror    — 30 real crates.io crates unpacked from their
     `.crate` archives into three successive snapshots: v0 (older versions),
     v1 (19 crates bumped to real newer releases), v2 (10 more bumped).
     Every input file is pinned by sha256.
  3. ML model distribution — four real serializations of OpenAI
     Whisper-tiny from `openai/whisper-tiny`: `model.safetensors`,
     `pytorch_model.bin`, `tf_model.h5`, `flax_model.msgpack`.

Usage:
  python3 benchmarks/real_workloads.py prepare   # download + lay out data
  python3 benchmarks/real_workloads.py run       # prepare + measure + verify
  python3 benchmarks/real_workloads.py verify    # limni verify --deep on standalone images

All state lives under --root (default: <repo>/.scratch/real-workloads):
  blobs/   content-addressed raw downloads (verified sha256)
  data/    prepared version trees + workloads.json
  work/    generated images, vaults, tarballs (from limnifs-bench)
  out/     real-workloads.json / .md + verify.txt
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_ROOT = REPO / ".scratch" / "real-workloads"

# ---------------------------------------------------------------------------
# Pinned inputs
# ---------------------------------------------------------------------------

# Docker Hub `library/python` linux/amd64 platform manifests (pinned digests).
OCI_TAGS = [
    ("3.12.0-slim-bookworm", "sha256:8e216a21d8df597118b46f3fff477ed1c5c11be81531b6da87790a17851b7f1c"),
    ("3.12.1-slim-bookworm", "sha256:edae18c4b26f1280db85083882a31a55abaa577c12a3b2f15bfd72b9b88c2476"),
    ("3.12.2-slim-bookworm", "sha256:ac212230555ffb7ec17c214fb4cf036ced11b30b5b460994376b0725c7f6c151"),
]

# Whisper-tiny serialization variants (openai/whisper-tiny).
MODEL_BASE_URL = "https://huggingface.co/openai/whisper-tiny/resolve/main/"
LOCAL_WHISPER_SAFETENSORS = (
    Path("/Users/mulgogi/src/limnifs/limnifs/.scratch/bench-datasets/whisper-tiny/model.safetensors")
)
MODEL_VARIANTS = [
    ("whisper-tiny model.safetensors", "model.safetensors", 151061672,
     "7ebd0e69e78190ffe1438491fa05cc1f5c1aa3a4c4db3bc1723adbb551ea2395"),
    ("whisper-tiny pytorch_model.bin", "pytorch_model.bin", 151095027,
     "9607f98a2b22d9e229ae43c52ecea79dcede9e0c5cfae67e8da6eda86d8aac1d"),
    ("whisper-tiny tf_model.h5", "tf_model.h5", 151253960,
     "4144af98f9f31730fd565591248e046f56a6adbe1461d7306339769e09ec8ed0"),
    ("whisper-tiny flax_model.msgpack", "flax_model.msgpack", 151048591,
     "a695f537d9f018eb43a9eb05bc22f4524351061bbf2890b2c01ac9b51b43ff4e"),
]

# Package-mirror snapshots: crate -> (size, sha256) for every pinned version.
CRATE_SHA = {
    ("aho-corasick", "1.1.4"): (184015, "ddd31a130427c27518df266943a5308ed92d4b226cc639f5a8f1002816174301"),
    ("aho-corasick", "1.1.5"): (184315, "c982642fa9e8606056828ee9a8505737230110bb1099153c79efe865c59d12ba"),
    ("base64", "0.22.1"): (81597, "72b3254f16251a8381aa12e40e3c4d2f0199f8c6508fbecb9d91f575e0fbb8c6"),
    ("base64", "0.23.1"): (93605, "ac07cdecf99051d9a5238b80f35af32cdeba5b336e55d957b318b50137e18da5"),
    ("bitflags", "2.13.1"): (51395, "b588b76d00fde79687d7646a9b5bdf3cc0f655e0bbd080335a95d7e96f3587da"),
    ("bitflags", "2.13.2"): (51678, "3ded4057c258ba199e2d26386d3af3780957ecaee6c4ef4041c6b4b8b97c0b06"),
    ("bytes", "1.12.1"): (75667, "fc652a48c352aef3ea3aed32080501cf3ef6ed5da78602a020c991775b0aff04"),
    ("bytes", "1.12.2"): (79024, "776dfebd015e2d8732c684a2c71003674ccb49457b539b9e82151ba38e96dd7c"),
    ("cc", "1.14.0"): (158947, "e2c83b047f9bcb5587644e37662f4d130495e397921920a78a9f7508bb9f9fc9"),
    ("cc", "1.15.0"): (160586, "6bcc41d6ea6a5a81790848dd0b869637a838ca83a3947105d9d9e415cb25f915"),
    ("clap_builder", "4.6.5"): (171746, "94a65403d1a1bd28f7dc68eb8506e8874808ee5eecb59298de588e2e1407a078"),
    ("clap_builder", "4.6.7"): (171709, "ec0797fb7aeb1406c84efac526901f7ec3ead2124f946b494e72879d4b54704d"),
    ("flate2", "1.1.10"): (80244, "6e634e2e0ebac1ee034020da1ca582e17ffe4e0f5e985823721e168928136dcb"),
    ("flate2", "1.1.11"): (89270, "626d4928326b646e70f65ed36fc7cf9f206bdb68a0019ee7c6b4709da4e084c4"),
    ("getrandom", "0.4.3"): (52437, "300e883d756b2e4ec94e02791f39b04b522276138852cfc41d9fb7e904106099"),
    ("getrandom", "0.4.4"): (50582, "5f75376cdd048a779756122d303fbc591883b726d51683b0d6f681990d188f3f"),
    ("hashbrown", "0.17.1"): (155512, "ed5909b6e89a2db4456e54cd5f673791d7eca6732202bbf2a9cc504fe2f9b84a"),
    ("hashbrown", "0.17.2"): (156299, "735eaa21a6a5ffb2e84362faaeb90c05ba8e19797ca30428478cb6ea3a4921bc"),
    ("indexmap", "2.14.1"): (102461, "07aa2048142242915a31d35844fb311e0e53fcca590c3a0a40dcf1b841fa09eb"),
    ("indexmap", "2.14.2"): (103014, "cc4e190f5d26ca7051642629da2c52fc03bde85a03197c99408dcd291734c855"),
    ("libc", "0.2.191"): (855401, "65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a"),
    ("libc", "0.2.192"): (866801, "8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308"),
    ("memchr", "2.8.3"): (99165, "cf8baf1c55e62ffcace7a9f06f4bd9cd3f0c4beb022d3b367256b91b87513d98"),
    ("memchr", "2.8.4"): (99413, "4566d79b1fa17cb1520b5ec00f8d8865b2121b8e2e27a6ebbac504f45d86eb36"),
    ("nix", "0.31.3"): (347476, "cf20d2fde8ff38632c426f1165ed7436270b44f199fc55284c38276f9db47c3d"),
    ("nix", "0.32.0"): (349366, "77730ed34f01f4990cb2ea67fec715ecebc6fab9a6396cf83c5529b13f581bdc"),
    ("once_cell", "1.21.3"): (34534, "42f5e15c9953c5e4ccceeb2e7382a716482c34515315f7b03532b8b4e8393d2d"),
    ("once_cell", "1.21.4"): (35010, "9f7c3e4beb33f85d45ae3e3a1792185706c8e16d043238c593331cc7cd313b50"),
    ("proc-macro2", "1.0.106"): (59765, "8fd00f0bb2e90d81d1044c2b32617f68fcb9fa3bb7640c23e9c748e53fb30934"),
    ("proc-macro2", "1.0.107"): (59588, "985e7ec9bb745e6ce6535b544d84d6cd6f7ad8bd711c398938ae983b91a766d9"),
    ("quote", "1.0.45"): (31564, "41f2619966050689382d2b44f664f4bc593e129785a36d6ee376ddf37259b924"),
    ("quote", "1.0.47"): (31622, "1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001"),
    ("rand", "0.9.2"): (99930, "6db2770f06117d490610c7488547d543617b21bfa07796d7a12f6f1bd53850d1"),
    ("rand", "0.9.5"): (100216, "b9ef1d0d795eb7d84685bca4f72f3649f064e6641543d3a8c415898726a57b41"),
    ("rayon", "1.11.0"): (182470, "368f01d005bf8fd9b1206fb6fa653e6c4a81ceb1466406b81792d87c5677a58f"),
    ("rayon", "1.12.0"): (183391, "fb39b166781f92d482534ef4b4b1b2568f42613b53e5b6c160e24cfbfa30926d"),
    ("regex", "1.13.1"): (157118, "f020237b6c8eed93db2e2cb53c00c60a8e1bc73da7d073199a1180401450218d"),
    ("regex", "1.13.2"): (162594, "9807af0e638c12e753aa1b4e601791bf2a8f71274023c8bbeec12fc149950857"),
    ("rustix", "1.1.5"): (425681, "891efababe418670775f199f0d233d84843c227a0949a883ce15b37c78d6629d"),
    ("rustix", "1.1.6"): (426484, "e5e76742e5294153d4dde1207dbec5bdd81eef6fabdc0d2118babadabfd858aa"),
    ("semver", "1.0.26"): (31303, "56e6fa9c48d24d85fb3de5ad847117517440f6beceb7798af16b4a87d616b8d0"),
    ("semver", "1.0.28"): (33064, "8a7852d02fc848982e0c167ef163aaff9cd91dc640ba85e263cb1ce46fae51cd"),
    ("serde", "1.0.228"): (83652, "9a8e94ea7f378bd32cbbd37198a4a91436180c5bb472411e48b5ec2e2124ae9e"),
    ("serde", "1.0.229"): (83669, "4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba"),
    ("serde_json", "1.0.154"): (158079, "e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6"),
    ("serde_json", "1.0.157"): (160492, "debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc"),
    ("sha2", "0.10.9"): (29271, "a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283"),
    ("smallvec", "1.16.6"): (34956, "3244542535d5de959d90ec55d1b5ff0fd2bb7b1310223907d5f11932847f7b59"),
    ("smallvec", "1.16.7"): (37001, "a45c9b37f353e2af7d6d19bee9af91fb0c46dec0cdf92fa014e882ee916cb56b"),
    ("syn", "2.0.117"): (306011, "e665b8803e7b1d2a727f4023456bbbbe74da67099c585258af0ad9c5013b9b99"),
    ("syn", "2.0.119"): (307407, "872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297"),
    ("tempfile", "3.20.0"): (42306, "e8a64e3985349f2441a1a9ef0b853f869006c3855f2cda6862a94d26ebb9d6a1"),
    ("tempfile", "3.27.0"): (44780, "32497e9a4c7b38532efcdebeef879707aa9f794296a4f0244f6f69e9bc8574bd"),
    ("thiserror", "2.0.20"): (28969, "ec86235f5fcc2a73650310756d2ac5b138a5780bbbdfae3eeccec992c435ba4f"),
    ("thiserror", "2.0.21"): (29021, "09e52cb86a36cede5cb101bf8908837b3e4c6e5e59fe7fd85c23fb56200d189e"),
    ("tokio", "1.54.2"): (988252, "f7702d3d4e86c25d85d951165f46c3ca888d603a63ed730268bec62f60d67312"),
    ("tokio", "1.55.0"): (1044580, "ecb21a858e7bdbe77dd1bc4a733743458aa1264d26f127ee7de297c57de2af1e"),
    ("walkdir", "2.5.0"): (23951, "29790946404f91d9c5d06f9874efddea1dc06c5efe94541a7d6863108e3a5e4b"),
    ("walkdir", "2.5.1"): (25486, "b42e295b7452c4604982280d8586001fcad9b8b201cac67bca9771e7a7475403"),
}
PACKAGE_SNAPSHOTS = [
    {
        "label": "mirror snapshot v0",
        "versions": {
            "aho-corasick": "1.1.4", "base64": "0.22.1", "bitflags": "2.13.1", "bytes": "1.12.1",
            "cc": "1.14.0", "clap_builder": "4.6.5", "flate2": "1.1.10", "getrandom": "0.4.3",
            "hashbrown": "0.17.1", "indexmap": "2.14.1", "libc": "0.2.191", "memchr": "2.8.3",
            "nix": "0.31.3", "once_cell": "1.21.3", "proc-macro2": "1.0.106", "quote": "1.0.45",
            "rand": "0.9.2", "rayon": "1.11.0", "regex": "1.13.1", "rustix": "1.1.5",
            "semver": "1.0.26", "serde": "1.0.228", "serde_json": "1.0.154", "sha2": "0.10.9",
            "smallvec": "1.16.6", "syn": "2.0.117", "thiserror": "2.0.20", "tokio": "1.54.2",
            "walkdir": "2.5.0", "tempfile": "3.20.0",
        },
    },
    {
        "label": "mirror snapshot v1 (19 bumped)",
        "versions": {
            "aho-corasick": "1.1.5", "base64": "0.22.1", "bitflags": "2.13.2", "bytes": "1.12.2",
            "cc": "1.14.0", "clap_builder": "4.6.5", "flate2": "1.1.11", "getrandom": "0.4.4",
            "hashbrown": "0.17.1", "indexmap": "2.14.2", "libc": "0.2.192", "memchr": "2.8.4",
            "nix": "0.31.3", "once_cell": "1.21.4", "proc-macro2": "1.0.106", "quote": "1.0.45",
            "rand": "0.9.5", "rayon": "1.11.0", "regex": "1.13.2", "rustix": "1.1.6",
            "semver": "1.0.28", "serde": "1.0.228", "serde_json": "1.0.157", "sha2": "0.10.9",
            "smallvec": "1.16.7", "syn": "2.0.119", "thiserror": "2.0.21", "tokio": "1.55.0",
            "walkdir": "2.5.1", "tempfile": "3.20.0",
        },
    },
    {
        "label": "mirror snapshot v2 (10 bumped)",
        "versions": {
            "aho-corasick": "1.1.5", "base64": "0.23.1", "bitflags": "2.13.2", "bytes": "1.12.2",
            "cc": "1.15.0", "clap_builder": "4.6.7", "flate2": "1.1.11", "getrandom": "0.4.4",
            "hashbrown": "0.17.2", "indexmap": "2.14.2", "libc": "0.2.192", "memchr": "2.8.4",
            "nix": "0.32.0", "once_cell": "1.21.4", "proc-macro2": "1.0.107", "quote": "1.0.47",
            "rand": "0.9.5", "rayon": "1.12.0", "regex": "1.13.2", "rustix": "1.1.6",
            "semver": "1.0.28", "serde": "1.0.229", "serde_json": "1.0.157", "sha2": "0.10.9",
            "smallvec": "1.16.7", "syn": "2.0.119", "thiserror": "2.0.21", "tokio": "1.55.0",
            "walkdir": "2.5.1", "tempfile": "3.27.0",
        },
    },
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_file(path: Path, size: int, sha: str) -> bool:
    return path.is_file() and path.stat().st_size == size and sha256_file(path) == sha


def http_get(url: str, headers=None) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "limnifs-real-workloads/1", **(headers or {})})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def download_to(url: str, dest: Path, size: int, sha: str, headers=None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if verify_file(dest, size, sha):
        return dest
    tmp = dest.with_suffix(dest.suffix + ".part")
    print(f"  download {url} ({size/1e6:.1f} MB)")
    req = urllib.request.Request(url, headers={"User-Agent": "limnifs-real-workloads/1", **(headers or {})})
    with urllib.request.urlopen(req, timeout=600) as r, open(tmp, "wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
    got_size = tmp.stat().st_size
    got_sha = sha256_file(tmp)
    if got_size != size or got_sha != sha:
        tmp.unlink()
        raise SystemExit(f"checksum mismatch for {url}: got {got_size} B {got_sha}")
    tmp.replace(dest)
    return dest


def local_cache_crate(name: str, version: str):
    """Locate a `.crate` in ~/.cargo/registry/cache, if present."""
    base = Path.home() / ".cargo" / "registry" / "cache"
    if not base.is_dir():
        return None
    for idx in base.iterdir():
        p = idx / f"{name}-{version}.crate"
        if p.is_file():
            return p
    return None


# ---------------------------------------------------------------------------
# OCI
# ---------------------------------------------------------------------------

def docker_token() -> str:
    url = "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull"
    return json.loads(http_get(url))["token"]


def _strip_dot_slash(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name


def _safe_join(root: Path, rel: str) -> Path:
    rel = _strip_dot_slash(rel)
    if not rel or rel == ".":
        return root
    p = (root / rel).resolve()
    if root.resolve() not in p.parents and p != root.resolve():
        raise SystemExit(f"tar path escapes root: {rel!r}")
    return p


def _rm_path(p: Path):
    if p.is_symlink() or p.is_file():
        p.unlink()
    elif p.is_dir():
        shutil.rmtree(p)


def extract_oci_layers(layer_paths, dest: Path):
    """Apply OCI layers in order (whiteout-aware) into `dest`."""
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    files = 0
    skipped_dev = 0
    for layer in layer_paths:
        with tarfile.open(layer, "r:*") as tf:
            members = tf.getmembers()
            # 1. Whiteouts first.
            for m in members:
                name = _strip_dot_slash(m.name)
                base = os.path.basename(name)
                parent = _safe_join(dest, os.path.dirname(name))
                if base == ".wh..wh..opq":
                    if parent.is_dir():
                        for child in parent.iterdir():
                            _rm_path(child)
                elif base.startswith(".wh."):
                    target = parent / base[len(".wh."):]
                    if target.exists() or target.is_symlink():
                        _rm_path(target)
            # 2. Content entries.
            for m in members:
                name = _strip_dot_slash(m.name)
                base = os.path.basename(name)
                if not name or name == "." or base.startswith(".wh."):
                    continue
                p = _safe_join(dest, name)
                if m.isdir():
                    p.mkdir(parents=True, exist_ok=True)
                elif m.isfile():
                    p.parent.mkdir(parents=True, exist_ok=True)
                    if p.is_dir() or p.is_symlink():
                        _rm_path(p)
                    src = tf.extractfile(m)
                    with open(p, "wb") as out:
                        shutil.copyfileobj(src, out)
                    try:
                        os.chmod(p, 0o644)
                        os.utime(p, (m.mtime, m.mtime))
                    except OSError:
                        pass
                    files += 1
                elif m.issym():
                    p.parent.mkdir(parents=True, exist_ok=True)
                    if p.exists() or p.is_symlink():
                        _rm_path(p)
                    os.symlink(m.linkname, p)
                elif m.islnk():
                    target = _safe_join(dest, m.linkname)
                    p.parent.mkdir(parents=True, exist_ok=True)
                    if p.exists() or p.is_symlink():
                        _rm_path(p)
                    try:
                        os.link(target, p)
                    except OSError:
                        if target.is_file():
                            shutil.copy2(target, p)
                else:
                    skipped_dev += 1
    return files, skipped_dev


def prepare_oci(root: Path, data: Path):
    print("[oci] python:3.12.x-slim-bookworm (linux/amd64)")
    blobs = root / "blobs" / "oci"
    token = docker_token()
    headers = {"Authorization": f"Bearer {token}"}
    entries = []
    for i, (tag, digest) in enumerate(OCI_TAGS):
        man_url = f"https://registry-1.docker.io/v2/library/python/manifests/{digest}"
        man_bytes = http_get(
            man_url,
            {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json",
            },
        )
        got_digest = "sha256:" + hashlib.sha256(man_bytes).hexdigest()
        if got_digest != digest:
            raise SystemExit(f"manifest digest mismatch for {tag}: {got_digest} != {digest}")
        manifest = json.loads(man_bytes)
        layers = manifest["layers"]
        layer_paths = []
        for layer in layers:
            ldig = layer["digest"]
            lsize = layer["size"]
            hexd = ldig.split(":", 1)[1]
            blob_path = blobs / hexd
            if not verify_file(blob_path, lsize, hexd):
                url = f"https://registry-1.docker.io/v2/library/python/blobs/{ldig}"
                print(f"  download layer {ldig[:23]}… ({lsize/1e6:.1f} MB)")
                blob_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = blob_path.with_suffix(".part")
                req = urllib.request.Request(url, headers={**headers, "User-Agent": "limnifs-real-workloads/1"})
                with urllib.request.urlopen(req, timeout=600) as r, open(tmp, "wb") as f:
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
                if not verify_file(tmp, lsize, hexd):
                    tmp.unlink()
                    raise SystemExit(f"layer blob mismatch {ldig}")
                tmp.replace(blob_path)
            layer_paths.append(blob_path)
        vdir = data / "oci" / f"v{i}"
        files, skipped = extract_oci_layers(layer_paths, vdir)
        print(f"  oci/v{i}: {tag} — {len(layers)} layers, {files} files extracted ({skipped} special entries skipped)")
        entries.append({
            "label": f"python:{tag}",
            "dir": f"oci/v{i}",
            "layers": [{"digest": l["digest"], "size": l["size"]} for l in layers],
            "manifest_digest": digest,
            "note": f"registry: library/python@{digest} (linux/amd64), {len(layers)} layers",
        })
    return entries


# ---------------------------------------------------------------------------
# Packages
# ---------------------------------------------------------------------------

def prepare_packages(root: Path, data: Path):
    print("[packages] crates.io package-set mirror, 3 successive snapshots")
    blobs = root / "blobs" / "crates"
    entries = []
    for i, snap in enumerate(PACKAGE_SNAPSHOTS):
        snap_dir = data / "packages" / f"v{i}"
        if snap_dir.exists():
            shutil.rmtree(snap_dir)
        snap_dir.mkdir(parents=True)
        index = {}
        for crate, version in sorted(snap["versions"].items()):
            size, sha = CRATE_SHA[(crate, version)]
            dest = blobs / f"{crate}-{version}.crate"
            if not verify_file(dest, size, sha):
                local = local_cache_crate(crate, version)
                if local is not None and verify_file(local, size, sha):
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(local, dest)
                else:
                    url = f"https://static.crates.io/crates/{crate}/{crate}-{version}.crate"
                    download_to(url, dest, size, sha)
            pkg_dir = snap_dir / crate
            pkg_dir.mkdir(parents=True, exist_ok=True)
            with tarfile.open(dest, "r:gz") as tf:
                prefix = f"{crate}-{version}/"
                for m in tf.getmembers():
                    if not m.name.startswith(prefix):
                        continue
                    rel = _strip_dot_slash(m.name[len(prefix):])
                    if not rel:
                        continue
                    target = pkg_dir / rel
                    if m.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                    elif m.isfile():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        src = tf.extractfile(m)
                        with open(target, "wb") as out:
                            shutil.copyfileobj(src, out)
                        try:
                            os.chmod(target, 0o644)
                            os.utime(target, (m.mtime, m.mtime))
                        except OSError:
                            pass
                    elif m.issym():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        if target.exists() or target.is_symlink():
                            target.unlink()
                        os.symlink(m.linkname, target)
            index[crate] = {"version": version, "crate_sha256": sha, "crate_bytes": size}
        # Mirror index metadata (changes whenever the set changes).
        index_path = snap_dir / "index.json"
        index_path.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
        nfiles = sum(1 for _ in snap_dir.rglob("*") if _.is_file())
        print(f"  packages/v{i}: {len(snap['versions'])} crates, {nfiles} files")
        entries.append({"label": snap["label"], "dir": f"packages/v{i}"})
    return entries


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

def prepare_models(root: Path, data: Path):
    print("[models] Whisper-tiny serialization variants (openai/whisper-tiny)")
    blobs = root / "blobs" / "models"
    entries = []
    for i, (label, filename, size, sha) in enumerate(MODEL_VARIANTS):
        cached = blobs / filename
        if not verify_file(cached, size, sha):
            if filename == "model.safetensors" and verify_file(LOCAL_WHISPER_SAFETENSORS, size, sha):
                blobs.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(LOCAL_WHISPER_SAFETENSORS, cached)
            else:
                download_to(MODEL_BASE_URL + filename, cached, size, sha)
        vdir = data / "models" / f"v{i}"
        if vdir.exists():
            shutil.rmtree(vdir)
        vdir.mkdir(parents=True)
        target = vdir / filename
        try:
            os.link(cached, target)
        except OSError:
            shutil.copyfile(cached, target)
        print(f"  models/v{i}: {label} ({size/1e6:.1f} MB, sha256 {sha[:16]}…)")
        entries.append({"label": label, "dir": f"models/v{i}"})
    return entries


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def prepare(root: Path, categories=None):
    data = root / "data"
    data.mkdir(parents=True, exist_ok=True)
    wl_path = data / "workloads.json"
    wl = {"source": "benchmarks/real_workloads.py (limnifs#466)"}
    if wl_path.is_file():
        try:
            wl.update(json.loads(wl_path.read_text()))
        except json.JSONDecodeError:
            pass
    if categories is None or "oci" in categories:
        wl["oci"] = prepare_oci(root, data)
    if categories is None or "packages" in categories:
        wl["packages"] = prepare_packages(root, data)
    if categories is None or "models" in categories:
        wl["models"] = prepare_models(root, data)
    wl_path.write_text(json.dumps(wl, indent=2) + "\n")
    print(f"workloads.json: {wl_path}")


def bench_path(root: Path) -> Path:
    cand = REPO / "target" / "release" / "limnifs-bench"
    shared = Path("/Users/mulgogi/src/limnifs/limnifs/target/release/limnifs-bench")
    for p in (cand, shared):
        if p.is_file():
            return p
    return cand


def limni_path(root: Path) -> Path:
    cand = REPO / "target" / "release" / "limni"
    shared = Path("/Users/mulgogi/src/limnifs/limnifs/target/release/limni")
    for p in (cand, shared):
        if p.is_file():
            return p
    return cand


def verify(root: Path, limni: Path, categories=None):
    out = root / "out"
    out.mkdir(parents=True, exist_ok=True)
    lines = []
    ok_all = True
    for cat in ("oci", "packages", "models"):
        if categories is not None and cat not in categories:
            continue
        wdir = root / "work" / cat
        if not wdir.is_dir():
            continue
        for img in sorted(wdir.glob("standalone-v*.lim")):
            res = subprocess.run([str(limni), "verify", str(img), "--deep"], capture_output=True, text=True)
            tail = (res.stdout.strip().splitlines() or res.stderr.strip().splitlines() or [""])[-1]
            status = "OK" if res.returncode == 0 else "FAIL"
            if res.returncode != 0:
                ok_all = False
            line = f"{status} {img.relative_to(root)}: {tail}"
            print("  " + line)
            lines.append(line)
    (out / "verify.txt").write_text("\n".join(lines) + "\n")
    return ok_all


def run(root: Path, categories=None, extract_iters=3, profile="balanced", bench=None, limni=None):
    prepare(root, categories)
    out = root / "out"
    out.mkdir(parents=True, exist_ok=True)
    bench = bench or bench_path(root)
    limni = limni or limni_path(root)
    cmd = [
        str(bench), "realworkloads",
        "--data", str(root / "data"),
        "--work", str(root / "work"),
        "--out", str(out),
        "--extract-iters", str(extract_iters),
        "--profile", profile,
    ]
    if categories is not None:
        cmd += ["--category", ",".join(categories)]
    print("[run] " + " ".join(cmd))
    subprocess.run(cmd, check=True)
    print("[verify] limni verify --deep on standalone images")
    ok = verify(root, limni, categories)
    print("verify:", "ALL CLEAN" if ok else "FAILURES — see out/verify.txt")
    if not ok:
        raise SystemExit(1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["prepare", "run", "verify"])
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--category", default=None, help="comma-separated: oci,packages,models")
    ap.add_argument("--extract-iters", type=int, default=3)
    ap.add_argument("--profile", default="balanced")
    ap.add_argument("--bench", type=Path, default=None)
    ap.add_argument("--limni", type=Path, default=None)
    args = ap.parse_args()
    root = args.root.resolve()
    cats = args.category.split(",") if args.category else None
    if args.command == "prepare":
        prepare(root, cats)
    elif args.command == "run":
        run(root, cats, args.extract_iters, args.profile, args.bench, args.limni)
    elif args.command == "verify":
        ok = verify(root, args.limni or limni_path(root), cats)
        raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
