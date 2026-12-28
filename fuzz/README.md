# Fuzz targets

LimniFS ships 17 cargo-fuzz targets covering the manifest and slab
parsers, the LMSK seekable-frame decoder, OCB3 decrypt, the X25519 key
wrap envelope, locator lists, the profile descriptor and the remote
(paged slab) read path (#572). The fuzzer's job is to verify that no
input — however adversarial — causes a parser to panic or run away.

## Targets

| Target | Parser / path |
|---|---|
| `manifest_header` | `parse_manifest_header` |
| `feature_flags` | `parse_feature_flags_section` |
| `metadata_reference` | `parse_metadata_reference` |
| `slab_index` | `parse_slab_index` |
| `history` | `parse_history` |
| `metadata_blob` | `parse_metadata_blob` (with DoS guards) |
| `slab_header` | `parse_slab_header` |
| `drop_record` | `parse_drop_record` (uses fuzzed header) |
| `locator_entry` | `parse_locator_entry` |
| `manifest_root` | `verify::manifest_root` (whole manifest incl. trailers) |
| `locator_entries` | `parse_locator_entries` (count-prefixed locator lists) |
| `profile_descriptor` | `parse_profile_descriptor` |
| `slab_decode` | `parse_slab` + bounded drop plaintext decode |
| `lmsk_frames` | LMSK v1/v2 `parse_seek_footer`, `decode_and_verify_frame`, `verify_frame`, `decode_seekable`, `decode_seekable_range` |
| `ocb3_decrypt` | `limnifs_ocb3::Ocb3Aes256::decrypt_in_place_detached` / tag verify |
| `key_wrap_envelope` | `key_wrap::unwrap_key` over a fuzzed `WrappedKey` (X25519 envelope) |
| `remote_read` | `BoundedPositionedReader` + `parse_slab_record_table` + `PagedSlab::open` over a fuzzed `PositionedReader` |

## Run locally

```sh
cd fuzz
cargo +nightly fuzz run manifest_header -- -max_len=65536 -dict=dictionaries/magic.dict
```

Press Ctrl-C to stop. Crash artifacts land in `artifacts/<target>/`.

## Seed corpus

The nightly workflow seeds each target's corpus from the conformance
vectors before fuzzing:

```sh
cargo run -p limnifs-conformance --example dump_fuzz_seeds -- fuzz/corpus/<target>
```

The example writes the encoded manifest bytes of every
`vectors::all_vectors()` entry as `<name>.lim` files into the target
directory; `fuzz/dictionaries/magic.dict` carries the wire-format magic
strings (`LMFS`, `LIM1`, `LMSK`, the `X F1` container magics, URI
schemes).

## Nightly CI

[`.github/workflows/nightly-fuzz.yml`](../.github/workflows/nightly-fuzz.yml)
runs every target for 10 minutes (configurable via workflow_dispatch
input) after seeding its corpus. Crashes are uploaded as workflow
artifacts.

## Adding a new target

1. Add `[[bin]]` to `fuzz/Cargo.toml`.
2. Create `fuzz/fuzz_targets/<name>.rs`.
3. Add the target name to the matrix in `nightly-fuzz.yml`.
4. (Optional) Add seed corpus from conformance vectors.

## Crash handling

Triage follows [`SECURITY.md`](../SECURITY.md): crashes found in CI are
downloaded, reproduced locally with `cargo fuzz run <target> <artifact>`,
minimized, added as `#[test]` regression cases (with the input under
`fuzz/seeds/`), and the fix must keep the seed passing before it merges.
