# Fuzz targets

LimniFS ships 18 cargo-fuzz targets covering the manifest and slab
parsers, the LMSK seekable-frame decoder, OCB3 decrypt, the X25519 key
wrap envelope, locator lists, the profile descriptor, the remote
(paged slab) read path (#572) and the 0.4 codecs/transforms decode
harness (#667). The fuzzer's job is to verify that no input — however
adversarial — causes a parser to panic or run away.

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
| `codec_decode` | 0.4 codecs/transforms decode-only harness: `Codec::decompress` called **directly** (no `catch_unwind`) for `precomp-deflate` (`PCD1`/`PCD2`), `precomp-jpeg` (`PCJ1`/`PCJ2`/`PCJ3`), `ml-xform` (`MLF1`), `shuffle+xz`, `text-xform`, `xml-xform` and `brotli-lw`; input `[selector][expected_len u32 LE][stream]`. A decoder panic aborts the fuzzer — the no-panic assertion |

## Run locally

```sh
cd fuzz
cargo +nightly fuzz run manifest_header -- -max_len=65536 -dict=dictionaries/magic.dict
```

Press Ctrl-C to stop. Crash artifacts land in `artifacts/<target>/`.

## Seed corpus

The nightly workflow seeds each target's corpus from two sources before
fuzzing.

1. Generated seeds from conformance vectors and unit fixtures:

```sh
cargo run -p limnifs-conformance --example dump_fuzz_seeds -- fuzz/corpus/<target>
```

The example inspects the target name (last path component). For the
default targets it writes the encoded manifest bytes of every
`vectors::all_vectors()` entry as `<name>.lim` files. For the decode
targets it emits target-shaped valid inputs from
`limnifs_conformance::fuzz_seeds`:

- `codec_decode` — valid containers for every 0.4 codec/transform:
  precomp-deflate `PCD1` and `PCD2` (exact mode 0, predictor mode 1,
  stored-block, and the forward `PCD2` meta mode 2 re-encoder layout of
  #657), precomp-jpeg `PCJ1` and `PCJ2`/`PCJ3` in raw and xz payload modes,
  ml-xform `MLF1` canonical and raw, shuffle+xz, text-xform words/raw,
  xml-xform tokens/word-only/raw, brotli-lw.
- `slab_decode` — valid `LIM1` slabs (header + drop records + solid
  window) carrying those containers, so the record-driven decode path
  reaches every new codec.
- `lmsk_frames` — valid `LMSK` v1 and v2 containers for every codec the
  target's selector covers: the 12 seekable codecs plus the 0.4
  transforms (0x32–0x38), which a seekable-flagged malicious drop record
  can name.
- `metadata_blob` — valid inline metadata blobs from the conformance
  vectors.

2. Committed seed vectors under `fuzz/seeds/<target>/` (produced by the
same generator; see `limnifs-conformance/src/fuzz_seeds.rs`), copied into
the corpus by the nightly workflow.

`fuzz/dictionaries/magic.dict` carries the wire-format magic strings
(`LMFS`, `LIM1`, `LMSK`, the `X F1` container magics, URI schemes).

## Nightly CI

[`.github/workflows/nightly-fuzz.yml`](../.github/workflows/nightly-fuzz.yml)
runs all 18 targets for 10 minutes (configurable via workflow_dispatch
input) after seeding each corpus from conformance/fixtures and
`fuzz/seeds/<target>/`. Crashes are uploaded as workflow artifacts.

## Adding a new target

1. Add `[[bin]]` to `fuzz/Cargo.toml`.
2. Create `fuzz/fuzz_targets/<name>.rs`.
3. Add the target name to the matrix in `nightly-fuzz.yml`.
4. (Optional) Add seed corpus from conformance vectors: add a
   target-aware arm in `limnifs_conformance::fuzz_seeds::target_seeds`
   and regenerate `fuzz/seeds/<target>/` with
   `cargo run -p limnifs-conformance --example dump_fuzz_seeds -- fuzz/seeds/<target>`.

## Crash handling

Triage follows [`SECURITY.md`](../SECURITY.md): crashes found in CI are
downloaded, reproduced locally with `cargo fuzz run <target> <artifact>`,
minimized, added as `#[test]` regression cases (with the input under
`fuzz/seeds/`), and the fix must keep the seed passing before it merges.
