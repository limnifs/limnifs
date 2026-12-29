# Cryptographic erasure (per-drop key destruction)

LimniFS v2.0 supports **cryptographic erasure**: destroying the ability to
decrypt one file by destroying its key material, while the rest of the
vault stays readable. This is the GDPR "right to be forgotten" workflow
built on the vault's client-side encryption (#369, #498).

## Model

Vault-level encryption (#369) derives every drop's key from one vault
master key, so deleting one file's ability to decrypt would mean rotating
the master and re-encrypting every other drop.

Per-drop key envelopes instead give each drop its own random 32-byte
secret:

1. The writer generates a fresh secret for every brand-new local drop
   (`commit_vault_snapshot_with_drop_keys`).
2. The drop payload is sealed with the existing derivation
   (`seal_drop`), using that per-drop secret in place of the vault master:
   `key = BLAKE3-derive-key("limnifs vault drop key v1", secret || drop_id)`,
   same nonce and AAD construction.
3. The secret is wrapped to each recipient with the existing HPKE X25519
   envelope construction and written to
   `<vault>/drop-keys/<hex[..2]>/<hex>.lkey` (magic `LDKE`, version 1,
   drop id, AEAD id, recipient envelopes, BLAKE3 checksum).

Reading attaches the unwrapped keyring to the vault source:

```rust
let ring = limnifs_core::vault_crypto::load_drop_keyring_with_identity(
    &vault_dir, &identity)?;
let source = VaultSlabSource::new(index, &vault_dir).with_drop_keyring(ring);
```

A drop whose `.lkey` file has been removed is simply absent from the ring;
reading it fails closed (`no per-drop key envelope (erased, or this
identity holds none)`) while every other drop opens through its own key.

Drops already resident in the vault registry are deduplicated on a new
snapshot and keep their existing envelopes. Per-drop sealing disables
seekable containers, exactly like vault-level sealing (a sealed container
cannot be frame-served).

## Post-quantum hybrid envelopes (version 2, #570)

A key envelope alone is classical-ECDH confidentiality: an adversary
recording `<vault>/vault.key` or an `.lkey` file today can unwrap it
once a cryptographically relevant quantum computer exists ("harvest
now, decrypt later"). The opt-in `key-wrap-pq` feature adds **envelope
version 2**, which wraps to an `MLKEM768-X25519` hybrid recipient
(X25519 **and** ML-KEM-768, FIPS 203) in one envelope. It applies to
both `vault.key` (`LVKE`) and the per-drop `.lkey` files (`LDKE`); the
version byte sits right after the magic (`1` = X25519-only, `2` =
hybrid).

**Hybrid KEM combiner.** Version 2 implements the concrete hybrid KEM
`MLKEM768-X25519` of `draft-irtf-cfrg-concrete-hybrid-kems-04` §4.2
(the CG framework of `draft-irtf-cfrg-hybrid-kems-07` §5.5, identical
to X-Wing; HPKE KEM id `0x647a` in `draft-ietf-hpke-pq-05`):

```text
seed_full = SHAKE256(seed, 96)                 # seed_PQ(64) || seed_T(32)
(ek_PQ, dk_PQ) = ML-KEM-768.KeyGen_internal(seed_PQ)
ek_T = X25519(seed_T, 9);  ek = ek_PQ || ek_T  # 1216 B
```

Encapsulation draws a fresh ML-KEM `m` and an X25519 ephemeral scalar
`sk_E` (`ct_T = X25519(sk_E, 9)`, `ss_T = X25519(sk_E, ek_T)`,
`(ss_PQ, ct_PQ) = ML-KEM-768.Encaps(ek_PQ)`, `ct = ct_PQ || ct_T`,
1120 B) and combines:

```text
ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "\.//^\")   # C2PRICombiner
```

The combiner binds both shared secrets and the classical transcript,
so the secret stays secure if **either** ML-KEM-768 or X25519 is
secure (the ML-KEM leg relies on its ciphertext second-preimage
resistance, as in X-Wing). The hybrid secret then feeds the existing
wrap shape under a separate HKDF salt
(`prk = HKDF-Extract("limnifs-keywrap-v2", ss)`, `key`/`nonce`
expansions as in version 1) with `XChaCha20-Poly1305` over
`aad = "limnifs-keywrap-v2" || recipient_ek || kem_ct`. The pure-Rust
`fips203` crate (ML-KEM-768, `#![deny(unsafe_code)]`, MSRV 1.85) and
SHA-3 primitives are behind the opt-in feature; default builds stay
C-free and air-gapped. The combiner and version negotiation are
specified in [api-stability.md](api-stability.md#key-wrap-envelope-versions-and-negotiation-570).

**Version negotiation.** A reader built without `key-wrap-pq` — any
pre-0.4.7 reader — rejects a version-2 file cleanly with
`CoreError::UnsupportedFeature` naming the envelope version (the
version check runs before the checksum or envelope parse), never a
silent failure. Version-1 files remain readable by every reader. With
`key-wrap-pq` the new entry points
(`load_vault_key_with_hybrid_identity`,
`load_drop_keyring_with_hybrid_identity`,
`load_drop_key_with_hybrid_identity`) accept **both** versions — a v1
envelope addressed to the hybrid identity's X25519 half unwraps through
the classical half — while the classic `load_*_with_identity` entry
points stay v1-only. `limni wrap --pq` / `limni rotate --pq` write
version 2, and `limni rotate --pq` upgrades an existing v1
`vault.key` (its identity is the old 64-hex X25519 secret) to hybrid
recipients in one step. A hybrid keypair is derived from a 32-byte
seed and must never be reused with the non-hybrid X25519 keypair (the
X25519 scalar is SHAKE256-expanded, not the raw seed).

**Costs and measurements.** The hybrid record is 2388 B per recipient
(`hybrid_ek 1216 + kem_ct 1120 + len 4 + wrapped 48`) against 116 B
for v1; rotation is still envelope-only (< 8 KiB for two recipients)
and touches no slab bytes. `limnifs-bench keywrap` (release, arm64,
`--features key-wrap-pq`, 300 iterations, mean µs/op): v1 X25519 wrap
106.7 / unwrap 71.8; v2 keygen 88.9, wrap 165.1, unwrap 124.5. Erasure
semantics are unchanged: destroying one `.lkey` file (version 1 or 2)
destroys that drop's only secret. The threat-model limits above apply
equally to hybrid envelopes — backups, replicas, and any copied hybrid
seed still decrypt, so re-encrypt when keys may have leaked.

## Erasing a file

```sh
# target is a snapshot manifest (its parent directory is the vault)
limni erase vault/snap.lim --path secret.bin

# or point at the vault directory and name the snapshot manifest
limni erase vault --manifest vault/snap.lim --path secret.bin

# machine-readable
limni erase vault/snap.lim --path secret.bin --json

# verify the audit log + that no recorded key envelope remains
limni verify-erasure vault
```

`limni erase`:

1. resolves the path through the snapshot's metadata to its drop ids,
2. removes each drop's `.lkey` key envelope file, and
3. appends a hash-chained record to `<vault>/erasure.log`.

The slab bytes (and metadata) are **never rewritten** — the ciphertext
stays in place and is simply no longer decryptable. Erasing again is
idempotent: the second call removes nothing, reports every drop as
`already_erased`, and appends another audit record.

Library entry points: `limnifs_core::erasure::erase_path`,
`drops_for_path`, `read_erasure_log`, `verify_erasure_log`.

Inline (metadata-resident) files have no drops and are refused: they are
not covered by drop-key encryption. Directory paths and unknown paths are
refused. Only vaults that have a `drop-keys/` directory (i.e. were sealed
with per-drop key envelopes) are eligible.

## Audit log (`erasure.log`)

```text
magic "LERS" (4) || version 1 (1) || record*
record body = prev_hash(32) || timestamp_unix(8 LE)
            || path_len(4 LE) || path (UTF-8)
            || drop_count(4 LE) || drop_id(32)*N
            || removed(4 LE) || already_erased(4 LE)
record hash = BLAKE3-derive-key("limnifs erasure record v1", body)
record      = body || hash
```

The first record's `prev_hash` is 32 zero bytes; each later record links to
the previous record's hash. `verify_erasure_log` walks the chain (a
rewritten or truncated entry fails) and additionally checks that every
drop recorded as erased has no key envelope left in `<vault>/drop-keys/`.

## Threat-model limits

Cryptographic erasure is only as complete as key custody:

- **Backups and replicas.** The ciphertext is left in the slabs, and the
  destroyed key may still exist in a backup, snapshot, replica, remote
  locator copy, or mirror of the vault directory. Erasure must be applied
  to every copy that can still decrypt (`drop-keys/` files in backups,
  replicated vault directories, etc.). `limni verify-erasure` only checks
  the vault directory it is pointed at.
- **Copied keys / re-encryption.** If a key envelope (or an already
  unwrapped keyring, or the per-drop secret in process memory) may have
  been copied or exposed, the data must be treated as compromised:
  rotate/re-encrypt rather than assuming erasure removed every copy. There
  is no proof that an attacker never saw a key.
- **Metadata stays readable.** Paths, sizes, drop ids, tree structure,
  and slab records remain visible; only the drop content loses its key.
- **Content-addressed dedup.** Drops are shared across files and snapshots
  by content. Erasing a path destroys the key envelopes for every drop
  that path references, so any other file or snapshot that shares one of
  those drops becomes unreadable too. The audit record lists the drop ids
  that were erased.
- **No secure-overwrite claim.** The `.lkey` file is unlinked; modern
  filesystems (copy-on-write, journaling, SSDs) do not guarantee the
  bytes are physically overwritten. Security rests on the key material no
  longer being available, not on shredding disk blocks.
- **Concurrent writers.** The audit log assumes a single writer at a time
  (a length re-check rejects an append that raced another writer). Two
  simultaneous erasures of the same vault are not a supported pattern.

## Unencrypted path unchanged

Nothing in this workflow touches the default unencrypted write/read path:
plain vaults have no `drop-keys/` directory and `limni erase` refuses
them. `limni seal` / `limni open` (standalone file AEAD) are untouched.

JSON: `ErasureRecord` and `ErasureAuditReport` derive `serde` (hex hashes and drop ids); schema [`docs/schemas/erasure-v1.schema.json`](schemas/erasure-v1.schema.json), vectors `limnifs-conformance/vectors/erasure-*.json`, overview [json-schemas.md](json-schemas.md).

## Erasing by drop id — `erase_drops` (#593)

Some callers know the drop ids they want destroyed rather than a
snapshot path (e.g. a product's `erase --drops <ids>`). The same
primitive is exposed as:

```rust
use limnifs_core::erasure::erase_drops;

let report = erase_drops(vault_dir, &drop_ids, timestamp_unix)?;
```

`erase_drops(vault_dir, drop_ids, timestamp_unix) -> EraseDropsReport`
shares the record-append path with `erase_path` (identical `.ec`-free
hash-chained `erasure.log` records) and returns
`EraseDropsReport { record, erased, already_erased }`, a serde document
(hex ids). Semantics:

- **Key destruction only** is the crypto-shred boundary (as in #498):
  the envelopes are removed; slab bytes stay as ciphertext.
- **Idempotent**: an id whose envelope is already absent is counted in
  `already_erased`; the call still appends an audit record.
- **Unknown ids** (never sealed / not a drop of this vault) are
  indistinguishable from already-erased ids without the vault index and
  follow the same path — counted in `already_erased`, never an error.
- **Shared drops** share one envelope: erasing an id destroys its key
  for every snapshot and file that references it.
- Duplicate ids collapse; the record lists ids ascending and carries an
  empty `path`.
