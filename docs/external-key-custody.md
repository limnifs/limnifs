# External-key custody (pluggable key handles)

Issue #595 adds a pluggable external-key interface so `limnifs-core`
never needs raw secret-key bytes in process memory for key wrap or
manifest signing. A caller that keeps private keys non-exportable in a
platform key store — the macOS Secure Enclave, Windows CNG, a TPM 2.0
— implements the `limnifs_core::external_key::ExternalKeyHandle` trait;
platform backends are downstream code. The engine ships no platform
backend, no new dependencies, and the default build is unchanged.

## The interface

`ExternalKeyHandle` is an opaque handle to a private key. It exposes
only public data and the per-operation outputs the backend computes
internally:

| Method | Purpose |
|---|---|
| `algorithm()` | `ExternalKeyAlgorithm`: `X25519`, `MlKem768X25519`, `Ed25519`, `MlDsa65`, `MlDsa87` |
| `public_key()` | Public key in the algorithm's wire encoding (32 / 1216 / 32 / 1952 / 2592 bytes) |
| `key_reference()` | Optional non-secret backend label (keychain name, TPM handle); default `None` |
| `x25519_diffie_hellman(peer)` | Raw X25519 scalar multiplication inside the backend |
| `ml_kem768_decapsulate(ct_pq)` | ML-KEM-768 decapsulation inside the backend (`key-wrap-pq`) |
| `sign_message(message)` | Ed25519 / ML-DSA signature over the message inside the backend |

Secret-key bytes never leave the implementation. What crosses the
boundary is only what the construction already needs in the clear:
the per-envelope shared secret for key wrap, and the signature.

The helpers in `limnifs_core::external_key`:

- `wrap_key_with_external_handle` / `unwrap_key_with_external_handle`
  — version-1 X25519 envelopes; the envelope bytes are byte-compatible
  with `key_wrap::wrap_key` / `key_wrap::unwrap_key`.
- `wrap_key_hybrid_with_external_handle` /
  `unwrap_key_hybrid_with_external_handle` (`key-wrap-pq`) —
  version-2 `MLKEM768-X25519` hybrid envelopes, byte-compatible with
  `key_wrap_pq::wrap_key_hybrid` / `unwrap_key_hybrid`.
- `sign_manifest_with_external_key` /
  `sign_manifest_to_limsig_with_external_key` (`signing`, ML-DSA with
  `signing-mldsa`) — a standard `ManifestSignature` that verifies with
  the existing `verify_manifest_signature`.
- Vault integration (`key-wrap`): `write_vault_key_envelopes_external`,
  `load_vault_key_with_external_handle`,
  `rewrap_vault_key_envelopes_external`,
  `vault_key_envelope_recipients`, plus the per-drop
  `write_drop_key_envelope_external`,
  `load_drop_key_with_external_handle`, and
  `load_drop_keyring_with_external_handle`.

`SoftwareKeyHandle` is a software reference implementation over hidden
in-memory bytes (no accessor, redacted `Debug`). It exists for tests
and conformance vectors and as a template for platform backends. It is
**not** hardware custody: the secret lives in process memory.

## Wire metadata (version 3, additive)

Existing v1/v2 envelopes and v1/v2 `.limsig` sidecars are unchanged and
keep verifying/unwrapping. Version 3 adds optional algorithm and
key-reference metadata:

- Envelope versions 3 (`vault.key` magic `LVKE`, `.lkey` magic `LDKE`):
  header as in v1/v2, then per-recipient records
  `alg u8 | ref_len u16 LE | ref | public_key | transcript |
  wrapped_len u32 LE | wrapped`, then the same BLAKE3 checksum.
  `transcript` is the 32-byte X25519 ephemeral public key for `alg 1`
  or the 1120-byte hybrid KEM ciphertext for `alg 2`. A v3 file may mix
  algorithms across recipients.
- `.limsig` version 3: the v2 scheme-tagged layout plus
  `ref_len u16 LE | ref`.

Key-reference strings are capped at `KEY_REFERENCE_MAX_LEN` (1024
bytes) and must be UTF-8. They are covered by the envelope's unkeyed
BLAKE3 checksum / sidecar framing, which detects accidental corruption
but is **not** an authenticated identity: anyone can rewrite the file
and recompute the checksum. Treat the reference as a display label
(which key store item was used), never as an authorization or
attestation claim.

Version negotiation and byte layouts are specified in
[api-stability.md](api-stability.md#external-key-interface-and-v3-metadata-formats-595).

## Threat model

Hardware custody changes where the *long-term recipient key* lives. It
does not change the rest of the vault's threat model.

Protected:

- **Long-term recipient private key.** The Secure Enclave / CNG / TPM
  performs the private-key operation; the secret is not in process
  memory, not in a core dump or swap, and cannot be exfiltrated by a
  process that merely has handle access (short of abusing the handle
  while the key is usable).
- **Key bytes at rest.** `vault.key` and `.lkey` files hold only public
  keys, wrapped ciphertexts, and metadata.

Not protected:

- **Unwrapped vault/drop keys in memory.** Once an envelope is
  unwrapped, the 32-byte `VaultKey` (and any per-drop key) is ordinary
  process memory — required to AEAD-open drops. A memory-scraping
  attacker on a live, unlocked process sees it.
- **Handle access = decrypt capability.** Any code that can call the
  handle can unwrap every envelope addressed to it while the backend
  permits the operation (e.g. while the login keychain is unlocked).
- **Backups, replicas, and old envelope files.** Copies of `vault.key`
  or `.lkey` files made before rotation stay decryptable with the key
  that was addressed by them. Destroying or rotating the envelope file
  on one host does not touch other copies.
- **Plaintext and metadata.** Paths, sizes, drop ids, and plaintext
  files remain visible as documented in
  [cryptographic-erasure.md](cryptographic-erasure.md).
- **The software test handle.** `SoftwareKeyHandle` hides bytes behind
  a private field; it does not provide hardware isolation.

## Key-compromise semantics

A hardware-held key can be compromised without being exported: device
theft with a usable handle, malware running with handle access, a
weakened platform key store, or physical attacks on the enclave/TPM.
The consequences are the same as for an exported key:

1. **Every envelope addressed to that key is readable**, including
   historical `vault.key` / `.lkey` files in backups, snapshots, and
   replicas. Unwrapping gives the vault master key (or per-drop key),
   which decrypts the drops sealed with it.
2. **Rewrapping `vault.key` alone does not revoke the old key.** A
   recipient rotation (`rewrap_vault_key_envelopes_external`, or
   `limni rotate` for software identities) unpacks the *same* master
   key and re-wraps it to the new recipients. The new `vault.key` no
   longer lists the old key, but (a) any prior copy of `vault.key`
   still unwraps with the old key, and (b) the old key's holder already
   had the master key and can decrypt every existing drop regardless of
   the new envelope file.
3. **Full recovery requires a new master key and re-encryption.** The
   drops are sealed with keys derived from the vault master; revoking a
   compromised recipient requires generating a fresh `VaultKey`,
   re-sealing the drops (e.g. a fresh sealed write / `limni seal`
   snapshot), and republishing the vault image. Per-drop-sealed vaults
   face the same rule per drop: destroy or rewrite the `.lkey` files
   wrapped to the compromised key.
4. **Metadata does not revoke anything.** Removing a key reference from
   a v3 envelope is display data; it neither invalidates the old key
   nor authenticates the new recipient list.

## Rotation semantics

- **Add / remove recipients (same master key).** Write a new
  `vault.key` with the desired recipient set:
  `rewrap_vault_key_envelopes_external` loads the master with the
  current handle (it accepts v1, v2, or v3 inputs) and writes a v3
  file. Only the small envelope file changes; slab bytes are untouched.
  The handle being used for unwrap must itself be a current recipient
  (or a software identity matching a record).
- **Per-drop envelopes are separate.** Rotating `vault.key` does **not**
  rewrap `<vault>/drop-keys/.../*.lkey` files: they remain addressed to
  the recipients they were written for. To change recipients of a
  per-drop envelope, unwrap the drop key with the old identity/handle
  and rewrite it with `write_drop_key_envelope_external` (or erase it
  with `limni erase` if the drop should become unreadable).
- **Replacing a hardware key (device upgrade / reset).** Add the new
  hardware key as a second recipient while the old key is still
  available (`rewrap_vault_key_envelopes_external` with the old handle,
  writing both recipients), verify the new handle can unwrap, then
  rewrap again with the new handle to drop the old recipient. If the
  old key is already gone and was the only recipient, the master key is
  unrecoverable — hardware-backed custody gives no recovery path of its
  own.
- **Loss semantics.** A hardware key that is reset, destroyed, or
  unreachable makes every envelope addressed only to it permanently
  unreadable (the TPM/Secure Enclave cannot be backed up). Keep at
  least two independent recipients (a second hardware key and/or an
  offline software identity) if recovery matters.
- **Algorithm change.** Moving from v1 X25519 to v2/v3 hybrid
  recipients is the same operation: unwrap with an identity matching
  the existing file, write v3 recipients with `MlKem768X25519`
  algorithms (requires `key-wrap-pq` on both the writer and reader).
  Writing v3 with an `X25519` record to a hybrid handle's X25519 half
  is possible but is the framework-forbidden key reuse the hybrid
  construction avoids — prefer hybrid records for hybrid keys.
- **Signing keys.** Rotate a signing key by publishing new
  `.limsig` sidecars signed by the new handle; existing sidecars verify
  against the public key they carry. A v3 sidecar's key reference is
  advisory. Compromise of a signing key does not expose vault
  confidentiality, but it allows forgeries over the attacker's chosen
  manifest roots until verifiers switch to the new public key.

## Operational notes

- The backend failure modes (locked key store, user-cancelled prompt,
  missing key) surface as `ExternalKeyError::Backend` from the handle
  helpers and as `CoreError::Corrupt` / `CoreError::UnsupportedFeature`
  from the vault loaders; no partial unwrap is returned.
- `unwrap_key_with_external_handle` rejects an all-zero X25519 shared
  secret (non-contributory peer point). Hybrid unwrap keeps the
  `C2PRICombiner` guarantee, so a malicious classical leg alone does
  not break confidentiality.
- A `key-wrap`-only build (no `key-wrap-pq`) parses version-3 framing
  and skips hybrid records; a hybrid handle operation or a file with no
  usable record reports `UnsupportedFeature`.
