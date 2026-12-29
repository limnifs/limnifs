//! Selective disclosure: membership, predicate, and range proofs
//! over an image's `ManifestRoot` (issues #497, #563, v2.0).
//!
//! An independent verifier holding only the 32-byte `ManifestRoot`
//! can check that a path exists in an image — and that simple
//! predicates on it hold — without the image or the rest of the tree.
//! A range proof additionally carries the bytes of a file range plus
//! the inclusion chain that binds them to the root: 1 KiB BLAKE3 leaf
//! chunks of the drop plaintext up to the drop ID committed in the
//! file's slice map (see [`RangeProof`]).
//!
//! ## What a proof establishes
//!
//! 1. **Manifest commitment.** The manifest root is
//!    `BLAKE3("limnifs/v1" || ten section hashes)` and one of those
//!    ten slots is `BLAKE3(metadata_blob)`
//!    ([`crate::merkle`]). The proof carries the ten section hashes;
//!    the verifier recomputes the root.
//! 2. **Metadata blob inclusion.** The revealed metadata-blob records
//!    are part of that blob: each revealed 1 KiB leaf chunk of the
//!    blob is authenticated by its BLAKE3 chaining-value path (sibling
//!    CVs) up to `BLAKE3(metadata_blob)`. This is BLAKE3's own
//!    canonical tree (`blake3::hazmat`); there is no wire change.
//! 3. **Path resolution.** The root directory inode's content handle
//!    is the hash of its directory node; the named entry references
//!    the child inode; and so on down to the target inode, whose stat
//!    fields, size, and slice drop IDs (or inline content) are read
//!    from the committed bytes.
//!
//! ## Privacy (no zero-knowledge machinery)
//!
//! The proof reveals:
//!
//! - the claimed path, its inode record, and its inline content when
//!   the file is inline (the record sits inside a revealed blob
//!   chunk);
//! - every directory node along the path — and v0.1 directory nodes
//!   are single leaves, so those nodes list **all sibling entry
//!   names** in each ancestor directory;
//! - the 1 KiB BLAKE3 leaf chunks that cover those records; because
//!   records are packed into the blob, records adjacent in the same
//!   chunk are revealed too (≤ 1 KiB per revealed chunk);
//! - the ten section hashes (public image-identity commitments).
//!
//! Everything else is hidden behind BLAKE3 chaining values: the other
//! chunks of the metadata blob contribute only 32-byte sibling CVs.
//! For slice-backed files the content itself is never revealed — only
//! the drop IDs (BLAKE3 of each drop's plaintext) and slice ranges.
//!
//! ## Limits
//!
//! - **Root anchor.** The manifest does not commit a root-inode
//!   pointer: readers infer the root as the unique unreferenced
//!   directory inode. A verifier holding only the root cannot prove
//!   that uniqueness, so the path is anchored at the proof's
//!   `root_inode`. Proofs produced by `limni prove` use the image's
//!   reader-derived root.
//! - **Slice-backed content digest.** The manifest commits per-drop
//!   IDs, not `BLAKE3(whole file content)`. For a slice-backed file a
//!   `hash-prefix` predicate checks the prover-supplied
//!   `content_hash`. For inline files the digest is recomputed from
//!   the committed inline bytes. A `size<=N` predicate is checked
//!   against the committed inode record and is sound without ZK.
//! - **Hash prefix width.** Prefixes are byte-aligned (`hash-prefix=`
//!   takes an even-length hex string, 1..=32 bytes).

use std::collections::{BTreeMap, HashMap};

use limnifs_format::{DropId, ManifestRoot};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::cursor::ManifestCursor;
use crate::directory_node::{parse_directory_node, DirectoryNode};
use crate::error::CoreError;
use crate::inode::{parse_inode, ContentHandle, Inode, SliceRef};
use crate::merkle::{compute_merkle_root, hash_section, SectionHashes};
use crate::metadata::{dir_node_hash, parse_metadata_blob};

/// Proof JSON schema version.
pub const PROOF_VERSION: u8 = 1;

/// BLAKE3 chunk width (1024 bytes) used by the metadata-blob
/// inclusion tree.
const CHUNK_LEN: usize = blake3::CHUNK_LEN;

// ---------------------------------------------------------------------
// Hex-codec helpers (proof JSON is hex, not JSON byte arrays)
// ---------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(format!("invalid hex digit {:?}", other as char)),
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("hex string has odd length {}", s.len()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hash32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", s.len()));
    }
    let bytes = decode_hex(s)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::hex_encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        super::decode_hex(&s).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------
// Proof schema types
// ---------------------------------------------------------------------

/// 32-byte hash serialized as a 64-character lowercase hex string.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct Hash32([u8; 32]);

impl Hash32 {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Hash32 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<Hash32> for [u8; 32] {
    fn from(hash: Hash32) -> Self {
        hash.0
    }
}

impl std::fmt::Display for Hash32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex_encode(&self.0))
    }
}

impl Serialize for Hash32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex_encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        decode_hash32(&s)
            .map(Hash32)
            .map_err(serde::de::Error::custom)
    }
}

/// The ten manifest section hashes, in the fixed
/// [`crate::merkle::compute_merkle_root`] slot order.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct SectionHashProof {
    pub metadata: Hash32,
    pub format_header: Hash32,
    pub feature_flags: Hash32,
    pub metadata_reference: Hash32,
    pub slab_index: Hash32,
    pub crypto_params: Hash32,
    pub ec_params: Hash32,
    pub dms_policy: Hash32,
    pub delta_linkage: Hash32,
    pub history: Hash32,
}

impl SectionHashProof {
    fn from_section_hashes(hashes: &SectionHashes) -> Self {
        Self {
            metadata: Hash32::from(hashes.metadata),
            format_header: Hash32::from(hashes.format_header),
            feature_flags: Hash32::from(hashes.feature_flags),
            metadata_reference: Hash32::from(hashes.metadata_reference),
            slab_index: Hash32::from(hashes.slab_index),
            crypto_params: Hash32::from(hashes.crypto_params),
            ec_params: Hash32::from(hashes.ec_params),
            dms_policy: Hash32::from(hashes.dms_policy),
            delta_linkage: Hash32::from(hashes.delta_linkage),
            history: Hash32::from(hashes.history),
        }
    }

    fn to_section_hashes(&self) -> SectionHashes {
        SectionHashes {
            metadata: *self.metadata.as_bytes(),
            format_header: *self.format_header.as_bytes(),
            feature_flags: *self.feature_flags.as_bytes(),
            metadata_reference: *self.metadata_reference.as_bytes(),
            slab_index: *self.slab_index.as_bytes(),
            crypto_params: *self.crypto_params.as_bytes(),
            ec_params: *self.ec_params.as_bytes(),
            dms_policy: *self.dms_policy.as_bytes(),
            delta_linkage: *self.delta_linkage.as_bytes(),
            history: *self.history.as_bytes(),
        }
    }
}

/// Byte range of one metadata-blob record (offset into the
/// uncompressed blob, byte length).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct RecordSpan {
    pub offset: u64,
    pub len: u32,
}

/// One revealed BLAKE3 leaf chunk of an uncompressed blob (the
/// metadata blob or a drop plaintext) plus the sibling chaining
/// values (leaf-to-root order) that authenticate it against
/// `BLAKE3(blob)`.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct ChunkProof {
    /// Byte offset of the chunk in the uncompressed blob
    /// (a multiple of 1024).
    pub offset: u64,
    /// Chunk byte length (`<= 1024`; shorter only for the final chunk).
    pub length: u32,
    /// The chunk's plaintext bytes, hex-encoded.
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
    /// BLAKE3 chaining values of sibling subtrees, bottom-up.
    pub siblings: Vec<Hash32>,
}

/// One directory step of the path witness.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct PathStep {
    /// Entry name in the parent directory.
    pub name: String,
    /// Inode number of the parent directory.
    pub parent_inode: u64,
    /// Inode number the entry references.
    pub child_inode: u64,
    /// Span of the parent's directory node record.
    pub dir_node_span: RecordSpan,
    /// Span of the child inode record.
    pub child_inode_span: RecordSpan,
}

/// Shared-inline table witness: the table's count field plus the
/// entries `0..=index` needed to resolve a deduplicated inline file.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct SharedInlineWitness {
    /// Blob offset of the `u32` shared-inline entry count.
    pub table_offset: u64,
    /// Value of that count field.
    pub entry_count: u32,
    /// Spans of entries `0..=index` (each covers the `u32` length
    /// prefix plus the entry bytes), contiguous from `table_offset + 4`.
    pub entry_spans: Vec<RecordSpan>,
}

/// The metadata-blob records the verifier needs to replay the path.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct PathWitness {
    /// Span of the root directory inode record.
    pub root_inode_span: RecordSpan,
    /// Directory steps from the root to the target.
    pub steps: Vec<PathStep>,
    /// Present only when the target inode is a shared-inline file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_inline: Option<SharedInlineWitness>,
}

/// One slice of a slice-backed file.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct SliceStatement {
    pub file_byte_start: u64,
    pub file_byte_end: u64,
    /// Drop identity in multihash text form (`b3:<base32>`).
    pub drop_id: String,
    pub drop_byte_start: u32,
    pub drop_byte_len: u32,
}

/// What the committed inode says about the file's content.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContentStatement {
    /// Inline content (≤ the inline threshold). `digest` is
    /// `BLAKE3(content)`, recomputable from the committed bytes.
    Inline { size: u64, digest: Hash32 },
    /// Slice map: file ranges mapped to whole or partial drops. The
    /// drop IDs commit to each drop's plaintext.
    Slices { slices: Vec<SliceStatement> },
}

/// The claimed stat statement for the target inode. The verifier
/// recomputes every field from the committed inode record and
/// rejects any mismatch.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct InodeStatement {
    pub number: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub nlink: u32,
    pub size: u64,
    pub content: ContentStatement,
}

/// Proof that a regular file exists at `path` in the image identified
/// by `root`.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct MembershipProof {
    pub version: u8,
    /// The manifest root the proof binds to (64-char hex).
    pub root: Hash32,
    /// The ten manifest section hashes that recompute `root`.
    pub section_hashes: SectionHashProof,
    /// Canonical absolute path of the proved file (e.g. `/a/b.txt`).
    pub path: String,
    /// Root directory inode number used to anchor the path.
    pub root_inode: u64,
    /// Stat + content statement of the target inode.
    pub inode: InodeStatement,
    /// Offsets of the metadata records needed to replay the path.
    pub witness: PathWitness,
    /// Length in bytes of the uncompressed metadata blob.
    pub metadata_blob_len: u64,
    /// Revealed metadata-blob chunks with their BLAKE3 inclusion paths.
    pub chunks: Vec<ChunkProof>,
}

/// A simple predicate over the proved file.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Predicate {
    /// `size(path) <= max`.
    SizeLe { max: u64 },
    /// `BLAKE3(content)` begins with `prefix` (1..=32 bytes).
    HashPrefix {
        #[serde(with = "hex_bytes")]
        prefix: Vec<u8>,
    },
}

impl Predicate {
    /// Parse the CLI spelling `size<=N` or `hash-prefix=<hex>`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Corrupt`] for an unknown or malformed
    /// predicate.
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix("size<=") {
            let max = rest.trim().parse::<u64>().map_err(|_| CoreError::Corrupt {
                reason: format!("invalid size predicate {s:?}: expected size<=<u64>"),
            })?;
            Ok(Self::SizeLe { max })
        } else if let Some(rest) = s.strip_prefix("hash-prefix=") {
            let prefix = decode_hex(rest.trim()).map_err(|reason| CoreError::Corrupt {
                reason: format!("invalid hash-prefix predicate {s:?}: {reason}"),
            })?;
            let predicate = Self::HashPrefix { prefix };
            predicate.validate()?;
            Ok(predicate)
        } else {
            Err(CoreError::Corrupt {
                reason: format!("unknown predicate {s:?}: expected size<=N or hash-prefix=<hex>"),
            })
        }
    }

    /// Structural validation (a hash prefix must be 1..=32 bytes).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Corrupt`] for an empty or over-long prefix.
    pub fn validate(&self) -> Result<(), CoreError> {
        match self {
            Self::SizeLe { .. } => Ok(()),
            Self::HashPrefix { prefix } => {
                if prefix.is_empty() || prefix.len() > 32 {
                    return Err(CoreError::Corrupt {
                        reason: format!(
                            "hash-prefix length must be 1..=32 bytes, got {}",
                            prefix.len()
                        ),
                    });
                }
                Ok(())
            }
        }
    }

    /// The CLI spelling of this predicate.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::SizeLe { max } => format!("size<={max}"),
            Self::HashPrefix { prefix } => format!("hash-prefix={}", hex_encode(prefix)),
        }
    }
}

impl std::fmt::Display for Predicate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

/// Proof of a path's membership plus one or more predicates on it.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct PredicateProof {
    pub version: u8,
    pub membership: MembershipProof,
    pub predicates: Vec<Predicate>,
    /// Digest the `hash-prefix` predicates were evaluated against:
    /// recomputed for inline files, prover-supplied for slice-backed
    /// files (the manifest commits per-drop IDs, not a whole-file
    /// content digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<Hash32>,
}

/// One drop's plaintext-chunk inclusion proofs for a [`RangeProof`].
///
/// The revealed 1 KiB BLAKE3 leaf chunks of the drop plaintext cover
/// every drop byte the requested file range touches, authenticated by
/// their chaining-value paths up to `BLAKE3(drop_plaintext)` — the
/// drop's identity, which the file's committed slice map references.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct DropProof {
    /// Drop identity in multihash text form (`b3:<base32>`), matching
    /// the committed slice statement's `drop_id`.
    pub drop_id: String,
    /// Byte length of the drop's full plaintext (the BLAKE3 tree's
    /// input length).
    pub plaintext_len: u64,
    /// Revealed leaf chunks of the drop plaintext with their sibling
    /// chaining values (bottom-up).
    pub chunks: Vec<ChunkProof>,
}

/// Proof of the bytes in `[offset, offset + length)` of the regular
/// file at `path` in the image identified by `root`.
///
/// The chain the verifier checks:
///
/// 1. [`RangeProof::membership`] — the manifest root commits the
///    section hashes; the metadata slot commits the revealed metadata
///    chunks; the replayed path resolves to the target inode whose
///    statement carries the file's committed inline content or slice
///    map (with drop IDs).
/// 2. For a slice-backed file, each [`DropProof`] proves the revealed
///    chunks are part of the drop plaintext whose BLAKE3 equals the
///    drop ID the slice map commits for that drop.
/// 3. The requested bytes are cut from those verified chunks; an
///    inline file needs no drop proofs — its content is already in
///    the revealed metadata chunks.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct RangeProof {
    pub version: u8,
    /// Membership proof for the file: path, inode statement, and the
    /// committed inline content or slice map.
    pub membership: MembershipProof,
    /// Start byte offset of the proved range in the file.
    pub offset: u64,
    /// Byte length of the proved range.
    pub length: u64,
    /// One drop proof per drop referenced by the slices the range
    /// intersects (empty for inline files), in slice-map order.
    pub drops: Vec<DropProof>,
}

impl RangeProof {
    /// The manifest root the proof claims to bind to.
    #[must_use]
    pub fn declared_root(&self) -> ManifestRoot {
        ManifestRoot::from_bytes(*self.membership.root.as_bytes())
    }
}

/// Result of verifying a [`RangeProof`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedRange {
    pub membership: VerifiedMembership,
    /// Start byte offset of the proved range in the file.
    pub offset: u64,
    /// Byte length of the proved range.
    pub length: u64,
    /// The verified bytes of `[offset, offset + length)`.
    pub bytes: Vec<u8>,
}

/// Either proof kind, as serialized by `limni prove`.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(tag = "proof_type", rename_all = "snake_case")]
pub enum Proof {
    Membership(MembershipProof),
    Predicate(PredicateProof),
}

impl Proof {
    /// The manifest root the proof claims to bind to.
    #[must_use]
    pub fn declared_root(&self) -> ManifestRoot {
        let bytes = match self {
            Self::Membership(proof) => *proof.root.as_bytes(),
            Self::Predicate(proof) => *proof.membership.root.as_bytes(),
        };
        ManifestRoot::from_bytes(bytes)
    }
}

/// Result of verifying a [`MembershipProof`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerifiedMembership {
    pub path: String,
    #[serde(with = "crate::serde_hex::manifest_root_hex")]
    pub root: ManifestRoot,
    pub inode_number: u64,
    pub size: u64,
    /// `BLAKE3(content)` recomputed from committed inline bytes;
    /// `None` for slice-backed files.
    pub content_digest: Option<Hash32>,
    /// Drop IDs referenced by the file's slice map (empty for inline;
    /// hex strings in JSON).
    #[serde(with = "crate::serde_hex::drop_id_vec_hex")]
    pub drop_ids: Vec<DropId>,
}

/// Result of verifying a [`PredicateProof`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerifiedPredicate {
    pub membership: VerifiedMembership,
    pub predicates: Vec<Predicate>,
    /// The digest the `hash-prefix` predicates were checked against.
    pub content_digest: Option<Hash32>,
}

/// Result of verifying either proof kind.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "proof_type", rename_all = "snake_case")]
pub enum VerifiedProof {
    Membership(VerifiedMembership),
    Predicate(VerifiedPredicate),
}

/// Parse a manifest root from 64-character hex or the multihash text
/// form `b3:<base32>`.
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] for malformed input.
pub fn parse_root_text(s: &str) -> Result<ManifestRoot, CoreError> {
    let trimmed = s.trim();
    if let Some(id) = DropId::parse_text(trimmed) {
        return Ok(ManifestRoot::from_bytes(*id.as_bytes()));
    }
    let bytes = decode_hex(trimmed).map_err(|reason| CoreError::Corrupt {
        reason: format!("invalid manifest root {s:?}: {reason}"),
    })?;
    if bytes.len() != 32 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "invalid manifest root {s:?}: expected 32 bytes, got {}",
                bytes.len()
            ),
        });
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(ManifestRoot::from_bytes(out))
}

// ---------------------------------------------------------------------
// BLAKE3 tree inclusion proofs over uncompressed blobs
// ---------------------------------------------------------------------

/// One node of the canonical BLAKE3 tree over a blob, with its
/// non-root chaining value computed once. Building the tree is O(n)
/// in the blob length; collecting one leaf's sibling CVs is then O(log
/// n), so revealing k leaf chunks costs O(n + k log n) rather than
/// re-hashing the blob per chunk.
struct Subtree {
    start: usize,
    cv: [u8; 32],
    children: Option<(Box<Subtree>, Box<Subtree>)>,
}

impl Subtree {
    fn build(blob: &[u8], start: usize, len: usize) -> Self {
        use blake3::hazmat::{merge_subtrees_non_root, HasherExt, Mode};
        if len <= CHUNK_LEN {
            let mut hasher = blake3::Hasher::new();
            let _ = hasher.set_input_offset(start as u64);
            hasher.update(&blob[start..start + len]);
            return Self {
                start,
                cv: hasher.finalize_non_root(),
                children: None,
            };
        }
        let left_len = blake3::hazmat::left_subtree_len(len as u64) as usize;
        let left = Self::build(blob, start, left_len);
        let right = Self::build(blob, start + left_len, len - left_len);
        let cv = merge_subtrees_non_root(&left.cv, &right.cv, Mode::Hash);
        Self {
            start,
            cv,
            children: Some((Box::new(left), Box::new(right))),
        }
    }

    /// Push the sibling chaining values for the chunk at
    /// `target_offset` (a blob byte offset), leaf-to-root.
    fn collect_siblings(&self, target_offset: usize, out: &mut Vec<[u8; 32]>) {
        let Some((left, right)) = &self.children else {
            return;
        };
        if target_offset < right.start {
            left.collect_siblings(target_offset, out);
            out.push(right.cv);
        } else {
            right.collect_siblings(target_offset, out);
            out.push(left.cv);
        }
    }
}

/// Build leaf-chunk inclusion proofs for the requested chunk indices
/// of `blob`, in the requested order.
fn build_chunk_proofs(blob: &[u8], chunk_indices: &[usize]) -> Vec<ChunkProof> {
    if chunk_indices.is_empty() {
        return Vec::new();
    }
    let total = blob.len();
    // A single-chunk blob (including the empty blob) carries no siblings.
    let tree = (total > CHUNK_LEN).then(|| Subtree::build(blob, 0, total));
    chunk_indices
        .iter()
        .map(|&chunk_index| {
            let offset = chunk_index * CHUNK_LEN;
            let length = (total - offset).min(CHUNK_LEN);
            let mut siblings = Vec::new();
            if let Some(tree) = &tree {
                tree.collect_siblings(offset, &mut siblings);
            }
            ChunkProof {
                offset: offset as u64,
                length: length as u32,
                data: blob[offset..offset + length].to_vec(),
                siblings: siblings.into_iter().map(Hash32::from).collect(),
            }
        })
        .collect()
}

fn build_chunk_proof(blob: &[u8], chunk_index: usize) -> ChunkProof {
    let mut proofs = build_chunk_proofs(blob, &[chunk_index]);
    proofs
        .pop()
        .expect("one requested chunk index yields one proof")
}

fn verify_chunk_inclusion(
    blob_hash: &[u8; 32],
    blob_len: u64,
    chunk: &ChunkProof,
) -> Result<(), CoreError> {
    use blake3::hazmat::{merge_subtrees_non_root, merge_subtrees_root, HasherExt, Mode};
    let chunk_len = CHUNK_LEN as u64;
    if blob_len == 0 {
        return Err(CoreError::Corrupt {
            reason: "blob length is zero".into(),
        });
    }
    if chunk.offset % chunk_len != 0 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "chunk offset {} is not a multiple of {CHUNK_LEN}",
                chunk.offset
            ),
        });
    }
    if chunk.offset >= blob_len {
        return Err(CoreError::Corrupt {
            reason: format!(
                "chunk offset {} is outside blob length {blob_len}",
                chunk.offset
            ),
        });
    }
    let expected_len = (blob_len - chunk.offset).min(chunk_len);
    if u64::from(chunk.length) != expected_len || chunk.data.len() as u64 != expected_len {
        return Err(CoreError::Corrupt {
            reason: format!(
                "chunk at offset {} has length {} but the blob layout requires {expected_len}",
                chunk.offset, chunk.length
            ),
        });
    }
    if blob_len <= chunk_len {
        if chunk.offset != 0 || !chunk.siblings.is_empty() {
            return Err(CoreError::Corrupt {
                reason: "single-chunk blob proof must carry offset 0 and no siblings".into(),
            });
        }
        if hash_section(&chunk.data) != *blob_hash {
            return Err(CoreError::Corrupt {
                reason: "single-chunk blob hash mismatch".into(),
            });
        }
        return Ok(());
    }
    let mut cv = {
        let mut hasher = blake3::Hasher::new();
        let _ = hasher.set_input_offset(chunk.offset);
        hasher.update(&chunk.data);
        hasher.finalize_non_root()
    };
    // The canonical tree path from the root down to this leaf chunk.
    let mut directions: Vec<bool> = Vec::new();
    let mut start = 0u64;
    let mut len = blob_len;
    while len > chunk_len {
        let left_len = blake3::hazmat::left_subtree_len(len);
        if chunk.offset < start + left_len {
            directions.push(false);
            len = left_len;
        } else {
            directions.push(true);
            start += left_len;
            len -= left_len;
        }
    }
    if start != chunk.offset {
        return Err(CoreError::Corrupt {
            reason: format!(
                "chunk offset {} is not a leaf of the BLAKE3 tree for blob length {blob_len}",
                chunk.offset
            ),
        });
    }
    if chunk.siblings.len() != directions.len() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "chunk at offset {} carries {} siblings, expected {}",
                chunk.offset,
                chunk.siblings.len(),
                directions.len()
            ),
        });
    }
    let last = chunk.siblings.len() - 1;
    for (i, sibling) in chunk.siblings.iter().enumerate() {
        let target_is_right = directions[last - i];
        let sibling_cv = *sibling.as_bytes();
        let (left, right) = if target_is_right {
            (sibling_cv, cv)
        } else {
            (cv, sibling_cv)
        };
        cv = if i == last {
            *merge_subtrees_root(&left, &right, Mode::Hash).as_bytes()
        } else {
            merge_subtrees_non_root(&left, &right, Mode::Hash)
        };
    }
    if cv != *blob_hash {
        return Err(CoreError::Corrupt {
            reason: format!(
                "chunk at offset {} does not hash into the expected root",
                chunk.offset
            ),
        });
    }
    Ok(())
}

fn verify_chunks<'a>(
    blob_len: u64,
    blob_hash: &[u8; 32],
    chunks: &'a [ChunkProof],
) -> Result<BTreeMap<u64, &'a ChunkProof>, CoreError> {
    let mut map = BTreeMap::new();
    for chunk in chunks {
        verify_chunk_inclusion(blob_hash, blob_len, chunk)?;
        if map.insert(chunk.offset, chunk).is_some() {
            return Err(CoreError::Corrupt {
                reason: format!("duplicate chunk at offset {}", chunk.offset),
            });
        }
    }
    Ok(map)
}

/// Read `span` out of the revealed chunks, requiring every covering
/// chunk to be present and contiguous.
fn read_span(chunks: &BTreeMap<u64, &ChunkProof>, span: RecordSpan) -> Result<Vec<u8>, CoreError> {
    let chunk_len = CHUNK_LEN as u64;
    if span.len == 0 {
        return Ok(Vec::new());
    }
    let end = span
        .offset
        .checked_add(u64::from(span.len))
        .ok_or_else(|| CoreError::Corrupt {
            reason: "record span overflows u64".into(),
        })?;
    let mut out = Vec::new();
    let mut pos = span.offset;
    while pos < end {
        let chunk_start = (pos / chunk_len) * chunk_len;
        let chunk = chunks.get(&chunk_start).ok_or_else(|| CoreError::Corrupt {
            reason: format!("proof does not reveal chunk at offset {chunk_start}"),
        })?;
        let in_chunk = usize::try_from(pos - chunk_start).expect("offset within chunk fits usize");
        if in_chunk >= chunk.data.len() {
            return Err(CoreError::Corrupt {
                reason: "record span starts past the end of a revealed chunk".into(),
            });
        }
        let remaining_in_chunk = chunk.data.len() - in_chunk;
        let remaining_in_span = usize::try_from(end - pos).unwrap_or(usize::MAX);
        let take = remaining_in_chunk.min(remaining_in_span);
        out.extend_from_slice(&chunk.data[in_chunk..in_chunk + take]);
        pos += take as u64;
    }
    Ok(out)
}

fn parse_inode_exact(bytes: &[u8]) -> Result<Inode, CoreError> {
    let mut cursor = ManifestCursor::new(bytes);
    let inode = parse_inode(&mut cursor)?;
    if cursor.position() != bytes.len() {
        return Err(CoreError::Corrupt {
            reason: "inode record span does not match the parsed record length".into(),
        });
    }
    Ok(inode)
}

// ---------------------------------------------------------------------
// Metadata blob scanner + proof generation
// ---------------------------------------------------------------------

struct DirNodeEntry {
    node: DirectoryNode,
    span: RecordSpan,
}

struct SharedEntry {
    span: RecordSpan,
    data: Vec<u8>,
}

struct SharedTable {
    offset: u64,
    count: u32,
    entries: Vec<SharedEntry>,
}

struct BlobLayout {
    inodes: HashMap<u64, RecordSpan>,
    dir_nodes: HashMap<[u8; 32], DirNodeEntry>,
    shared_inline: Option<SharedTable>,
}

/// Walk the metadata blob exactly as `parse_metadata_blob` does,
/// recording every inode record, directory node record, and shared
/// inline table entry span.
fn scan_blob(blob: &[u8]) -> Result<BlobLayout, CoreError> {
    let mut cursor = ManifestCursor::new(blob);
    let inode_count = cursor.read_u32_le()?;
    let mut inodes: HashMap<u64, RecordSpan> = HashMap::new();
    for _ in 0..inode_count {
        let start = cursor.position();
        let inode = parse_inode(&mut cursor)?;
        let end = cursor.position();
        let span = RecordSpan {
            offset: start as u64,
            len: (end - start) as u32,
        };
        inodes.entry(inode.number).or_insert(span);
    }
    let dir_node_count = cursor.read_u32_le()?;
    let mut dir_nodes: HashMap<[u8; 32], DirNodeEntry> = HashMap::new();
    for _ in 0..dir_node_count {
        let start = cursor.position();
        let node = parse_directory_node(&mut cursor)?;
        let end = cursor.position();
        let hash = dir_node_hash(&node.entries);
        let span = RecordSpan {
            offset: start as u64,
            len: (end - start) as u32,
        };
        dir_nodes.entry(hash).or_insert(DirNodeEntry { node, span });
    }
    let shared_inline = if cursor.remaining_len() >= 4 {
        let table_offset = cursor.position() as u64;
        let count = cursor.read_u32_le()?;
        let count_us = usize::try_from(count).map_err(|_| CoreError::Corrupt {
            reason: format!("shared inline count {count} exceeds usize"),
        })?;
        let min_bytes = count_us.checked_mul(4).ok_or_else(|| CoreError::Corrupt {
            reason: "shared inline count overflows usize".into(),
        })?;
        if cursor.remaining_len() < min_bytes {
            return Err(CoreError::TooShort {
                have: cursor.remaining_len(),
                need: min_bytes,
            });
        }
        let mut entries = Vec::with_capacity(count_us);
        for _ in 0..count_us {
            let start = cursor.position();
            let data_len = cursor.read_u32_le()?;
            let data_len_us = usize::try_from(data_len).map_err(|_| CoreError::Corrupt {
                reason: format!("shared inline entry len {data_len} exceeds usize"),
            })?;
            if data_len > crate::inode::DEFAULT_INLINE_DATA_MAX_BYTES {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "shared inline entry len {data_len} exceeds ceiling {}",
                        crate::inode::DEFAULT_INLINE_DATA_MAX_BYTES
                    ),
                });
            }
            let data = cursor.read_n_owned(data_len_us)?;
            let end = cursor.position();
            entries.push(SharedEntry {
                span: RecordSpan {
                    offset: start as u64,
                    len: (end - start) as u32,
                },
                data,
            });
        }
        Some(SharedTable {
            offset: table_offset,
            count,
            entries,
        })
    } else {
        None
    };
    Ok(BlobLayout {
        inodes,
        dir_nodes,
        shared_inline,
    })
}

fn split_path(path: &str) -> Result<Vec<String>, CoreError> {
    if path.contains('\0') {
        return Err(CoreError::Corrupt {
            reason: format!("invalid path {path:?}: contains a NUL byte"),
        });
    }
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut components = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(CoreError::Corrupt {
                reason: format!("invalid path {path:?}: empty, '.' or '..' component"),
            });
        }
        components.push(component.to_owned());
    }
    Ok(components)
}

fn canonical_path(components: &[String]) -> String {
    if components.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", components.join("/"))
    }
}

fn span_slice(blob: &[u8], span: RecordSpan) -> Result<&[u8], CoreError> {
    let start = usize::try_from(span.offset).map_err(|_| CoreError::Corrupt {
        reason: format!("record offset {} exceeds usize", span.offset),
    })?;
    let len = usize::try_from(span.len).map_err(|_| CoreError::Corrupt {
        reason: format!("record length {} exceeds usize", span.len),
    })?;
    let end = start.checked_add(len).ok_or_else(|| CoreError::Corrupt {
        reason: "record span overflows usize".into(),
    })?;
    blob.get(start..end).ok_or_else(|| CoreError::Corrupt {
        reason: format!(
            "record span {}..{end} exceeds metadata blob length {}",
            span.offset,
            blob.len()
        ),
    })
}

fn slice_statement(slice: &SliceRef) -> SliceStatement {
    SliceStatement {
        file_byte_start: slice.file_byte_start,
        file_byte_end: slice.file_byte_end,
        drop_id: slice.drop_id.to_text(),
        drop_byte_start: slice.drop_byte_start,
        drop_byte_len: slice.drop_byte_len,
    }
}

/// Generate a [`MembershipProof`] for the regular file at `path`.
///
/// `manifest` is the full `.lim` manifest bytes; `blob` is the
/// **uncompressed** metadata blob (inline bytes as the reader
/// decompresses them, or the external metadata sidecar). The blob's
/// BLAKE3 must equal the manifest's metadata slot — a proof generator
/// never signs off on a mismatched blob.
///
/// # Errors
///
/// Returns [`CoreError`] if the manifest is malformed, the blob does
/// not match the manifest's metadata hash, the path does not resolve
/// to a regular file, or the blob does not lay out as a valid
/// metadata blob.
#[allow(clippy::too_many_lines)]
pub fn prove_membership(
    manifest: &[u8],
    blob: &[u8],
    path: &str,
) -> Result<MembershipProof, CoreError> {
    let hashes = crate::verify::section_hashes(manifest)?;
    let blob_digest = hash_section(blob);
    if blob_digest != hashes.metadata {
        return Err(CoreError::Corrupt {
            reason: format!(
                "metadata blob hash {} does not match the manifest metadata slot {}",
                hex_encode(&blob_digest),
                hex_encode(&hashes.metadata)
            ),
        });
    }
    let root = compute_merkle_root(&hashes);
    let layout = scan_blob(blob)?;
    let parsed = parse_metadata_blob(&mut ManifestCursor::new(blob))?;
    let root_inode_number = parsed
        .root_inode_number()
        .ok_or_else(|| CoreError::Corrupt {
            reason: "metadata blob has no unique root inode".into(),
        })?;
    let components = split_path(path)?;
    if components.is_empty() {
        return Err(CoreError::Corrupt {
            reason: format!("path {path:?} names the root directory, not a regular file"),
        });
    }
    let root_inode_span =
        *layout
            .inodes
            .get(&root_inode_number)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("root inode {root_inode_number} missing from metadata blob"),
            })?;
    let mut current = parse_inode_exact(span_slice(blob, root_inode_span)?)?;
    if current.number != root_inode_number {
        return Err(CoreError::Corrupt {
            reason: format!(
                "root inode span parsed inode {} instead of {root_inode_number}",
                current.number
            ),
        });
    }
    let mut steps = Vec::new();
    for component in &components {
        let dir_hash = match &current.content_handle {
            ContentHandle::Directory(hash) => *hash,
            _ => {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "path component {component:?}: inode {} is not a directory",
                        current.number
                    ),
                })
            }
        };
        let dir_entry = layout
            .dir_nodes
            .get(&dir_hash)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!(
                    "path component {component:?}: directory node {} missing",
                    hex_encode(&dir_hash)
                ),
            })?;
        let entry = dir_entry
            .node
            .entries
            .iter()
            .find(|entry| entry.name == *component)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("path {path:?}: no such file or directory (missing {component:?})"),
            })?;
        let child_number = entry.inode_number;
        let child_span = *layout
            .inodes
            .get(&child_number)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("path component {component:?}: inode {child_number} missing"),
            })?;
        let child = parse_inode_exact(span_slice(blob, child_span)?)?;
        if child.number != child_number {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "inode span and directory entry disagree: parsed {} vs entry {child_number}",
                    child.number
                ),
            });
        }
        steps.push(PathStep {
            name: component.clone(),
            parent_inode: current.number,
            child_inode: child_number,
            dir_node_span: dir_entry.span,
            child_inode_span: child_span,
        });
        current = child;
    }
    if !current.is_regular() {
        return Err(CoreError::Corrupt {
            reason: format!("path {path:?} is not a regular file"),
        });
    }
    let (inline_data, shared_inline): (Option<Vec<u8>>, Option<SharedInlineWitness>) =
        match &current.content_handle {
            ContentHandle::InlineData(data) => (Some(data.clone()), None),
            ContentHandle::SharedInline(index) => {
                let table = layout.shared_inline.as_ref().ok_or_else(|| CoreError::Corrupt {
                    reason: "inode references a shared inline entry but the blob has no shared table"
                        .into(),
                })?;
                if *index >= table.entries.len() {
                    return Err(CoreError::Corrupt {
                        reason: format!(
                            "shared inline index {index} out of range (table has {} entries)",
                            table.entries.len()
                        ),
                    });
                }
                let witness = SharedInlineWitness {
                    table_offset: table.offset,
                    entry_count: table.count,
                    entry_spans: table.entries[..=*index]
                        .iter()
                        .map(|entry| entry.span)
                        .collect(),
                };
                (Some(table.entries[*index].data.clone()), Some(witness))
            }
            ContentHandle::SliceMap(_) => (None, None),
            _ => {
                return Err(CoreError::Corrupt {
                    reason: format!("path {path:?}: unsupported regular-file content handle"),
                })
            }
        };
    let (size, content_statement) = match (&current.content_handle, &inline_data) {
        (ContentHandle::SliceMap(slices), _) => (
            current.file_len(),
            ContentStatement::Slices {
                slices: slices.iter().map(slice_statement).collect(),
            },
        ),
        (_, Some(data)) => (
            data.len() as u64,
            ContentStatement::Inline {
                size: data.len() as u64,
                digest: Hash32::from(hash_section(data)),
            },
        ),
        _ => {
            return Err(CoreError::Corrupt {
                reason: format!("path {path:?}: regular file has no inline or slice content"),
            })
        }
    };
    let mut spans: Vec<RecordSpan> = Vec::new();
    spans.push(root_inode_span);
    for step in &steps {
        spans.push(step.dir_node_span);
        spans.push(step.child_inode_span);
    }
    if let Some(shared) = &shared_inline {
        spans.push(RecordSpan {
            offset: shared.table_offset,
            len: 4,
        });
        spans.extend(shared.entry_spans.iter().copied());
    }
    let mut chunk_indices: Vec<usize> = Vec::new();
    for span in &spans {
        if span.len == 0 {
            continue;
        }
        let start = usize::try_from(span.offset).map_err(|_| CoreError::Corrupt {
            reason: format!("record offset {} exceeds usize", span.offset),
        })?;
        let len = usize::try_from(span.len).map_err(|_| CoreError::Corrupt {
            reason: format!("record length {} exceeds usize", span.len),
        })?;
        let end = start.checked_add(len).ok_or_else(|| CoreError::Corrupt {
            reason: "record span overflows usize".into(),
        })?;
        if end > blob.len() {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "record span {start}..{end} exceeds metadata blob length {}",
                    blob.len()
                ),
            });
        }
        let first = start / CHUNK_LEN;
        let last = (end - 1) / CHUNK_LEN;
        chunk_indices.extend(first..=last);
    }
    chunk_indices.sort_unstable();
    chunk_indices.dedup();
    let chunks = build_chunk_proofs(blob, &chunk_indices);
    Ok(MembershipProof {
        version: PROOF_VERSION,
        root: Hash32::from(*root.as_bytes()),
        section_hashes: SectionHashProof::from_section_hashes(&hashes),
        path: canonical_path(&components),
        root_inode: root_inode_number,
        inode: InodeStatement {
            number: current.number,
            mode: current.mode,
            uid: current.uid,
            gid: current.gid,
            mtime_ns: current.mtime_ns,
            ctime_ns: current.ctime_ns,
            nlink: current.nlink,
            size,
            content: content_statement,
        },
        witness: PathWitness {
            root_inode_span,
            steps,
            shared_inline,
        },
        metadata_blob_len: blob.len() as u64,
        chunks,
    })
}

/// Generate a [`PredicateProof`] for the regular file at `path`.
///
/// `content_hash` is only needed for slice-backed files when a
/// `hash-prefix` predicate is present: the manifest commits per-drop
/// IDs, not a whole-file digest, so the caller supplies
/// `BLAKE3(content)` (e.g. by reading the file from the image). For
/// inline files the digest is recomputed from the committed inline
/// bytes and any supplied value must match.
///
/// Every predicate is evaluated at generation time; a proof that would
/// fail verification is never returned.
///
/// # Errors
///
/// Returns [`CoreError`] if the membership proof fails, a predicate is
/// malformed, or a predicate does not hold.
pub fn prove_predicate(
    manifest: &[u8],
    blob: &[u8],
    path: &str,
    predicates: &[Predicate],
    content_hash: Option<[u8; 32]>,
) -> Result<PredicateProof, CoreError> {
    for predicate in predicates {
        predicate.validate()?;
    }
    let membership = prove_membership(manifest, blob, path)?;
    let digest = match &membership.inode.content {
        ContentStatement::Inline { digest, .. } => {
            if let Some(supplied) = content_hash {
                let supplied = Hash32::from(supplied);
                if supplied != *digest {
                    return Err(CoreError::Corrupt {
                        reason: format!(
                            "supplied content hash {supplied} does not match the inline content digest {digest}"
                        ),
                    });
                }
            }
            Some(*digest)
        }
        ContentStatement::Slices { .. } => content_hash.map(Hash32::from),
    };
    check_predicates(membership.inode.size, digest, predicates)?;
    Ok(PredicateProof {
        version: PROOF_VERSION,
        membership,
        predicates: predicates.to_vec(),
        content_hash: digest,
    })
}

/// Validate a file range and return its end offset `offset + length`.
fn check_range(size: u64, offset: u64, length: u64) -> Result<u64, CoreError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| CoreError::Corrupt {
            reason: format!("range offset {offset} + length {length} overflows u64"),
        })?;
    if end > size {
        return Err(CoreError::Corrupt {
            reason: format!("range [{offset}, {end}) exceeds the file size {size}"),
        });
    }
    Ok(end)
}

/// Group the drop-plaintext byte ranges the file range `[offset, end)`
/// touches by drop ID (first-appearance order in the slice map). Each
/// entry is one drop's `[start, end)` drop-plaintext ranges.
fn range_drop_spans(
    slices: &[SliceStatement],
    offset: u64,
    end: u64,
) -> Result<Vec<(String, Vec<(u64, u64)>)>, CoreError> {
    let mut out: Vec<(String, Vec<(u64, u64)>)> = Vec::new();
    if offset == end {
        return Ok(out);
    }
    for slice in slices {
        if slice.file_byte_end <= offset || slice.file_byte_start >= end {
            continue;
        }
        let from_abs = offset.max(slice.file_byte_start);
        let to_abs = end.min(slice.file_byte_end);
        let delta = from_abs - slice.file_byte_start;
        let drop_start = u64::from(slice.drop_byte_start) + delta;
        let drop_end = drop_start + (to_abs - from_abs);
        let slice_drop_end = u64::from(slice.drop_byte_start) + u64::from(slice.drop_byte_len);
        if drop_end > slice_drop_end {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "file range [{offset}, {end}) exceeds the slice's drop extent for {}",
                    slice.drop_id
                ),
            });
        }
        match out.iter_mut().find(|(id, _)| *id == slice.drop_id) {
            Some((_, ranges)) => ranges.push((drop_start, drop_end)),
            None => out.push((slice.drop_id.clone(), vec![(drop_start, drop_end)])),
        }
    }
    Ok(out)
}

/// The distinct leaf-chunk indices (in a blob of `blob_len` bytes) that
/// cover the given `[start, end)` ranges.
fn covering_chunk_indices(blob_len: u64, ranges: &[(u64, u64)]) -> Result<Vec<usize>, CoreError> {
    let chunk_len = CHUNK_LEN as u64;
    let mut indices: Vec<usize> = Vec::new();
    for (start, end) in ranges {
        if start == end {
            continue;
        }
        if *end > blob_len {
            return Err(CoreError::Corrupt {
                reason: format!("range [{start}, {end}) exceeds blob length {blob_len}"),
            });
        }
        let first = usize::try_from(start / chunk_len).map_err(|_| CoreError::Corrupt {
            reason: format!("chunk index for offset {start} exceeds usize"),
        })?;
        let last = usize::try_from((end - 1) / chunk_len).map_err(|_| CoreError::Corrupt {
            reason: format!("chunk index for offset {} exceeds usize", end - 1),
        })?;
        indices.extend(first..=last);
    }
    indices.sort_unstable();
    indices.dedup();
    Ok(indices)
}

/// Generate a [`RangeProof`] for the bytes in `[offset, offset + length)`
/// of the regular file at `path`.
///
/// `drop_plaintext` returns the full plaintext of the drop identified
/// by its 32-byte ID (e.g. from `ImageReader::decoded`); it is called
/// once per distinct drop the range touches — never for an inline
/// file, whose content is already in the metadata chunk the
/// membership proof reveals. A supplied plaintext whose BLAKE3 does
/// not equal the drop ID is rejected: a proof generator never signs
/// off on mislabeled data.
///
/// The proof reveals only the 1 KiB BLAKE3 leaf chunks of each
/// covering drop that the range actually touches, plus their sibling
/// chaining values.
///
/// # Errors
///
/// Returns [`CoreError`] if the membership proof fails, the range
/// overflows or exceeds the file size, a slice's drop extent is
/// inconsistent, or a drop plaintext is missing or does not hash to
/// its drop ID.
pub fn prove_range(
    manifest: &[u8],
    blob: &[u8],
    path: &str,
    offset: u64,
    length: u64,
    drop_plaintext: &dyn Fn(&[u8; 32]) -> Result<Vec<u8>, CoreError>,
) -> Result<RangeProof, CoreError> {
    let membership = prove_membership(manifest, blob, path)?;
    let end = check_range(membership.inode.size, offset, length)?;
    let mut drops = Vec::new();
    if let ContentStatement::Slices { slices } = &membership.inode.content {
        for (drop_id_text, ranges) in range_drop_spans(slices, offset, end)? {
            let drop_id = DropId::parse_text(&drop_id_text).ok_or_else(|| CoreError::Corrupt {
                reason: format!("slice statement carries an invalid drop id {drop_id_text:?}"),
            })?;
            let plaintext = drop_plaintext(drop_id.as_bytes())?;
            let actual = hash_section(&plaintext);
            if actual != *drop_id.as_bytes() {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "drop {drop_id_text} plaintext hashes to {}",
                        hex_encode(&actual)
                    ),
                });
            }
            let plaintext_len = plaintext.len() as u64;
            let chunk_indices = covering_chunk_indices(plaintext_len, &ranges)?;
            let chunks = build_chunk_proofs(&plaintext, &chunk_indices);
            drops.push(DropProof {
                drop_id: drop_id_text,
                plaintext_len,
                chunks,
            });
        }
    }
    Ok(RangeProof {
        version: PROOF_VERSION,
        membership,
        offset,
        length,
        drops,
    })
}

// ---------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------

/// Verify a [`MembershipProof`] against an expected manifest root.
///
/// # Errors
///
/// Returns [`CoreError`] if the proof's version is unsupported, the
/// section hashes do not recompute the expected root, any chunk proof
/// fails, a record span is not covered by revealed chunks, the
/// directory chain or inode statement does not match the committed
/// bytes, or the path is not a regular file.
#[allow(clippy::too_many_lines)]
pub fn verify_membership(
    expected_root: ManifestRoot,
    proof: &MembershipProof,
) -> Result<VerifiedMembership, CoreError> {
    verify_membership_with_content(expected_root, proof).map(|(membership, _)| membership)
}

/// [`verify_membership`] plus the committed inline content (for inline
/// and shared-inline files), which [`verify_range`] needs to cut the
/// requested range out of.
#[allow(clippy::too_many_lines)]
fn verify_membership_with_content(
    expected_root: ManifestRoot,
    proof: &MembershipProof,
) -> Result<(VerifiedMembership, Option<Vec<u8>>), CoreError> {
    if proof.version != PROOF_VERSION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("selective-disclosure proof version {}", proof.version),
        });
    }
    let hashes = proof.section_hashes.to_section_hashes();
    let computed_root = compute_merkle_root(&hashes);
    if proof.root.as_bytes() != computed_root.as_bytes() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "proof root {} does not match its section hashes (recomputed {})",
                proof.root,
                computed_root.to_text()
            ),
        });
    }
    if computed_root.as_bytes() != expected_root.as_bytes() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "manifest root mismatch: proof binds {}, verifier expected {}",
                computed_root.to_text(),
                expected_root.to_text()
            ),
        });
    }
    let chunks = verify_chunks(proof.metadata_blob_len, &hashes.metadata, &proof.chunks)?;
    let root_inode = parse_inode_exact(&read_span(&chunks, proof.witness.root_inode_span)?)?;
    if root_inode.number != proof.root_inode {
        return Err(CoreError::Corrupt {
            reason: format!(
                "root inode span holds inode {}, proof claims {}",
                root_inode.number, proof.root_inode
            ),
        });
    }
    if !root_inode.is_directory() {
        return Err(CoreError::Corrupt {
            reason: format!("root inode {} is not a directory", proof.root_inode),
        });
    }
    let mut current = root_inode;
    let mut names: Vec<String> = Vec::with_capacity(proof.witness.steps.len());
    for step in &proof.witness.steps {
        if step.parent_inode != current.number {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "path step {:?}: parent inode {} does not match current inode {}",
                    step.name, step.parent_inode, current.number
                ),
            });
        }
        let dir_hash = match &current.content_handle {
            ContentHandle::Directory(hash) => *hash,
            _ => {
                return Err(CoreError::Corrupt {
                    reason: format!("path component {:?}: parent is not a directory", step.name),
                })
            }
        };
        let dir_bytes = read_span(&chunks, step.dir_node_span)?;
        let mut dir_cursor = ManifestCursor::new(&dir_bytes);
        let node = parse_directory_node(&mut dir_cursor)?;
        if dir_cursor.position() != dir_bytes.len() {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "directory node span for {:?} does not match the parsed node length",
                    step.name
                ),
            });
        }
        if dir_node_hash(&node.entries) != dir_hash {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "directory node for {:?} does not hash to the parent inode's directory handle",
                    step.name
                ),
            });
        }
        let entry = node
            .entries
            .iter()
            .find(|entry| entry.name == step.name)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!(
                    "path component {:?} is absent from the committed directory node",
                    step.name
                ),
            })?;
        if entry.inode_number != step.child_inode {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "directory entry {:?} references inode {}, proof claims {}",
                    step.name, entry.inode_number, step.child_inode
                ),
            });
        }
        let child = parse_inode_exact(&read_span(&chunks, step.child_inode_span)?)?;
        if child.number != step.child_inode {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "child inode span holds inode {}, proof claims {}",
                    child.number, step.child_inode
                ),
            });
        }
        names.push(step.name.clone());
        current = child;
    }
    let canonical = canonical_path(&names);
    if canonical != proof.path {
        return Err(CoreError::Corrupt {
            reason: format!(
                "path mismatch: directory chain resolves {:?}, proof claims {:?}",
                canonical, proof.path
            ),
        });
    }
    if !current.is_regular() {
        return Err(CoreError::Corrupt {
            reason: format!("path {:?} does not name a regular file", proof.path),
        });
    }
    let mut inline_data: Option<Vec<u8>> = None;
    match &current.content_handle {
        ContentHandle::InlineData(data) => inline_data = Some(data.clone()),
        ContentHandle::SharedInline(index) => {
            let shared =
                proof
                    .witness
                    .shared_inline
                    .as_ref()
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: "shared-inline inode without a shared-inline table witness".into(),
                    })?;
            if shared.entry_spans.len() != index.saturating_add(1) {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "shared-inline witness covers {} entries, index {index} needs {}",
                        shared.entry_spans.len(),
                        index.saturating_add(1)
                    ),
                });
            }
            let index_u32 = u32::try_from(*index).map_err(|_| CoreError::Corrupt {
                reason: format!("shared-inline index {index} exceeds u32"),
            })?;
            if index_u32 >= shared.entry_count {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "shared-inline index {index} is outside the table ({} entries)",
                        shared.entry_count
                    ),
                });
            }
            let count_bytes = read_span(
                &chunks,
                RecordSpan {
                    offset: shared.table_offset,
                    len: 4,
                },
            )?;
            let count = u32::from_le_bytes(count_bytes.as_slice().try_into().map_err(|_| {
                CoreError::Corrupt {
                    reason: "shared-inline count field is not 4 bytes".into(),
                }
            })?);
            if count != shared.entry_count {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "shared-inline count mismatch: blob says {count}, proof claims {}",
                        shared.entry_count
                    ),
                });
            }
            let mut expected_offset =
                shared
                    .table_offset
                    .checked_add(4)
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: "shared-inline table offset overflows".into(),
                    })?;
            let mut target_data: Option<Vec<u8>> = None;
            for (i, span) in shared.entry_spans.iter().enumerate() {
                if span.offset != expected_offset {
                    return Err(CoreError::Corrupt {
                        reason:
                            "shared-inline entry spans are not contiguous from table_offset + 4"
                                .into(),
                    });
                }
                let bytes = read_span(&chunks, *span)?;
                let len_prefix: [u8; 4] = bytes
                    .get(..4)
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: "shared-inline entry span shorter than its length prefix".into(),
                    })?
                    .try_into()
                    .expect("4-byte prefix");
                let data_len = usize::try_from(u32::from_le_bytes(len_prefix)).map_err(|_| {
                    CoreError::Corrupt {
                        reason: "shared-inline entry length exceeds usize".into(),
                    }
                })?;
                if bytes.len() != 4usize.saturating_add(data_len) {
                    return Err(CoreError::Corrupt {
                        reason: "shared-inline entry span length disagrees with its length prefix"
                            .into(),
                    });
                }
                if i == *index {
                    target_data = Some(bytes[4..].to_vec());
                }
                expected_offset = expected_offset
                    .checked_add(u64::from(span.len))
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: "shared-inline span offset overflows".into(),
                    })?;
            }
            inline_data = Some(target_data.ok_or_else(|| CoreError::Corrupt {
                reason: "shared-inline witness does not cover the inode's index".into(),
            })?);
        }
        ContentHandle::SliceMap(_) => {}
        _ => {
            return Err(CoreError::Corrupt {
                reason: "target inode is not an inline or slice-backed regular file".into(),
            })
        }
    }
    let (size, content_statement, drop_ids) = match &current.content_handle {
        ContentHandle::SliceMap(slices) => (
            current.file_len(),
            ContentStatement::Slices {
                slices: slices.iter().map(slice_statement).collect(),
            },
            slices.iter().map(|slice| slice.drop_id).collect(),
        ),
        _ => {
            let data = inline_data.as_deref().ok_or_else(|| CoreError::Corrupt {
                reason: "inline content missing from the committed inode".into(),
            })?;
            let size = data.len() as u64;
            (
                size,
                ContentStatement::Inline {
                    size,
                    digest: Hash32::from(hash_section(data)),
                },
                Vec::new(),
            )
        }
    };
    let computed_statement = InodeStatement {
        number: current.number,
        mode: current.mode,
        uid: current.uid,
        gid: current.gid,
        mtime_ns: current.mtime_ns,
        ctime_ns: current.ctime_ns,
        nlink: current.nlink,
        size,
        content: content_statement,
    };
    if computed_statement != proof.inode {
        return Err(CoreError::Corrupt {
            reason: "inode statement does not match the committed inode record".into(),
        });
    }
    let content_digest = match &computed_statement.content {
        ContentStatement::Inline { digest, .. } => Some(*digest),
        ContentStatement::Slices { .. } => None,
    };
    Ok((
        VerifiedMembership {
            path: proof.path.clone(),
            root: expected_root,
            inode_number: current.number,
            size,
            content_digest,
            drop_ids,
        },
        inline_data,
    ))
}

fn check_predicates(
    size: u64,
    content_digest: Option<Hash32>,
    predicates: &[Predicate],
) -> Result<(), CoreError> {
    for predicate in predicates {
        match predicate {
            Predicate::SizeLe { max } => {
                if size > *max {
                    return Err(CoreError::Corrupt {
                        reason: format!("predicate size<={max} does not hold for size {size}"),
                    });
                }
            }
            Predicate::HashPrefix { prefix } => {
                let digest = content_digest.ok_or_else(|| CoreError::Corrupt {
                    reason: "hash-prefix predicate requires a content_hash for slice-backed files"
                        .into(),
                })?;
                if !digest.as_bytes().starts_with(prefix) {
                    return Err(CoreError::Corrupt {
                        reason: format!(
                            "predicate hash-prefix={} does not hold for digest {digest}",
                            hex_encode(prefix)
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Verify a [`PredicateProof`] against an expected manifest root.
///
/// # Errors
///
/// Returns [`CoreError`] if the membership proof fails, a predicate is
/// malformed or does not hold, or a claimed inline `content_hash`
/// disagrees with the committed inline content.
pub fn verify_predicate(
    expected_root: ManifestRoot,
    proof: &PredicateProof,
) -> Result<VerifiedPredicate, CoreError> {
    if proof.version != PROOF_VERSION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("selective-disclosure proof version {}", proof.version),
        });
    }
    let membership = verify_membership(expected_root, &proof.membership)?;
    let mut content_digest = membership.content_digest;
    if let Some(claimed) = &proof.content_hash {
        if let Some(computed) = &content_digest {
            if computed != claimed {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "content_hash mismatch for inline file: committed digest {computed} != claimed {claimed}"
                    ),
                });
            }
        } else {
            content_digest = Some(*claimed);
        }
    }
    for predicate in &proof.predicates {
        predicate.validate()?;
    }
    check_predicates(membership.size, content_digest, &proof.predicates)?;
    Ok(VerifiedPredicate {
        membership,
        predicates: proof.predicates.clone(),
        content_digest,
    })
}

/// Verify a [`RangeProof`] against an expected manifest root.
///
/// Returns the verified bytes of the range plus the verified
/// membership. The proof binds the `(offset, length)` it declares:
/// every returned byte is committed content at that range, and a
/// caller that asked for a specific range must compare
/// `verified.offset` / `verified.length` against its request
/// (`limni verify-range --offset/--length`).
///
/// # Errors
///
/// Returns [`CoreError`] if the version is unsupported, the
/// membership proof fails, the range overflows or exceeds the file
/// size, a drop proof's chunks do not hash into the committed drop
/// ID, a needed chunk is missing or duplicated, a drop proof is
/// missing, extra, or duplicated, or the slice map does not yield
/// exactly `length` bytes.
#[allow(clippy::too_many_lines)]
pub fn verify_range(
    expected_root: ManifestRoot,
    proof: &RangeProof,
) -> Result<VerifiedRange, CoreError> {
    if proof.version != PROOF_VERSION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("selective-disclosure proof version {}", proof.version),
        });
    }
    let (membership, inline) = verify_membership_with_content(expected_root, &proof.membership)?;
    let end = check_range(membership.size, proof.offset, proof.length)?;
    let bytes = match &proof.membership.inode.content {
        ContentStatement::Inline { .. } => {
            if !proof.drops.is_empty() {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "inline range proof must not carry drop proofs (got {})",
                        proof.drops.len()
                    ),
                });
            }
            let content = inline.ok_or_else(|| CoreError::Corrupt {
                reason: "committed inline content is missing from the proof".into(),
            })?;
            let start = usize::try_from(proof.offset).map_err(|_| CoreError::Corrupt {
                reason: format!("range offset {} exceeds usize", proof.offset),
            })?;
            let stop = usize::try_from(end).map_err(|_| CoreError::Corrupt {
                reason: format!("range end {end} exceeds usize"),
            })?;
            content
                .get(start..stop)
                .ok_or_else(|| CoreError::Corrupt {
                    reason: format!("range [{}, {end}) exceeds inline content", proof.offset),
                })?
                .to_vec()
        }
        ContentStatement::Slices { slices } => {
            let spans = range_drop_spans(slices, proof.offset, end)?;
            let mut proofs: BTreeMap<&str, &DropProof> = BTreeMap::new();
            for drop in &proof.drops {
                if proofs.insert(drop.drop_id.as_str(), drop).is_some() {
                    return Err(CoreError::Corrupt {
                        reason: format!("duplicate drop proof for {}", drop.drop_id),
                    });
                }
            }
            for drop in &proof.drops {
                if !spans.iter().any(|(id, _)| id == &drop.drop_id) {
                    return Err(CoreError::Corrupt {
                        reason: format!(
                            "drop proof for {} does not cover any byte of the requested range",
                            drop.drop_id
                        ),
                    });
                }
            }
            let mut verified: BTreeMap<&str, BTreeMap<u64, &ChunkProof>> = BTreeMap::new();
            for (drop_id_text, ranges) in &spans {
                let drop_proof =
                    proofs
                        .get(drop_id_text.as_str())
                        .ok_or_else(|| CoreError::Corrupt {
                            reason: format!(
                                "range proof is missing the drop proof for {drop_id_text}"
                            ),
                        })?;
                let drop_id =
                    DropId::parse_text(drop_id_text).ok_or_else(|| CoreError::Corrupt {
                        reason: format!(
                            "slice statement carries an invalid drop id {drop_id_text:?}"
                        ),
                    })?;
                let mut chunks = BTreeMap::new();
                for chunk in &drop_proof.chunks {
                    verify_chunk_inclusion(drop_id.as_bytes(), drop_proof.plaintext_len, chunk)?;
                    if chunks.insert(chunk.offset, chunk).is_some() {
                        return Err(CoreError::Corrupt {
                            reason: format!(
                                "duplicate chunk at offset {} in the drop proof for {drop_id_text}",
                                chunk.offset
                            ),
                        });
                    }
                }
                for (start, stop) in ranges {
                    if *stop > drop_proof.plaintext_len {
                        return Err(CoreError::Corrupt {
                            reason: format!(
                                "drop range [{start}, {stop}) exceeds drop {drop_id_text} plaintext length {}",
                                drop_proof.plaintext_len
                            ),
                        });
                    }
                }
                verified.insert(drop_id_text.as_str(), chunks);
            }
            let mut out: Vec<u8> = Vec::new();
            for slice in slices {
                if slice.file_byte_end <= proof.offset || slice.file_byte_start >= end {
                    continue;
                }
                let from_abs = proof.offset.max(slice.file_byte_start);
                let to_abs = end.min(slice.file_byte_end);
                let want = to_abs - from_abs;
                if want == 0 {
                    continue;
                }
                let drop_start =
                    u64::from(slice.drop_byte_start) + (from_abs - slice.file_byte_start);
                let len = u32::try_from(want).map_err(|_| CoreError::Corrupt {
                    reason: format!("range length {want} exceeds u32"),
                })?;
                let chunks =
                    verified
                        .get(slice.drop_id.as_str())
                        .ok_or_else(|| CoreError::Corrupt {
                            reason: format!(
                                "range proof is missing the drop proof for {}",
                                slice.drop_id
                            ),
                        })?;
                out.extend_from_slice(&read_span(
                    chunks,
                    RecordSpan {
                        offset: drop_start,
                        len,
                    },
                )?);
            }
            if out.len() as u64 != proof.length {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "slice map yields {} bytes for the requested range, expected {}",
                        out.len(),
                        proof.length
                    ),
                });
            }
            out
        }
    };
    Ok(VerifiedRange {
        membership,
        offset: proof.offset,
        length: proof.length,
        bytes,
    })
}

/// Verify either proof kind against an expected manifest root.
///
/// # Errors
///
/// Propagates [`verify_membership`] / [`verify_predicate`] errors.
pub fn verify(root: ManifestRoot, proof: &Proof) -> Result<VerifiedProof, CoreError> {
    match proof {
        Proof::Membership(proof) => verify_membership(root, proof).map(VerifiedProof::Membership),
        Proof::Predicate(proof) => verify_predicate(root, proof).map(VerifiedProof::Predicate),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from((i * 31 + usize::from(seed) * 17) % 251).unwrap())
            .collect()
    }

    #[test]
    fn chunk_inclusion_verifies_for_every_chunk_size() {
        for len in [
            0usize, 1, 5, 1023, 1024, 1025, 2047, 2048, 2049, 3000, 4096, 4097, 10000,
        ] {
            let blob = pattern(len, 3);
            let hash = hash_section(&blob);
            if len == 0 {
                // A zero-length blob has one empty root chunk.
                let proof = build_chunk_proof(&blob, 0);
                assert_eq!(proof.offset, 0);
                assert_eq!(proof.length, 0);
                assert!(proof.siblings.is_empty());
                assert!(verify_chunk_inclusion(&hash, 0, &proof).is_err());
                continue;
            }
            let chunk_count = len.div_ceil(CHUNK_LEN);
            for index in 0..chunk_count {
                let proof = build_chunk_proof(&blob, index);
                verify_chunk_inclusion(&hash, len as u64, &proof)
                    .unwrap_or_else(|e| panic!("len {len} chunk {index}: {e}"));
            }
        }
    }

    #[test]
    fn chunk_inclusion_rejects_tampering() {
        let blob = pattern(5000, 7);
        let hash = hash_section(&blob);
        let mut proof = build_chunk_proof(&blob, 2);
        // Flip a data byte.
        let mut bad = proof.clone();
        bad.data[0] ^= 1;
        assert!(verify_chunk_inclusion(&hash, blob.len() as u64, &bad).is_err());
        // Flip a sibling CV.
        bad = proof.clone();
        bad.siblings[0] = Hash32::from([0u8; 32]);
        assert!(verify_chunk_inclusion(&hash, blob.len() as u64, &bad).is_err());
        // Wrong length / offset.
        bad = proof.clone();
        bad.length -= 1;
        assert!(verify_chunk_inclusion(&hash, blob.len() as u64, &bad).is_err());
        bad = proof.clone();
        bad.offset += 1;
        assert!(verify_chunk_inclusion(&hash, blob.len() as u64, &bad).is_err());
        // Missing sibling.
        proof.siblings.pop();
        assert!(verify_chunk_inclusion(&hash, blob.len() as u64, &proof).is_err());
        // Wrong expected metadata hash.
        let mut wrong = hash;
        wrong[0] ^= 1;
        assert!(
            verify_chunk_inclusion(&wrong, blob.len() as u64, &build_chunk_proof(&blob, 0))
                .is_err()
        );
    }

    #[test]
    fn chunk_inclusion_rejects_wrong_blob_len() {
        let blob = pattern(3000, 1);
        let hash = hash_section(&blob);
        // The final chunk's length is fixed by the total blob length.
        let last = build_chunk_proof(&blob, 2);
        assert!(verify_chunk_inclusion(&hash, 2999, &last).is_err());
        assert!(verify_chunk_inclusion(&hash, 3001, &last).is_err());
    }

    #[test]
    fn predicate_parses_cli_spelling() {
        assert_eq!(
            Predicate::parse("size<=1024").unwrap(),
            Predicate::SizeLe { max: 1024 }
        );
        assert_eq!(
            Predicate::parse("hash-prefix=deadbeef").unwrap(),
            Predicate::HashPrefix {
                prefix: vec![0xde, 0xad, 0xbe, 0xef]
            }
        );
        assert_eq!(
            Predicate::SizeLe { max: 7 }.describe(),
            "size<=7".to_owned()
        );
        assert!(Predicate::parse("bogus").is_err());
        assert!(Predicate::parse("size<=nope").is_err());
        assert!(Predicate::parse("hash-prefix=").is_err());
        assert!(Predicate::parse("hash-prefix=abc").is_err());
        assert!(Predicate::parse(&format!("hash-prefix={}", "aa".repeat(33))).is_err());
    }

    #[test]
    fn root_text_accepts_hex_and_multihash() {
        let bytes = [0xABu8; 32];
        let root = ManifestRoot::from_bytes(bytes);
        assert_eq!(parse_root_text(&root.to_text()).unwrap(), root);
        assert_eq!(parse_root_text(&hex_encode(&bytes)).unwrap(), root);
        assert!(parse_root_text("zz").is_err());
        assert!(parse_root_text(&"aa".repeat(31)).is_err());
    }
}
