//! Timestamp anchoring — offline-verifiable commitment of a manifest
//! root digest to an external timestamping authority (#495).
//!
//! Anchoring is **external state**: it never touches the manifest, and
//! DropIds / the Merkle root are unchanged. The proof records the
//! image's `ManifestRoot` digest, a short list of commitment ops that
//! carry that digest to a Bitcoin block-header merkle root, and the
//! block-header attestation. Verification is fully offline: the caller
//! supplies (or the proof embeds) the 80-byte Bitcoin block header.
//!
//! ## Formats
//!
//! Two encodings of the same proof exist:
//!
//! 1. **`limnifs-anchor-v1` JSON** — documented, self-contained. Fields:
//!    `format`, `digest_algorithm` (`"blake3"`), `digest` (hex of the
//!    32-byte `ManifestRoot`), optional `created` (Unix seconds), `ops`
//!    (list of `{"op":"sha256"}` / `{"op":"reverse"}` /
//!    `{"op":"append","arg":"<hex>"}` /
//!    `{"op":"prepend","arg":"<hex>"}`), and `attestation` either
//!    `{"kind":"bitcoin-block-header","height":N,"header":"<160-hex>"}`
//!    or `{"kind":"pending","calendar":"<uri>"}`. The embedded 80-byte
//!    header is optional.
//! 2. **OpenTimestamps binary subset** (`.ots`): a clean-room minimal
//!    writer/verifier for a single digest — the OTS magic + major
//!    version 1, the SHA-256 file-hash op tag (`0x08`), the 32-byte
//!    digest, a linear chain of ops (`sha256` `0x08`, `append` `0xf0`,
//!    `prepend` `0xf1`, `reverse` `0xf2`), and one final attestation
//!    (`bitcoin-block-header` tag `0588960d73d71901` + varuint height,
//!    or `pending` tag `83dfe30d2ef90c8e` + URI). Varints are LEB128
//!    and varbytes are varuint-length-prefixed, matching the OTS 1.0
//!    serialization.
//!
//! ## Interop limits (see `docs/anchoring.md`)
//!
//! * The digest slot holds the raw 32-byte `ManifestRoot` (BLAKE3).
//!   OTS's file-hash op byte is written as `0x08` (SHA-256) because
//!   that is the tag OTS uses for a 32-byte digest, but stock OTS
//!   tooling hashes the target file with SHA-256 and will not match a
//!   `.lim` image; `limni anchor-verify` is the verifier.
//! * Only linear single-digest, single-attestation proofs are read.
//!   Branchy calendar timestamps (multiple paths / multiple
//!   attestations) are rejected.
//! * The `.ots` attestation carries the block height only (as OTS
//!   intends); the 80-byte header is supplied at verification. The
//!   JSON format may embed it.
//! * No network calls exist in this module: `limni anchor` only
//!   records/verifies what the caller supplies.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// OTS detached-timestamp header magic (31 bytes).
pub const OTS_MAGIC: &[u8; 31] =
    b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
/// OTS major version byte this module reads/writes.
pub const OTS_MAJOR_VERSION: u8 = 1;
/// OTS file-hash op tag for SHA-256 (RFC 4880 id) — a 32-byte digest.
pub const OTS_HASH_OP_SHA256: u8 = OTS_OP_SHA256;
/// OTS operation tags (RFC 4880 hash ids + the `0xf*` binary/unary ops).
pub const OTS_OP_SHA256: u8 = 0x08;
/// OTS `append` op tag: message + argument.
pub const OTS_OP_APPEND: u8 = 0xf0;
/// OTS `prepend` op tag: argument + message.
pub const OTS_OP_PREPEND: u8 = 0xf1;
/// OTS `reverse` op tag: reverse the message bytes.
pub const OTS_OP_REVERSE: u8 = 0xf2;
/// OTS Bitcoin block-header attestation tag.
pub const OTS_ATTESTATION_BITCOIN_BLOCK_HEADER: [u8; 8] =
    [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
/// OTS pending (calendar) attestation tag.
pub const OTS_ATTESTATION_PENDING: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];
/// OTS maximum op result length (bytes).
pub const OTS_MAX_RESULT_LENGTH: usize = 4096;
/// OTS maximum op message length (bytes).
pub const OTS_MAX_MSG_LENGTH: usize = 4096;
/// OTS maximum recursion depth for timestamp trees.
pub const OTS_MAX_DEPTH: usize = 256;
/// Smallest/standard length of a serialized Bitcoin block header.
pub const BITCOIN_HEADER_LEN: usize = 80;
/// `format` value of the JSON anchor proof.
pub const ANCHOR_PROOF_FORMAT: &str = "limnifs-anchor-v1";
/// `digest_algorithm` value of the JSON anchor proof.
pub const ANCHOR_DIGEST_ALGORITHM: &str = "blake3";
/// Calendar URI written into a pending proof when `--calendar` is not given.
pub const DEFAULT_OTS_CALENDAR: &str = "https://a.pool.opentimestamps.org";

/// Errors from anchoring proof construction, parsing, and verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AnchorError {
    /// Proof data ended before the expected field was complete.
    Truncated(&'static str),
    /// OTS header magic did not match.
    BadMagic,
    /// OTS major version byte is not 1.
    UnsupportedVersion(u8),
    /// OTS file-hash op is not SHA-256 (`0x08`).
    UnsupportedHashOp(u8),
    /// Unknown OTS operation tag.
    UnknownOpTag(u8),
    /// Unknown OTS attestation tag.
    UnknownAttestationTag([u8; 8]),
    /// A varuint did not terminate within the OTS 9-byte limit.
    VaruintTooLong,
    /// A varbytes field exceeded its OTS limit or missed its minimum.
    VarbytesOutOfRange { len: usize, min: usize, max: usize },
    /// Ops produced a commitment that is not 32 bytes.
    CommitmentLength(usize),
    /// A message exceeded the OTS 4096-byte op limit.
    MessageTooLong(usize),
    /// An op result exceeded the OTS 4096-byte result limit.
    ResultTooLong(usize),
    /// An append/prepend op argument was empty (OTS forbids it).
    EmptyArg,
    /// Reverse cannot be applied to an empty message.
    EmptyMessage,
    /// Timestamp nesting exceeded the 256-level recursion limit.
    RecursionLimit,
    /// Branchy timestamp, off-leaf/multiple attestations — outside the
    /// linear single-attestation subset this module reads.
    UnsupportedTimestampShape,
    /// Bytes remained after the timestamp.
    TrailingBytes(usize),
    /// A Bitcoin block header was not exactly 80 bytes.
    BadHeaderLength(usize),
    /// Invalid hex string.
    InvalidHex(String),
    /// Invalid op spec token or op argument.
    InvalidOpArg(String),
    /// JSON proof parse/format error.
    InvalidJson(String),
    /// Proof contents are structurally invalid.
    InvalidProof(String),
    /// Proof digest does not match the image's `ManifestRoot`.
    DigestMismatch { proof: [u8; 32], image: [u8; 32] },
    /// The ops path result does not match the block header's merkle root.
    MerkleRootMismatch {
        computed: [u8; 32],
        header: [u8; 32],
    },
    /// A block header supplied by the caller differs from the header
    /// embedded in the proof.
    HeaderConflict,
}

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(what) => write!(f, "truncated proof ({what})"),
            Self::BadMagic => f.write_str("not an OpenTimestamps proof (bad magic)"),
            Self::UnsupportedVersion(v) => write!(
                f,
                "unsupported OTS major version {v} (this build reads version {OTS_MAJOR_VERSION})"
            ),
            Self::UnsupportedHashOp(tag) => write!(
                f,
                "unsupported OTS file-hash op 0x{tag:02x} (only SHA-256 0x{OTS_OP_SHA256:02x} is accepted)"
            ),
            Self::UnknownOpTag(tag) => write!(f, "unknown OTS operation tag 0x{tag:02x}"),
            Self::UnknownAttestationTag(tag) => {
                write!(f, "unknown attestation tag {}", hex_encode(tag))
            }
            Self::VaruintTooLong => f.write_str("varuint exceeds the 9-byte OTS limit"),
            Self::VarbytesOutOfRange { len, min, max } => {
                write!(f, "varbytes length {len} outside [{min}, {max}]")
            }
            Self::CommitmentLength(n) => {
                write!(f, "ops produce a {n}-byte commitment; a merkle root is 32 bytes")
            }
            Self::MessageTooLong(n) => {
                write!(f, "op message length {n} exceeds the 4096-byte limit")
            }
            Self::ResultTooLong(n) => {
                write!(f, "op result length {n} exceeds the 4096-byte limit")
            }
            Self::EmptyArg => f.write_str("append/prepend op argument must not be empty"),
            Self::EmptyMessage => f.write_str("cannot apply op to an empty message"),
            Self::RecursionLimit => f.write_str("timestamp nesting exceeds 256 levels"),
            Self::UnsupportedTimestampShape => f.write_str(
                "branchy timestamps and multiple or off-leaf attestations are outside the linear OTS subset this build reads",
            ),
            Self::TrailingBytes(n) => write!(f, "{n} trailing bytes after the timestamp"),
            Self::BadHeaderLength(n) => {
                write!(f, "Bitcoin block header must be 80 bytes, got {n}")
            }
            Self::InvalidHex(m) => write!(f, "invalid hex: {m}"),
            Self::InvalidOpArg(m) => write!(f, "invalid op: {m}"),
            Self::InvalidJson(m) => write!(f, "invalid anchor proof JSON: {m}"),
            Self::InvalidProof(m) => write!(f, "invalid anchor proof: {m}"),
            Self::DigestMismatch { proof, image } => write!(
                f,
                "proof digest {} does not match the image ManifestRoot {}",
                hex_encode(proof),
                hex_encode(image)
            ),
            Self::MerkleRootMismatch { computed, header } => write!(
                f,
                "ops path reaches {}, but the block header merkle root is {}",
                hex_encode(computed),
                hex_encode(header)
            ),
            Self::HeaderConflict => {
                f.write_str("supplied block header differs from the header embedded in the proof")
            }
        }
    }
}

impl std::error::Error for AnchorError {}

/// Lower-case hex encoding.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(TABLE[usize::from(b >> 4)]));
        out.push(char::from(TABLE[usize::from(b & 0x0f)]));
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode a hex string (case-insensitive, surrounding whitespace trimmed).
///
/// # Errors
///
/// [`AnchorError::InvalidHex`] on odd length or a non-hex character.
pub fn hex_decode(hex: &str) -> Result<Vec<u8>, AnchorError> {
    let trimmed = hex.trim();
    if trimmed.len() % 2 != 0 {
        return Err(AnchorError::InvalidHex(format!(
            "odd-length hex string ({} chars)",
            trimmed.len()
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| {
            AnchorError::InvalidHex(format!("invalid hex character {:?}", char::from(pair[0])))
        })?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| {
            AnchorError::InvalidHex(format!("invalid hex character {:?}", char::from(pair[1])))
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// One OTS commitment operation acting on a message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AnchorOp {
    /// SHA-256 of the message (`0x08`).
    Sha256,
    /// Append a fixed suffix (`0xf0`).
    Append(Vec<u8>),
    /// Prepend a fixed prefix (`0xf1`).
    Prepend(Vec<u8>),
    /// Reverse the message bytes (`0xf2`).
    Reverse,
}

impl AnchorOp {
    /// Check the op's own constraints (argument bounds, per OTS).
    fn validate(&self) -> Result<(), AnchorError> {
        match self {
            Self::Append(arg) | Self::Prepend(arg) => {
                if arg.is_empty() {
                    return Err(AnchorError::EmptyArg);
                }
                if arg.len() > OTS_MAX_RESULT_LENGTH {
                    return Err(AnchorError::ResultTooLong(arg.len()));
                }
                Ok(())
            }
            Self::Sha256 | Self::Reverse => Ok(()),
        }
    }

    /// Apply the op to `msg`, enforcing the OTS message/result limits.
    pub fn apply(&self, msg: &[u8]) -> Result<Vec<u8>, AnchorError> {
        if msg.len() > OTS_MAX_MSG_LENGTH {
            return Err(AnchorError::MessageTooLong(msg.len()));
        }
        if msg.is_empty() && matches!(self, Self::Reverse) {
            return Err(AnchorError::EmptyMessage);
        }
        self.validate()?;
        let result: Vec<u8> = match self {
            Self::Sha256 => Sha256::digest(msg).to_vec(),
            Self::Append(arg) => {
                let mut v = Vec::with_capacity(msg.len() + arg.len());
                v.extend_from_slice(msg);
                v.extend_from_slice(arg);
                v
            }
            Self::Prepend(arg) => {
                let mut v = Vec::with_capacity(arg.len() + msg.len());
                v.extend_from_slice(arg);
                v.extend_from_slice(msg);
                v
            }
            Self::Reverse => msg.iter().rev().copied().collect(),
        };
        if result.is_empty() {
            return Err(AnchorError::EmptyMessage);
        }
        if result.len() > OTS_MAX_RESULT_LENGTH {
            return Err(AnchorError::ResultTooLong(result.len()));
        }
        Ok(result)
    }

    /// Human/CLI token form: `sha256`, `reverse`, `append:<hex>`,
    /// `prepend:<hex>`. Round-trips through [`Self::parse_spec_list`].
    #[must_use]
    pub fn spec(&self) -> String {
        match self {
            Self::Sha256 => "sha256".to_owned(),
            Self::Reverse => "reverse".to_owned(),
            Self::Append(arg) => format!("append:{}", hex_encode(arg)),
            Self::Prepend(arg) => format!("prepend:{}", hex_encode(arg)),
        }
    }

    /// Parse one token of an ops spec (see [`Self::spec`]).
    pub fn parse_spec(token: &str) -> Result<Self, AnchorError> {
        let lower = token.trim().to_ascii_lowercase();
        let op = if lower == "sha256" {
            Self::Sha256
        } else if lower == "reverse" {
            Self::Reverse
        } else if let Some(arg) = lower.strip_prefix("append:") {
            Self::Append(hex_decode(arg)?)
        } else if let Some(arg) = lower.strip_prefix("prepend:") {
            Self::Prepend(hex_decode(arg)?)
        } else {
            return Err(AnchorError::InvalidOpArg(format!(
                "unknown op {token:?} (expected sha256, reverse, append:<hex>, prepend:<hex>)"
            )));
        };
        op.validate()?;
        Ok(op)
    }

    /// Parse a comma- and/or whitespace-separated ops spec.
    pub fn parse_spec_list(spec: &str) -> Result<Vec<Self>, AnchorError> {
        spec.split(|c: char| c == ',' || c.is_whitespace())
            .filter(|token| !token.is_empty())
            .map(Self::parse_spec)
            .collect()
    }

    fn write_ots(&self, out: &mut Vec<u8>) {
        match self {
            Self::Sha256 => out.push(OTS_OP_SHA256),
            Self::Reverse => out.push(OTS_OP_REVERSE),
            Self::Append(arg) => {
                out.push(OTS_OP_APPEND);
                write_varbytes(out, arg);
            }
            Self::Prepend(arg) => {
                out.push(OTS_OP_PREPEND);
                write_varbytes(out, arg);
            }
        }
    }

    fn read_ots(tag: u8, r: &mut Reader<'_>) -> Result<Self, AnchorError> {
        match tag {
            OTS_OP_SHA256 => Ok(Self::Sha256),
            OTS_OP_REVERSE => Ok(Self::Reverse),
            OTS_OP_APPEND => Ok(Self::Append(
                r.read_varbytes(OTS_MAX_RESULT_LENGTH, 1, "append arg")?
                    .to_vec(),
            )),
            OTS_OP_PREPEND => Ok(Self::Prepend(
                r.read_varbytes(OTS_MAX_RESULT_LENGTH, 1, "prepend arg")?
                    .to_vec(),
            )),
            other => Err(AnchorError::UnknownOpTag(other)),
        }
    }
}

/// Parsed 80-byte Bitcoin block header (wire layout, little-endian
/// integer fields). `merkle_root` is in Bitcoin's internal byte order —
/// the byte order the serialized block header carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BitcoinHeader {
    /// Block version.
    pub version: u32,
    /// Hash of the previous block (internal byte order).
    pub prev_block: [u8; 32],
    /// Merkle root of the block's transactions (internal byte order).
    pub merkle_root: [u8; 32],
    /// Block timestamp (Unix seconds).
    pub time: u32,
    /// Compact difficulty target.
    pub bits: u32,
    /// Proof-of-work nonce.
    pub nonce: u32,
}

impl BitcoinHeader {
    /// Parse exactly 80 serialized header bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, AnchorError> {
        if bytes.len() != BITCOIN_HEADER_LEN {
            return Err(AnchorError::BadHeaderLength(bytes.len()));
        }
        let mut prev_block = [0u8; 32];
        prev_block.copy_from_slice(&bytes[4..36]);
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&bytes[36..68]);
        Ok(Self {
            version: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            prev_block,
            merkle_root,
            time: u32::from_le_bytes([bytes[68], bytes[69], bytes[70], bytes[71]]),
            bits: u32::from_le_bytes([bytes[72], bytes[73], bytes[74], bytes[75]]),
            nonce: u32::from_le_bytes([bytes[76], bytes[77], bytes[78], bytes[79]]),
        })
    }

    /// Serialize to the 80-byte header wire layout.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; BITCOIN_HEADER_LEN] {
        let mut out = [0u8; BITCOIN_HEADER_LEN];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..36].copy_from_slice(&self.prev_block);
        out[36..68].copy_from_slice(&self.merkle_root);
        out[68..72].copy_from_slice(&self.time.to_le_bytes());
        out[72..76].copy_from_slice(&self.bits.to_le_bytes());
        out[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        out
    }

    /// Parse a 160-character hex header.
    pub fn from_hex(hex: &str) -> Result<Self, AnchorError> {
        Self::parse(&hex_decode(hex)?)
    }

    /// 160-character lower-case hex of the serialized header.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.to_bytes())
    }
}

/// The final attestation of a proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AnchorAttestation {
    /// Bitcoin block-header attestation: the commitment digest is the
    /// block's merkle root, and `height` names the block.
    BitcoinBlockHeader {
        /// Block height (OTS caps this at `u32::MAX`).
        height: u64,
    },
    /// Pending calendar attestation: recorded, not yet in a Bitcoin
    /// block.
    Pending {
        /// Calendar URI (`--calendar`; defaults to the public pool).
        uri: String,
    },
}

/// OTS's allowed pending-URI byte set: upper/lower ASCII, digits,
/// `-`, `.`, `_`, `/`, `:`; maximum 1000 bytes.
fn uri_allowed(uri: &str) -> bool {
    uri.len() <= 1000
        && uri
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'/' | b':'))
}

impl AnchorAttestation {
    fn validate_ots(&self) -> Result<(), AnchorError> {
        match self {
            Self::BitcoinBlockHeader { height } => {
                if *height > u64::from(u32::MAX) {
                    return Err(AnchorError::InvalidProof(format!(
                        "block height {height} exceeds the OTS u32 maximum"
                    )));
                }
                Ok(())
            }
            Self::Pending { uri } => {
                if !uri_allowed(uri) {
                    return Err(AnchorError::InvalidProof(format!(
                        "pending calendar URI {uri:?} exceeds 1000 bytes or contains characters outside the OTS allowed set"
                    )));
                }
                Ok(())
            }
        }
    }

    fn write_ots(&self, out: &mut Vec<u8>) {
        let mut payload = Vec::new();
        match self {
            Self::BitcoinBlockHeader { height } => {
                out.extend_from_slice(&OTS_ATTESTATION_BITCOIN_BLOCK_HEADER);
                write_varuint(&mut payload, *height);
            }
            Self::Pending { uri } => {
                out.extend_from_slice(&OTS_ATTESTATION_PENDING);
                write_varbytes(&mut payload, uri.as_bytes());
            }
        }
        write_varbytes(out, &payload);
    }

    fn read_ots(r: &mut Reader<'_>) -> Result<Self, AnchorError> {
        let tag: [u8; 8] = r.read_array("attestation tag")?;
        let payload_bytes = r.read_varbytes(8192, 0, "attestation payload")?;
        let mut payload = Reader::new(payload_bytes);
        let attestation = if tag == OTS_ATTESTATION_BITCOIN_BLOCK_HEADER {
            let height = payload.read_varuint("attestation height")?;
            if height > u64::from(u32::MAX) {
                return Err(AnchorError::InvalidProof(format!(
                    "block height {height} exceeds the OTS u32 maximum"
                )));
            }
            Self::BitcoinBlockHeader { height }
        } else if tag == OTS_ATTESTATION_PENDING {
            let uri_bytes = payload.read_varbytes(1000, 0, "pending uri")?;
            let uri = String::from_utf8(uri_bytes.to_vec()).map_err(|_| {
                AnchorError::InvalidProof("pending attestation URI is not UTF-8".to_owned())
            })?;
            if !uri_allowed(&uri) {
                return Err(AnchorError::InvalidProof(format!(
                    "pending attestation URI contains characters outside the OTS allowed set: {uri:?}"
                )));
            }
            Self::Pending { uri }
        } else {
            return Err(AnchorError::UnknownAttestationTag(tag));
        };
        if payload.remaining() != 0 {
            return Err(AnchorError::InvalidProof(
                "trailing bytes in attestation payload".to_owned(),
            ));
        }
        Ok(attestation)
    }
}

/// Result status of [`AnchorProof::verify`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AnchorStatus {
    /// Pending calendar attestation only; no Bitcoin commitment yet.
    Pending,
    /// The ops path reaches `merkle_root`, but no block header was
    /// available to confirm it.
    PathVerified {
        /// Commitment reached by replaying `ops` from the digest
        /// (hex in JSON).
        #[serde(with = "crate::serde_hex::hex_array32")]
        merkle_root: [u8; 32],
    },
    /// The ops path reaches the supplied block header's merkle root.
    Verified {
        /// Commitment reached by replaying `ops` from the digest
        /// (equal to the header's merkle root; hex in JSON).
        #[serde(with = "crate::serde_hex::hex_array32")]
        merkle_root: [u8; 32],
        /// Block height named by the attestation.
        block_height: u64,
        /// Block timestamp from the header (Unix seconds).
        block_time: u32,
    },
}

/// Outcome of verifying a proof against an image digest and an
/// optional Bitcoin block header.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnchorReport {
    /// The proof digest (equal to the image `ManifestRoot` on success;
    /// hex in JSON).
    #[serde(with = "crate::serde_hex::hex_array32")]
    pub digest: [u8; 32],
    /// What the proof established.
    pub status: AnchorStatus,
}

/// A single-digest anchor proof: digest → ops chain → attestation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnchorProof {
    /// The 32-byte `ManifestRoot` being anchored.
    pub digest: [u8; 32],
    /// Proof creation time (Unix seconds), informational only.
    pub created: Option<u64>,
    /// Commitment ops from `digest` to the attested merkle root.
    pub ops: Vec<AnchorOp>,
    /// The final attestation.
    pub attestation: AnchorAttestation,
    /// Bitcoin block header embedded in a JSON proof (absent in `.ots`).
    pub header: Option<BitcoinHeader>,
}

impl AnchorProof {
    /// Replay `ops` from `digest`; the result must be 32 bytes (a
    /// merkle root).
    pub fn compute_root(&self) -> Result<[u8; 32], AnchorError> {
        let mut msg = self.digest.to_vec();
        for op in &self.ops {
            msg = op.apply(&msg)?;
        }
        let len = msg.len();
        msg.as_slice()
            .try_into()
            .map_err(|_| AnchorError::CommitmentLength(len))
    }

    /// Verify the proof against an image `ManifestRoot` and an optional
    /// block header.
    ///
    /// The proof digest must equal `image_root`. For a Bitcoin
    /// block-header attestation, the effective header is `header` when
    /// supplied, else the proof's embedded header (both must agree if
    /// both exist); with a header, the replayed path must equal its
    /// merkle root and the report carries the block height and time.
    /// Without one, the status is [`AnchorStatus::PathVerified`].
    pub fn verify(
        &self,
        image_root: &[u8; 32],
        header: Option<&BitcoinHeader>,
    ) -> Result<AnchorReport, AnchorError> {
        if self.digest != *image_root {
            return Err(AnchorError::DigestMismatch {
                proof: self.digest,
                image: *image_root,
            });
        }
        let computed = self.compute_root()?;
        let status = match &self.attestation {
            AnchorAttestation::Pending { .. } => AnchorStatus::Pending,
            AnchorAttestation::BitcoinBlockHeader { height } => {
                let effective = match (header, &self.header) {
                    (Some(a), Some(b)) if a != b => return Err(AnchorError::HeaderConflict),
                    (Some(a), _) => Some(*a),
                    (None, Some(b)) => Some(*b),
                    (None, None) => None,
                };
                match effective {
                    None => AnchorStatus::PathVerified {
                        merkle_root: computed,
                    },
                    Some(h) => {
                        if h.merkle_root != computed {
                            return Err(AnchorError::MerkleRootMismatch {
                                computed,
                                header: h.merkle_root,
                            });
                        }
                        AnchorStatus::Verified {
                            merkle_root: computed,
                            block_height: *height,
                            block_time: h.time,
                        }
                    }
                }
            }
        };
        Ok(AnchorReport {
            digest: self.digest,
            status,
        })
    }

    /// Encode the proof in the OpenTimestamps binary subset.
    pub fn to_ots_bytes(&self) -> Result<Vec<u8>, AnchorError> {
        for op in &self.ops {
            op.validate()?;
        }
        self.attestation.validate_ots()?;
        let mut out = Vec::with_capacity(OTS_MAGIC.len() + 2 + 32 + self.ops.len() * 34 + 16);
        out.extend_from_slice(OTS_MAGIC);
        out.push(OTS_MAJOR_VERSION);
        out.push(OTS_HASH_OP_SHA256);
        out.extend_from_slice(&self.digest);
        // Nested single-op nodes serialize with no continuation marker;
        // the leaf carries the one attestation behind a `0x00` tag.
        for op in &self.ops {
            op.write_ots(&mut out);
        }
        out.push(0x00);
        self.attestation.write_ots(&mut out);
        Ok(out)
    }

    /// Decode the OpenTimestamps binary subset (linear single-digest,
    /// single-attestation proof).
    pub fn from_ots_bytes(bytes: &[u8]) -> Result<Self, AnchorError> {
        let mut r = Reader::new(bytes);
        let magic = r.read_exact(OTS_MAGIC.len(), "OTS magic")?;
        if magic != OTS_MAGIC {
            return Err(AnchorError::BadMagic);
        }
        let version = r.read_u8("OTS version")?;
        if version != OTS_MAJOR_VERSION {
            return Err(AnchorError::UnsupportedVersion(version));
        }
        let hash_op = r.read_u8("OTS hash op")?;
        if hash_op != OTS_HASH_OP_SHA256 {
            return Err(AnchorError::UnsupportedHashOp(hash_op));
        }
        let digest: [u8; 32] = r.read_array("OTS digest")?;
        let (ops, attestation) = parse_timestamp(&mut r, OTS_MAX_DEPTH)?;
        if r.remaining() != 0 {
            return Err(AnchorError::TrailingBytes(r.remaining()));
        }
        Ok(Self {
            digest,
            created: None,
            ops,
            attestation,
            header: None,
        })
    }

    /// Serialize to the documented `limnifs-anchor-v1` JSON format.
    pub fn to_json(&self) -> Result<String, AnchorError> {
        for op in &self.ops {
            op.validate()?;
        }
        let dto = ProofJson {
            format: ANCHOR_PROOF_FORMAT.to_owned(),
            digest_algorithm: ANCHOR_DIGEST_ALGORITHM.to_owned(),
            digest: hex_encode(&self.digest),
            created: self.created,
            ops: self.ops.iter().map(OpJson::from).collect(),
            attestation: match &self.attestation {
                AnchorAttestation::BitcoinBlockHeader { height } => {
                    AttestationJson::BitcoinBlockHeader {
                        height: *height,
                        header: self.header.map(|h| h.to_hex()),
                    }
                }
                AnchorAttestation::Pending { uri } => AttestationJson::Pending {
                    calendar: uri.clone(),
                },
            },
        };
        serde_json::to_string_pretty(&dto)
            .map_err(|e| AnchorError::InvalidJson(format!("serialize: {e}")))
    }

    /// Parse the documented `limnifs-anchor-v1` JSON format.
    pub fn from_json(text: &str) -> Result<Self, AnchorError> {
        let dto: ProofJson =
            serde_json::from_str(text).map_err(|e| AnchorError::InvalidJson(e.to_string()))?;
        if dto.format != ANCHOR_PROOF_FORMAT {
            return Err(AnchorError::InvalidJson(format!(
                "unsupported format {:?} (expected {ANCHOR_PROOF_FORMAT:?})",
                dto.format
            )));
        }
        if dto.digest_algorithm != ANCHOR_DIGEST_ALGORITHM {
            return Err(AnchorError::InvalidJson(format!(
                "unsupported digest_algorithm {:?} (expected {ANCHOR_DIGEST_ALGORITHM:?})",
                dto.digest_algorithm
            )));
        }
        let digest_bytes = hex_decode(&dto.digest)?;
        let digest: [u8; 32] = digest_bytes.try_into().map_err(|v: Vec<u8>| {
            AnchorError::InvalidProof(format!("digest must be 32 bytes, got {}", v.len()))
        })?;
        let mut ops = Vec::with_capacity(dto.ops.len());
        for op in dto.ops {
            ops.push(AnchorOp::try_from(op)?);
        }
        let (attestation, header) = match dto.attestation {
            AttestationJson::BitcoinBlockHeader { height, header } => {
                let header = match header {
                    Some(hex) => Some(BitcoinHeader::from_hex(&hex)?),
                    None => None,
                };
                (AnchorAttestation::BitcoinBlockHeader { height }, header)
            }
            AttestationJson::Pending { calendar } => {
                (AnchorAttestation::Pending { uri: calendar }, None)
            }
        };
        Ok(Self {
            digest,
            created: dto.created,
            ops,
            attestation,
            header,
        })
    }

    /// Parse either encoding: OTS binary (detected by its magic) or
    /// `limnifs-anchor-v1` JSON.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AnchorError> {
        if bytes.starts_with(OTS_MAGIC) {
            return Self::from_ots_bytes(bytes);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| {
            AnchorError::InvalidProof(
                "proof is neither OTS binary nor UTF-8 JSON (run `limni anchor` to create one)"
                    .to_owned(),
            )
        })?;
        if text.trim_start().starts_with('{') {
            Self::from_json(text)
        } else {
            Err(AnchorError::InvalidProof(
                "unrecognized anchor proof format (expected OTS binary magic or a JSON object)"
                    .to_owned(),
            ))
        }
    }
}

// ---------------------------------------------------------------------
// OTS binary helpers
// ---------------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn read_u8(&mut self, what: &'static str) -> Result<u8, AnchorError> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or(AnchorError::Truncated(what))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], AnchorError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(AnchorError::Truncated(what))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(AnchorError::Truncated(what))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N], AnchorError> {
        let slice = self.read_exact(N, what)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// OTS varuint: unsigned little-endian base-128 (LEB128), at most 9
    /// bytes (63 bits).
    fn read_varuint(&mut self, what: &'static str) -> Result<u64, AnchorError> {
        let mut value = 0u64;
        let mut shift = 0u32;
        for _ in 0..9 {
            let b = self.read_u8(what)?;
            value |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err(AnchorError::VaruintTooLong)
    }

    fn read_varbytes(
        &mut self,
        max: usize,
        min: usize,
        what: &'static str,
    ) -> Result<&'a [u8], AnchorError> {
        let len_u64 = self.read_varuint(what)?;
        let len = usize::try_from(len_u64).map_err(|_| AnchorError::VarbytesOutOfRange {
            len: usize::MAX,
            min,
            max,
        })?;
        if len > max || len < min {
            return Err(AnchorError::VarbytesOutOfRange { len, min, max });
        }
        self.read_exact(len, what)
    }
}

fn write_varuint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut b = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(b);
            return;
        }
        b |= 0x80;
        out.push(b);
    }
}

fn write_varbytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_varuint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Parse the linear single-attestation timestamp that follows the
/// digest. Returns the flat ops chain and the leaf attestation.
///
/// The OTS tree encoding is `0xff <entry>` repeated for all but the
/// final entry of a node, then the final `<entry>`. A node with a
/// single op nests its child timestamp; a leaf has no ops and starts
/// its attestation with a `0x00` tag. This parser walks that nesting
/// iteratively and rejects any branch / off-leaf attestation.
fn parse_timestamp(
    r: &mut Reader<'_>,
    depth: usize,
) -> Result<(Vec<AnchorOp>, AnchorAttestation), AnchorError> {
    if depth == 0 {
        return Err(AnchorError::RecursionLimit);
    }
    let mut ops: Vec<AnchorOp> = Vec::new();
    let mut attestation: Option<AnchorAttestation> = None;
    loop {
        let tag = r.read_u8("timestamp tag")?;
        let (entry, last) = if tag == 0xff {
            (r.read_u8("timestamp entry")?, false)
        } else {
            (tag, true)
        };
        if entry == 0x00 {
            if attestation.is_some() {
                return Err(AnchorError::UnsupportedTimestampShape);
            }
            attestation = Some(AnchorAttestation::read_ots(r)?);
        } else {
            if !ops.is_empty() || attestation.is_some() {
                return Err(AnchorError::UnsupportedTimestampShape);
            }
            ops.push(AnchorOp::read_ots(entry, r)?);
        }
        if last {
            if let Some(op) = ops.pop() {
                let (child_ops, child_att) = parse_timestamp(r, depth - 1)?;
                let mut chain = Vec::with_capacity(1 + child_ops.len());
                chain.push(op);
                chain.extend(child_ops);
                return Ok((chain, child_att));
            }
            return match attestation {
                Some(att) => Ok((ops, att)),
                None => Err(AnchorError::UnsupportedTimestampShape),
            };
        }
    }
}

// ---------------------------------------------------------------------
// JSON DTOs (serde)
// ---------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct ProofJson {
    format: String,
    digest_algorithm: String,
    digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created: Option<u64>,
    #[serde(default)]
    ops: Vec<OpJson>,
    attestation: AttestationJson,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
enum OpJson {
    Sha256,
    Reverse,
    Append { arg: String },
    Prepend { arg: String },
}

impl From<&AnchorOp> for OpJson {
    fn from(op: &AnchorOp) -> Self {
        match op {
            AnchorOp::Sha256 => Self::Sha256,
            AnchorOp::Reverse => Self::Reverse,
            AnchorOp::Append(arg) => Self::Append {
                arg: hex_encode(arg),
            },
            AnchorOp::Prepend(arg) => Self::Prepend {
                arg: hex_encode(arg),
            },
        }
    }
}

impl TryFrom<OpJson> for AnchorOp {
    type Error = AnchorError;

    fn try_from(op: OpJson) -> Result<Self, AnchorError> {
        let out = match op {
            OpJson::Sha256 => Self::Sha256,
            OpJson::Reverse => Self::Reverse,
            OpJson::Append { arg } => Self::Append(hex_decode(&arg)?),
            OpJson::Prepend { arg } => Self::Prepend(hex_decode(&arg)?),
        };
        out.validate()?;
        Ok(out)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum AttestationJson {
    BitcoinBlockHeader {
        height: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header: Option<String>,
    },
    Pending {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        calendar: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256d(left: &[u8], right: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(left);
        h.update(right);
        let first = h.finalize();
        let second = Sha256::digest(&first);
        let mut out = [0u8; 32];
        out.copy_from_slice(&second);
        out
    }

    /// Fixture: `digest` is leaf 1 of a 4-leaf Bitcoin-style merkle
    /// tree (parent = SHA256d(left || right)); the ops path walks leaf
    /// 1 to the root, and the block header carries that root.
    fn fixture() -> (AnchorProof, BitcoinHeader, [u8; 32]) {
        let digest = [0x21u8; 32];
        let left = [0x11u8; 32];
        let right = [0x22u8; 32];
        let far = [0x33u8; 32];
        let node01 = sha256d(&left, &digest);
        let node23 = sha256d(&right, &far);
        let root = sha256d(&node01, &node23);
        let ops = vec![
            AnchorOp::Prepend(left.to_vec()),
            AnchorOp::Sha256,
            AnchorOp::Sha256,
            AnchorOp::Append(node23.to_vec()),
            AnchorOp::Sha256,
            AnchorOp::Sha256,
        ];
        let header = BitcoinHeader {
            version: 0x2000_0000,
            prev_block: [0x44; 32],
            merkle_root: root,
            time: 1_733_000_000,
            bits: 0x1d00_ffff,
            nonce: 42,
        };
        let proof = AnchorProof {
            digest,
            created: Some(1_733_000_100),
            ops,
            attestation: AnchorAttestation::BitcoinBlockHeader { height: 900_000 },
            header: Some(header),
        };
        (proof, header, root)
    }

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(
            hex_decode("000FA5ff").unwrap(),
            vec![0x00, 0x0f, 0xa5, 0xff]
        );
        assert!(matches!(hex_decode("abc"), Err(AnchorError::InvalidHex(_))));
        assert!(matches!(hex_decode("zz"), Err(AnchorError::InvalidHex(_))));
    }

    #[test]
    fn sha256_op_matches_known_vector() {
        let expected =
            hex_decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                .expect("vector");
        assert_eq!(AnchorOp::Sha256.apply(b"abc").expect("hash"), expected);
    }

    #[test]
    fn append_prepend_reverse_apply() {
        assert_eq!(
            AnchorOp::Append(b"cd".to_vec()).apply(b"ab").unwrap(),
            b"abcd"
        );
        assert_eq!(
            AnchorOp::Prepend(b"ab".to_vec()).apply(b"cd").unwrap(),
            b"abcd"
        );
        assert_eq!(AnchorOp::Reverse.apply(b"abc").unwrap(), b"cba");
        assert_eq!(
            AnchorOp::Reverse.apply(b"").unwrap_err(),
            AnchorError::EmptyMessage
        );
        assert_eq!(
            AnchorOp::Append(Vec::new()).apply(b"x").unwrap_err(),
            AnchorError::EmptyArg
        );
        let too_big = vec![0u8; OTS_MAX_RESULT_LENGTH];
        assert!(matches!(
            AnchorOp::Append(too_big.clone()).apply(b"x").unwrap_err(),
            AnchorError::ResultTooLong(_)
        ));
        assert!(matches!(
            AnchorOp::Sha256
                .apply(&vec![0u8; OTS_MAX_MSG_LENGTH + 1])
                .unwrap_err(),
            AnchorError::MessageTooLong(_)
        ));
        assert!(matches!(
            AnchorOp::Append(too_big).apply(b"x").unwrap_err(),
            AnchorError::ResultTooLong(_)
        ));
    }

    #[test]
    fn op_spec_round_trips() {
        let ops = vec![
            AnchorOp::Sha256,
            AnchorOp::Reverse,
            AnchorOp::Append(vec![0xde, 0xad]),
            AnchorOp::Prepend(vec![0xbe, 0xef]),
        ];
        let spec = ops.iter().map(AnchorOp::spec).collect::<Vec<_>>().join(",");
        assert_eq!(spec, "sha256,reverse,append:dead,prepend:beef");
        assert_eq!(AnchorOp::parse_spec_list(&spec).unwrap(), ops);
        // Whitespace/newline-separated specs parse too (ops files).
        assert_eq!(
            AnchorOp::parse_spec_list("sha256\nreverse\tprepend:beef").unwrap(),
            vec![
                AnchorOp::Sha256,
                AnchorOp::Reverse,
                AnchorOp::Prepend(vec![0xbe, 0xef])
            ]
        );
        assert_eq!(AnchorOp::parse_spec_list("  ").unwrap(), Vec::new());
        assert!(AnchorOp::parse_spec("nope").is_err());
        assert!(AnchorOp::parse_spec("append:").is_err());
        assert!(AnchorOp::parse_spec("append:abc").is_err());
    }

    #[test]
    fn bitcoin_header_round_trips_wire_layout() {
        let (_, header, _) = fixture();
        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), BITCOIN_HEADER_LEN);
        // Field offsets: version LE 0..4, merkle root 36..68, time 68..72.
        assert_eq!(&bytes[0..4], &0x2000_0000u32.to_le_bytes());
        assert_eq!(&bytes[36..68], &header.merkle_root);
        assert_eq!(&bytes[68..72], &header.time.to_le_bytes());
        assert_eq!(BitcoinHeader::parse(&bytes).unwrap(), header);
        assert_eq!(BitcoinHeader::from_hex(&header.to_hex()).unwrap(), header);
        assert!(matches!(
            BitcoinHeader::parse(&bytes[..79]).unwrap_err(),
            AnchorError::BadHeaderLength(79)
        ));
    }

    #[test]
    fn fixture_proof_verifies_against_embedded_and_supplied_header() {
        let (proof, header, root) = fixture();
        let digest = proof.digest;
        let expected = AnchorStatus::Verified {
            merkle_root: root,
            block_height: 900_000,
            block_time: header.time,
        };
        // Embedded header (JSON-style proof, no header argument).
        let report = proof.verify(&digest, None).expect("verify embedded");
        assert_eq!(report.status, expected);
        // Explicitly supplied header matching the embedded one.
        let report = proof
            .verify(&digest, Some(&header))
            .expect("verify supplied");
        assert_eq!(report.status, expected);
        // Path only: no header anywhere (OTS-style proof).
        let parsed = AnchorProof::from_ots_bytes(&proof.to_ots_bytes().unwrap()).unwrap();
        let report = parsed.verify(&digest, None).expect("verify path");
        assert_eq!(
            report.status,
            AnchorStatus::PathVerified { merkle_root: root }
        );
        let report = parsed.verify(&digest, Some(&header)).expect("verify hdr");
        assert_eq!(report.status, expected);
    }

    #[test]
    fn tampered_digest_ops_and_header_fail() {
        let (proof, header, _) = fixture();
        let digest = proof.digest;
        let mut wrong_digest = digest;
        wrong_digest[0] ^= 0x01;
        assert!(matches!(
            proof.verify(&wrong_digest, None).unwrap_err(),
            AnchorError::DigestMismatch { .. }
        ));

        let mut tampered_ops = proof.clone();
        if let AnchorOp::Prepend(arg) = &mut tampered_ops.ops[0] {
            arg[0] ^= 0x01;
        }
        assert!(matches!(
            tampered_ops.verify(&digest, None).unwrap_err(),
            AnchorError::MerkleRootMismatch { .. }
        ));

        let mut bad_header = header;
        bad_header.merkle_root[0] ^= 0x01;
        // Conflict with the embedded header.
        assert_eq!(
            proof.verify(&digest, Some(&bad_header)).unwrap_err(),
            AnchorError::HeaderConflict
        );
        // No embedded header: the bad header is checked against the path.
        let ots = AnchorProof::from_ots_bytes(&proof.to_ots_bytes().unwrap()).unwrap();
        assert!(matches!(
            ots.verify(&digest, Some(&bad_header)).unwrap_err(),
            AnchorError::MerkleRootMismatch { .. }
        ));
    }

    #[test]
    fn json_round_trip_carries_embedded_header() {
        let (proof, header, root) = fixture();
        let json = proof.to_json().expect("to_json");
        assert!(json.contains("\"format\": \"limnifs-anchor-v1\""), "{json}");
        assert!(json.contains("\"digest_algorithm\": \"blake3\""), "{json}");
        assert!(
            json.contains("\"kind\": \"bitcoin-block-header\""),
            "{json}"
        );
        let parsed = AnchorProof::from_json(&json).expect("from_json");
        assert_eq!(parsed, proof);
        assert_eq!(parsed.header, Some(header));
        let report = parsed.verify(&proof.digest, None).expect("verify");
        assert_eq!(
            report.status,
            AnchorStatus::Verified {
                merkle_root: root,
                block_height: 900_000,
                block_time: header.time,
            }
        );
        // Auto-detection routes JSON to the JSON parser.
        assert_eq!(
            AnchorProof::from_bytes(json.as_bytes()).expect("from_bytes"),
            proof
        );
    }

    #[test]
    fn ots_binary_round_trips_with_magic_and_exact_encoding() {
        let (proof, _, _) = fixture();
        let bytes = proof.to_ots_bytes().expect("encode");
        assert!(bytes.starts_with(OTS_MAGIC));
        assert_eq!(bytes[OTS_MAGIC.len()], OTS_MAJOR_VERSION);
        assert_eq!(bytes[OTS_MAGIC.len() + 1], OTS_OP_SHA256);
        assert_eq!(
            &bytes[OTS_MAGIC.len() + 2..OTS_MAGIC.len() + 34],
            &proof.digest
        );
        // No continuation markers: a linear chain is nested single-op
        // nodes; the leaf attestation starts with 0x00 right after the
        // last op byte.
        let ops_bytes = &bytes[OTS_MAGIC.len() + 34..];
        assert_eq!(ops_bytes[0], OTS_OP_PREPEND);
        let parsed = AnchorProof::from_ots_bytes(&bytes).expect("decode");
        assert_eq!(parsed.digest, proof.digest);
        assert_eq!(parsed.ops, proof.ops);
        assert_eq!(parsed.attestation, proof.attestation);
        assert_eq!(parsed.header, None);
        // And `from_bytes` detects the magic.
        assert_eq!(AnchorProof::from_bytes(&bytes).unwrap(), parsed);
    }

    #[test]
    fn ots_empty_ops_is_a_leaf_attestation() {
        let proof = AnchorProof {
            digest: [0x77; 32],
            created: None,
            ops: Vec::new(),
            attestation: AnchorAttestation::BitcoinBlockHeader { height: 1 },
            header: None,
        };
        let bytes = proof.to_ots_bytes().expect("encode");
        assert_eq!(*bytes.last().unwrap(), 0x01); // height payload byte
        let parsed = AnchorProof::from_ots_bytes(&bytes).expect("decode");
        assert_eq!(parsed.ops, Vec::new());
        assert_eq!(parsed.attestation, proof.attestation);
    }

    #[test]
    fn ots_varuint_boundaries_round_trip() {
        for height in [
            0u64,
            127,
            128,
            16_383,
            16_384,
            0x00ff_ffff,
            u64::from(u32::MAX),
        ] {
            let mut proof = fixture().0;
            proof.attestation = AnchorAttestation::BitcoinBlockHeader { height };
            let bytes = proof.to_ots_bytes().expect("encode");
            let parsed = AnchorProof::from_ots_bytes(&bytes).expect("decode");
            assert_eq!(parsed.attestation, proof.attestation, "height {height}");
        }
        let mut too_big = fixture().0;
        too_big.attestation = AnchorAttestation::BitcoinBlockHeader {
            height: u64::from(u32::MAX) + 1,
        };
        assert!(too_big.to_ots_bytes().is_err());
    }

    #[test]
    fn ots_pending_attestation_round_trips() {
        let mut proof = fixture().0;
        proof.ops = vec![AnchorOp::Sha256];
        proof.attestation = AnchorAttestation::Pending {
            uri: DEFAULT_OTS_CALENDAR.to_owned(),
        };
        proof.header = None;
        let bytes = proof.to_ots_bytes().expect("encode");
        let parsed = AnchorProof::from_ots_bytes(&bytes).expect("decode");
        assert_eq!(parsed.attestation, proof.attestation);
        assert_eq!(parsed.ops, proof.ops);
        let report = parsed.verify(&proof.digest, None).expect("verify");
        assert_eq!(report.status, AnchorStatus::Pending);

        // JSON round trip of the pending attestation.
        let json = proof.to_json().expect("json");
        let from_json = AnchorProof::from_json(&json).expect("parse json");
        assert_eq!(from_json.attestation, proof.attestation);
        assert_eq!(from_json.header, None);
        // A URI outside the OTS allowed set is rejected on OTS encode.
        let mut bad = proof;
        bad.attestation = AnchorAttestation::Pending {
            uri: "https://example.com/?q=1".to_owned(),
        };
        assert!(bad.to_ots_bytes().is_err());
    }

    #[test]
    fn ots_parser_rejects_malformed_inputs() {
        let (proof, _, _) = fixture();
        let bytes = proof.to_ots_bytes().expect("encode");

        let mut bad_magic = bytes.clone();
        bad_magic[1] = b'X';
        assert_eq!(
            AnchorProof::from_ots_bytes(&bad_magic).unwrap_err(),
            AnchorError::BadMagic
        );

        let mut bad_version = bytes.clone();
        bad_version[OTS_MAGIC.len()] = 2;
        assert_eq!(
            AnchorProof::from_ots_bytes(&bad_version).unwrap_err(),
            AnchorError::UnsupportedVersion(2)
        );

        let mut bad_hash_op = bytes.clone();
        bad_hash_op[OTS_MAGIC.len() + 1] = 0x02;
        assert_eq!(
            AnchorProof::from_ots_bytes(&bad_hash_op).unwrap_err(),
            AnchorError::UnsupportedHashOp(2)
        );

        assert!(matches!(
            AnchorProof::from_ots_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
            AnchorError::Truncated(_)
        ));

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            AnchorProof::from_ots_bytes(&trailing).unwrap_err(),
            AnchorError::TrailingBytes(1)
        );

        // Unknown op tag: magic + version + hash op + digest + 0x99.
        let mut unknown_op = Vec::new();
        unknown_op.extend_from_slice(OTS_MAGIC);
        unknown_op.push(OTS_MAJOR_VERSION);
        unknown_op.push(OTS_HASH_OP_SHA256);
        unknown_op.extend_from_slice(&proof.digest);
        unknown_op.push(0x99);
        assert_eq!(
            AnchorProof::from_ots_bytes(&unknown_op).unwrap_err(),
            AnchorError::UnknownOpTag(0x99)
        );

        // Unknown attestation tag: 0x00 then an all-zero 8-byte tag
        // with an empty payload.
        let mut unknown_att = Vec::new();
        unknown_att.extend_from_slice(OTS_MAGIC);
        unknown_att.push(OTS_MAJOR_VERSION);
        unknown_att.push(OTS_HASH_OP_SHA256);
        unknown_att.extend_from_slice(&proof.digest);
        unknown_att.push(0x00);
        unknown_att.extend_from_slice(&[0u8; 8]);
        unknown_att.push(0x00);
        assert_eq!(
            AnchorProof::from_ots_bytes(&unknown_att).unwrap_err(),
            AnchorError::UnknownAttestationTag([0u8; 8])
        );
    }

    #[test]
    fn ots_parser_rejects_branching_and_multiple_attestations() {
        let (proof, _, _) = fixture();
        let mut prefix = Vec::new();
        prefix.extend_from_slice(OTS_MAGIC);
        prefix.push(OTS_MAJOR_VERSION);
        prefix.push(OTS_HASH_OP_SHA256);
        prefix.extend_from_slice(&proof.digest);

        // Attestation at a node that also has an op continuation.
        let mut att = Vec::new();
        att.extend_from_slice(&OTS_ATTESTATION_BITCOIN_BLOCK_HEADER);
        att.push(0x01); // payload length 1
        att.push(0x01); // height 1

        let mut off_leaf = prefix.clone();
        off_leaf.push(0xff);
        off_leaf.push(0x00);
        off_leaf.extend_from_slice(&att);
        off_leaf.push(OTS_OP_SHA256);
        assert_eq!(
            AnchorProof::from_ots_bytes(&off_leaf).unwrap_err(),
            AnchorError::UnsupportedTimestampShape
        );

        // Two attestations at the leaf.
        let mut multi = prefix;
        multi.push(0xff);
        multi.push(0x00);
        multi.extend_from_slice(&att);
        multi.push(0x00);
        multi.extend_from_slice(&att);
        assert_eq!(
            AnchorProof::from_ots_bytes(&multi).unwrap_err(),
            AnchorError::UnsupportedTimestampShape
        );
    }

    #[test]
    fn json_rejects_wrong_format_algorithm_and_digest_length() {
        let (proof, _, _) = fixture();
        let json = proof.to_json().unwrap();
        let wrong_format = json.replace("limnifs-anchor-v1", "other-format");
        assert!(matches!(
            AnchorProof::from_json(&wrong_format).unwrap_err(),
            AnchorError::InvalidJson(_)
        ));
        let wrong_alg = json.replace("\"blake3\"", "\"sha256\"");
        assert!(matches!(
            AnchorProof::from_json(&wrong_alg).unwrap_err(),
            AnchorError::InvalidJson(_)
        ));
        let short_digest = json.replace(&hex_encode(&proof.digest), "abcd");
        assert!(matches!(
            AnchorProof::from_json(&short_digest).unwrap_err(),
            AnchorError::InvalidProof(_)
        ));
    }
}
