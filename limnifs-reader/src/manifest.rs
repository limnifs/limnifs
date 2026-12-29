//! Manifest parsing and `ManifestRoot` recomputation
//! (wire-format §5.1–§5.4, §5.6–§5.10; `bit-level/30`–`39`, `46`).

use crate::{b3, corrupt, unsupported, Cur, Result};

/// One entry of the manifest's slab index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlabIndexEntry {
    /// Per-image slab ordinal (`SlabId.ordinal`).
    pub ordinal: u64,
    /// `SlabId.hash` — BLAKE3 of the slab's content.
    pub hash: [u8; 32],
    /// Locator URIs for the slab's bytes.
    pub locators: Vec<String>,
}

/// The parsed manifest sections this minimal reader understands, plus
/// the recomputed `ManifestRoot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// `BLAKE3("limnifs/v1" || ten section hashes)` — §5.10.
    pub root: [u8; 32],
    /// `BLAKE3(uncompressed metadata blob)` from the metadata reference.
    pub metadata_hash: [u8; 32],
    /// Metadata payload codec id (v1 references: `0x00` store).
    pub metadata_codec: u8,
    /// Uncompressed metadata blob length (v2 references; 0 = unstated,
    /// e.g. a v1 reference with an external blob).
    pub metadata_uncompressed_len: u32,
    /// Locator URIs for the metadata blob.
    pub metadata_locators: Vec<String>,
    /// Inline metadata payload (on-wire bytes, decoded with
    /// [`Manifest::metadata_codec`]); empty when external.
    pub inline_metadata: Vec<u8>,
    /// The slab index entries in manifest order.
    pub slab_index: Vec<SlabIndexEntry>,
    /// History entry op bytes (`0x01` build, `0x02` delta, ...).
    pub history_ops: Vec<u8>,
}

/// Feature flags this reader recognises (registries/14): an unknown
/// *required* flag is `Unsupported`, an unknown optional flag ignored.
const KNOWN_FLAGS: &[u16] = &[
    0x0001, // EC
    0x0002, // DMS
    0x0003, // slab hints
    0x0004, // vault ref
    0x0010, // file: locator
    0x0011, // http:
    0x0012, // https:
    0x0013, // s3:
    0x0014, // ipfs:
    0x0020, // zstd codec
    0x0021, // lzma codec
    0x0022, // brotli codec
    0x0100, // solid-blocks-v2
    0x0101, // rename-ops
    0x0102, // dms-time-lock
];

/// The ten-slot preimage domain separator (spec §1.2).
const MERKLE_DOMAIN: &[u8] = b"limnifs/v1";

/// Parse the required manifest sections and recompute the root.
///
/// Trailing trailer sections (profile descriptor, dictionary section,
/// slab hints, vault reference) are not needed for extraction and are
/// ignored; a delta image (history op `0x02`) is rejected because its
/// root commits to the delta-linkage trailer this reader does not
/// resolve.
///
/// # Errors
/// [`crate::Error::Corrupt`] on any structural violation,
/// [`crate::Error::Unsupported`] for versions or flags outside v1.
#[allow(clippy::too_many_lines)]
pub(crate) fn parse_manifest(bytes: &[u8]) -> Result<Manifest> {
    let mut cur = Cur::new(bytes);

    // §5.1 magic + header (16 bytes).
    if cur.take(4)? != b"LMFS" {
        return Err(corrupt("bad manifest magic (expected LMFS)"));
    }
    let v_drop = cur.u16()?;
    let v_meta = cur.u16()?;
    let v_manifest = cur.u16()?;
    if (v_drop, v_meta, v_manifest) != (1, 1, 1) {
        return Err(unsupported(format!(
            "manifest versions (drop store {v_drop}, metadata {v_meta}, manifest {v_manifest}); v1 is 1.1.1"
        )));
    }
    if cur.take(6)?.iter().any(|&b| b != 0) {
        return Err(corrupt("manifest header reserved bytes are not zero"));
    }
    let header_end = cur.pos();

    // §5.2 feature flags: [version u8][count u32][(flag_id u16, required u8) * n].
    let flags_start = cur.pos();
    let fv = cur.u8()?;
    if fv != 1 {
        return Err(unsupported(format!("feature flags section version {fv}")));
    }
    let flag_count = cur.u32()?;
    if flag_count as usize > cur.remaining() / 3 {
        return Err(corrupt("feature flag count exceeds the manifest size"));
    }
    let mut has_ec = false;
    let mut has_dms = false;
    for _ in 0..flag_count {
        let id = cur.u16()?;
        let required = cur.u8()?;
        if required > 1 {
            return Err(corrupt("feature flag required byte is not 0 or 1"));
        }
        if id == 0x0001 {
            has_ec = true;
        }
        if id == 0x0002 {
            has_dms = true;
        }
        if required == 1 && !KNOWN_FLAGS.contains(&id) {
            return Err(unsupported(format!("required feature flag 0x{id:04X}")));
        }
    }
    let flags_end = cur.pos();

    // §5.3 metadata reference (v1: verbatim; v2: compressed payload).
    let metaref_start = cur.pos();
    let mv = cur.u8()?;
    let (metadata_hash, metadata_uncompressed_len, metadata_codec, locator_count) = match mv {
        1 => (cur.arr32()?, 0u32, 0x00u8, cur.u32()?),
        2 => {
            let hash = cur.arr32()?;
            let ulen = cur.u32()?;
            let codec = cur.u8()?;
            let lc = cur.u32()?;
            (hash, ulen, codec, lc)
        }
        other => {
            return Err(unsupported(format!(
                "metadata reference section version {other}"
            )));
        }
    };
    let metadata_locators = read_locators(&mut cur, locator_count)?;
    let inline_len = cur.u32()? as usize;
    let inline_metadata = cur.take(inline_len)?.to_vec();
    if locator_count == 0 && inline_metadata.is_empty() {
        return Err(corrupt(
            "metadata reference has neither locators nor inline metadata",
        ));
    }
    let metaref_end = cur.pos();

    // §5.4 slab index: [version u8][count u32][(slab_id 40 B, locator_count u32, locators)].
    let slab_index_start = cur.pos();
    let sv = cur.u8()?;
    if sv != 1 {
        return Err(unsupported(format!("slab index section version {sv}")));
    }
    let slab_count = cur.u32()?;
    if slab_count as usize > cur.remaining() / 44 {
        return Err(corrupt("slab index count exceeds the manifest size"));
    }
    let mut slab_index = Vec::with_capacity(slab_count as usize);
    for _ in 0..slab_count {
        let ordinal = cur.u64()?;
        let hash = cur.arr32()?;
        let lc = cur.u32()?;
        if lc == 0 {
            return Err(corrupt("slab index entry with zero locators"));
        }
        slab_index.push(SlabIndexEntry {
            ordinal,
            hash,
            locators: read_locators(&mut cur, lc)?,
        });
    }
    let slab_index_end = cur.pos();

    // §5.6 EC params (optional; flag 0x0001). Parsed to find the section
    // end; the bytes feed the ec_params Merkle slot.
    let ec_start = cur.pos();
    if has_ec {
        let ev = cur.u8()?;
        if ev != 1 {
            return Err(unsupported(format!("ec params section version {ev}")));
        }
        let _k = cur.u8()?;
        let _m = cur.u8()?;
        let _poly = cur.u16()?;
        let override_count = cur.u32()?;
        if override_count as usize > cur.remaining() / 42 {
            return Err(corrupt(
                "ec params override count exceeds the manifest size",
            ));
        }
        for _ in 0..override_count {
            cur.take(40)?; // slab_id
            let _k = cur.u8()?;
            let _m = cur.u8()?;
        }
    }
    let ec_end = cur.pos();

    // §5.7 DMS policy (optional; flag 0x0002).
    let dms_start = cur.pos();
    if has_dms {
        let dv = cur.u8()?;
        if dv != 1 {
            return Err(unsupported(format!("dms policy section version {dv}")));
        }
        let scheme = cur.u8()?;
        if scheme != 0 {
            return Err(unsupported(format!("dms scheme {scheme}")));
        }
        let _k = cur.u8()?;
        let _n = cur.u8()?;
        let share_count = cur.u32()?;
        for _ in 0..share_count {
            let custodian_len = cur.u32()? as usize;
            cur.take(custodian_len)?;
            let data_len = cur.u32()? as usize;
            cur.take(data_len)?;
        }
        let hint_len = cur.u32()? as usize;
        cur.take(hint_len)?;
    }
    let dms_end = cur.pos();

    // §5.9 history: [version u8][entry_count u32][entries].
    let history_start = cur.pos();
    let hv = cur.u8()?;
    if hv != 1 {
        return Err(unsupported(format!("history section version {hv}")));
    }
    let history_count = cur.u32()?;
    if history_count == 0 {
        return Err(corrupt("history section has no entries"));
    }
    let mut history_ops = Vec::with_capacity(history_count.min(64) as usize);
    for _ in 0..history_count {
        let op = cur.u8()?;
        history_ops.push(op);
        let _timestamp = cur.u64()?;
        let input_count = cur.u32()?;
        if input_count as usize > cur.remaining() / 32 {
            return Err(corrupt("history input count exceeds the manifest size"));
        }
        cur.take(input_count as usize * 32)?;
        let params_len = cur.u32()? as usize;
        cur.take(params_len)?;
    }
    let history_end = cur.pos();

    if history_ops.contains(&0x02) {
        return Err(unsupported(
            "delta images are not supported by this minimal reader (the root commits to the delta linkage trailer)",
        ));
    }

    // §5.10 Merkle root: BLAKE3("limnifs/v1" || ten 32-byte slots).
    let mut hasher = blake3::Hasher::new();
    hasher.update(MERKLE_DOMAIN);
    hasher.update(&metadata_hash);
    hasher.update(&b3(&bytes[..header_end]));
    hasher.update(&b3(&bytes[flags_start..flags_end]));
    hasher.update(&b3(&bytes[metaref_start..metaref_end]));
    hasher.update(&b3(&bytes[slab_index_start..slab_index_end]));
    hasher.update(&b3(&[])); // crypto_params: empty in v1
    hasher.update(&b3(&bytes[ec_start..ec_end]));
    hasher.update(&b3(&bytes[dms_start..dms_end]));
    hasher.update(&b3(&[])); // delta_linkage: empty for standalone images
    hasher.update(&b3(&bytes[history_start..history_end]));
    let mut root = [0u8; 32];
    root.copy_from_slice(hasher.finalize().as_bytes());

    Ok(Manifest {
        root,
        metadata_hash,
        metadata_codec,
        metadata_uncompressed_len,
        metadata_locators,
        inline_metadata,
        slab_index,
        history_ops,
    })
}

fn read_locators(cur: &mut Cur<'_>, count: u32) -> Result<Vec<String>> {
    if count as usize > cur.remaining() / 4 {
        return Err(corrupt("locator count exceeds the section size"));
    }
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let len = cur.u32()? as usize;
        let bytes = cur.take(len)?;
        let uri =
            std::str::from_utf8(bytes).map_err(|_| corrupt("locator URI is not valid UTF-8"))?;
        out.push(uri.to_string());
    }
    Ok(out)
}
