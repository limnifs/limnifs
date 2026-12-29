//! Slab parsing and codec dispatch (wire-format §3; `bit-level/30`,
//! `31`, `48`).

use crate::{b3, corrupt, unsupported, Cur, Result};

/// One 50-byte drop record (`bit-level/31`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropRecord {
    /// `BLAKE3(plaintext)` identity.
    pub drop_id: [u8; 32],
    /// Plaintext length after decode.
    pub plaintext_len: u32,
    /// Codec id (byte 36 of the record).
    pub codec: u8,
    /// AEAD id (byte 37).
    pub aead: u8,
    /// EC id (byte 38).
    pub ec: u8,
    /// Solid window index (byte 39).
    pub solid_window_index: u8,
    /// Offset inside the solid window (bytes 40..44).
    pub offset_in_window: u32,
    /// Stored length inside the solid window (bytes 44..48).
    pub len_in_window: u32,
    /// Dictionary id reference (byte 48; 0xFF = none).
    pub dict_id: u8,
    /// Record flags (byte 49; bit 0 = SEEKABLE container).
    pub flags: u8,
}

/// One parsed slab: the LIM1 header fields, the drop records and the
/// window bytes that follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slab {
    /// `SlabId.ordinal`.
    pub ordinal: u64,
    /// `SlabId.hash` (BLAKE3 of the slab content, header excluded).
    pub hash: [u8; 32],
    /// The complete slab bytes.
    pub bytes: Vec<u8>,
    /// Drop records in declaration order.
    pub records: Vec<DropRecord>,
    /// Offset where the solid window starts (after the header + records).
    pub window_start: usize,
}

/// Width of the `LIM1` slab header.
pub(crate) const SLAB_HEADER_LEN: usize = 56;

/// Width of one drop record.
pub(crate) const DROP_RECORD_LEN: usize = 50;

/// Parse one slab (`LIM1` header, 50-byte drop records, then the solid
/// window).
///
/// # Errors
/// [`crate::Error::Corrupt`] on any structural violation,
/// [`crate::Error::Unsupported`] for a slab version, EC descriptor or
/// crypto hint outside the minimal subset.
pub(crate) fn parse_slab(bytes: &[u8]) -> Result<Slab> {
    let mut cur = Cur::new(bytes);
    if cur.take(4)? != b"LIM1" {
        return Err(corrupt("bad slab magic (expected LIM1)"));
    }
    let version = cur.u16()?;
    if version != 1 {
        return Err(unsupported(format!("slab format version {version}")));
    }
    let ordinal = cur.u64()?;
    let hash = cur.arr32()?;
    let total_length = cur.u64()?;
    let ec_descriptor = cur.u8()?;
    let crypto_hint = cur.u8()?;
    if total_length != bytes.len() as u64 {
        return Err(corrupt(format!(
            "slab total_length {total_length} != buffer length {}",
            bytes.len()
        )));
    }
    if ec_descriptor != 0 {
        return Err(unsupported(format!(
            "erasure-coded slab (descriptor 0x{ec_descriptor:02X})"
        )));
    }
    if crypto_hint != 0 {
        return Err(unsupported(format!(
            "sealed slab (crypto hint 0x{crypto_hint:02X})"
        )));
    }
    // The drop-record count is not stored: walk records until the
    // remaining bytes equal the sum of the records' window lengths.
    let mut records: Vec<DropRecord> = Vec::new();
    let mut window_len_sum: u64 = 0;
    loop {
        let remaining = total_length - cur.pos() as u64;
        if remaining == window_len_sum {
            break;
        }
        if remaining < window_len_sum || remaining < DROP_RECORD_LEN as u64 {
            return Err(corrupt("slab record table does not meet the solid window"));
        }
        let drop_id = cur.arr32()?;
        let plaintext_len = cur.u32()?;
        let codec = cur.u8()?;
        let aead = cur.u8()?;
        let ec = cur.u8()?;
        let solid_window_index = cur.u8()?;
        let offset_in_window = cur.u32()?;
        let len_in_window = cur.u32()?;
        let dict_id = cur.u8()?;
        let flags = cur.u8()?;
        if solid_window_index != 0 {
            return Err(unsupported("multi-window slabs (solid_window_index != 0)"));
        }
        if aead != 0 {
            return Err(unsupported(format!("AEAD-sealed drop (aead 0x{aead:02X})")));
        }
        if ec != 0 {
            return Err(unsupported(format!("erasure-coded drop (ec 0x{ec:02X})")));
        }
        window_len_sum = window_len_sum
            .checked_add(u64::from(len_in_window))
            .ok_or_else(|| corrupt("solid window length overflow"))?;
        records.push(DropRecord {
            drop_id,
            plaintext_len,
            codec,
            aead,
            ec,
            solid_window_index,
            offset_in_window,
            len_in_window,
            dict_id,
            flags,
        });
    }
    let window_start = cur.pos();
    if window_len_sum != (bytes.len() - window_start) as u64 {
        return Err(corrupt("solid window length mismatch"));
    }
    Ok(Slab {
        ordinal,
        hash,
        bytes: bytes.to_vec(),
        records,
        window_start,
    })
}

/// `SlabId.hash` is `BLAKE3` over the slab content after the 56-byte
/// header.
pub(crate) fn slab_content_hash(slab: &Slab) -> [u8; 32] {
    b3(&slab.bytes[SLAB_HEADER_LEN..])
}
