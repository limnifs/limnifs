//! Tensor-level ML delta codec (`0x39`, `ml-tensor-delta`, `MTD1`
//! container, #656).
//!
//! Unlike [`super::MlXformCodec`] (`ml-xform`), which canonicalises a
//! whole model container into one self-contained stream, this codec
//! encodes **one drop against another drop** — the base drop named by a
//! 32-byte `DropId` embedded in the payload. The reader resolves that
//! id through the store (own image first, then the layer/vault base
//! resolution) and hands the base plaintext back to the decoder; the
//! `BLAKE3(base) == base_drop_id` commitment is verified before any
//! reconstruction.
//!
//! The writer's opt-in tensor path splits a model container into
//! per-tensor content-addressed drops (`BLAKE3(stored tensor bytes)`).
//! Identical tensors between a base snapshot and a fine-tune therefore
//! dedupe by `DropId` with no delta at all; changed tensors become
//! `MTD1` delta drops, and literal segments (container headers) may use
//! the byte-XOR mode. Decode is bit-exact: the reconstructed plaintext
//! is checked against the drop's own `DropId` by the reader, exactly
//! like any other drop.
//!
//! ## Container `MTD1`
//!
//! ```text
//! magic "MTD1" (4 B)
//! u8 mode (0 = tensor delta, 1 = byte XOR)
//! u32 plaintext_len (target drop plaintext length, LE)
//! u32 payload_len   (transformed payload length, LE)
//! xz stream of the payload (`payload_len` plaintext bytes, profile tunables)
//! ```
//!
//! Mode 1 (byte XOR) payload:
//!
//! ```text
//! base_drop_id: 32 B
//! residual: plaintext_len bytes (target XOR base)
//! ```
//!
//! Mode 0 (tensor delta) payload:
//!
//! ```text
//! base_drop_id: 32 B
//! u8 op (0 = XOR, 1 = float convert, 2 = quantised)
//! u8 target_type (wire code), u8 target_rank, rank × u64 LE dims
//! u8 target_layout (0 direct, 1 reverse-axes)
//! u8 base_type (wire code), u8 base_rank, rank × u64 LE dims
//! u8 base_layout (0 direct, 1 reverse-axes)
//! residual: plaintext_len bytes
//! ```
//!
//! The residual is computed in **canonical** (row-major) tensor order:
//! `target_canonical XOR predictor(base_canonical)`. For ops 0 and 1
//! with standard element types the residual bytes are byte-plane
//! shuffled by the element width before the xz stream (decode
//! unshuffles). For op 2 the residual is a per-block stream: the
//! target block's scale header bytes verbatim followed by the
//! quantised code bytes XOR the codes predicted from the base tensor's
//! dequantised values; the decoder rebuilds the exact GGML storage
//! block layout.
//!
//! Old readers do not know codec `0x39` and reject such drops as an
//! unsupported codec; the codec is only ever emitted by the opt-in
//! tensor-dedup writer path.

use super::super::{Codec, CodecTunables, CoreError, CODEC_XZ};
use super::tensor::{
    apply_layout, dequant_supported, dequant_to_f32, elem_size_for_layout, float_convert,
    quant_header_len, quant_predict_block, shuffle_bytes, unshuffle_bytes, TensorType,
};
use super::{checked_numel, reverse_axes, Layout};
use crate::merkle::hash_section;

const MAGIC: &[u8; 4] = b"MTD1";
const HEADER_LEN: usize = 13;
pub const MODE_TENSOR_DELTA: u8 = 0;
pub const MODE_BYTE_XOR: u8 = 1;

pub const OP_XOR: u8 = 0;
pub const OP_FLOAT_CONVERT: u8 = 1;
pub const OP_QUANT: u8 = 2;

const MAX_RANK: usize = 32;
/// Extra payload bytes beyond the residual (ids, descriptors) accepted
/// when bounding the declared `payload_len` before decompression.
const PAYLOAD_SLACK: usize = 64 * 1024;

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

fn unsupported(reason: impl Into<String>) -> CoreError {
    CoreError::UnsupportedFeature {
        feature: reason.into(),
    }
}

/// Canonicalise a tensor's stored bytes to row-major canonical order.
fn canonicalize(
    stored: &[u8],
    dtype: TensorType,
    shape: &[u64],
    layout: Layout,
) -> Option<Vec<u8>> {
    let numel = checked_numel(shape)?;
    let expected = dtype.checked_bytes(numel)?;
    if stored.len() != expected {
        return None;
    }
    match layout {
        Layout::Direct => Some(stored.to_vec()),
        Layout::ReverseAxes => {
            let elem = elem_size_for_layout(dtype, Layout::ReverseAxes)?;
            // `shape` is the canonical shape; the stored bytes carry the
            // reversed axis order, and `reverse_axes` takes the input
            // tensor's own shape (the reversal is self-inverse when each
            // direction is given its input's shape).
            let stored_shape: Vec<u64> = shape.iter().rev().copied().collect();
            reverse_axes(stored, &stored_shape, elem)
        }
    }
}

fn xor_into(out: &mut [u8], a: &[u8], b: &[u8]) {
    for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        *o = x ^ y;
    }
}

fn xor_vec(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    if a.len() != b.len() {
        return None;
    }
    let mut out = vec![0u8; a.len()];
    xor_into(&mut out, a, b);
    Some(out)
}

/// Byte-shuffle lane width for the tensor residual of `dtype` (0 = no
/// shuffle): plain element types shuffle by their element size, GGML
/// block-quantised types and 1-byte types do not.
fn shuffle_width(dtype: TensorType) -> usize {
    match dtype {
        TensorType::Ggml(id) => match super::gguf::ggml_plain_dtype(id) {
            Some(d) => {
                let s = d.elem_size();
                if s > 1 {
                    s
                } else {
                    0
                }
            }
            None => 0,
        },
        other => {
            let block = other.block_layout();
            match block {
                Some(b) if b.elems == 1 && b.bytes > 1 => usize::try_from(b.bytes).unwrap_or(0),
                _ => 0,
            }
        }
    }
}

/// Rebuild one GGML quantised storage block from its header and code
/// bytes. Q6_K stores its scale header after the code arrays; the
/// other supported types store it first.
fn quant_store_block(target: TensorType, header: &[u8], codes: &[u8]) -> Option<Vec<u8>> {
    match target {
        TensorType::Ggml(14) => {
            // Q6_K: ql[128] qh[64] scales[16] d[2].
            let mut out = Vec::with_capacity(header.len() + codes.len());
            out.extend_from_slice(codes);
            out.extend_from_slice(header);
            Some(out)
        }
        TensorType::Ggml(2 | 3 | 6 | 7 | 8 | 12 | 13) => {
            let mut out = Vec::with_capacity(header.len() + codes.len());
            out.extend_from_slice(header);
            out.extend_from_slice(codes);
            Some(out)
        }
        _ => None,
    }
}

/// Split one target GGML quantised storage block into its header and
/// code bytes (inverse of [`quant_store_block`]).
fn quant_split_block(target: TensorType, block: &[u8]) -> Option<(&[u8], &[u8])> {
    let header = quant_header_len(target)?;
    if block.len() < header {
        return None;
    }
    match target {
        TensorType::Ggml(14) => {
            let (codes, header_bytes) = block.split_at(block.len() - header);
            Some((header_bytes, codes))
        }
        TensorType::Ggml(2 | 3 | 6 | 7 | 8 | 12 | 13) => Some(block.split_at(header)),
        _ => None,
    }
}

/// Predictor of the target canonical bytes from the base canonical
/// bytes for ops 0 and 1. Returns the target canonical predictor.
fn predict_plain(
    op: u8,
    base_dtype: TensorType,
    base_canonical: &[u8],
    target_dtype: TensorType,
    numel: u64,
) -> Option<Vec<u8>> {
    match op {
        OP_XOR => {
            let want = target_dtype.checked_bytes(numel)?;
            if base_canonical.len() != want {
                return None;
            }
            Some(base_canonical.to_vec())
        }
        OP_FLOAT_CONVERT => float_convert(base_dtype, base_canonical, target_dtype, numel),
        _ => None,
    }
}

/// Which op the encoder can use for this (base, target) pair, or
/// `None` when the pair has no supported delta representation.
#[must_use]
pub fn choose_op(
    base_dtype: TensorType,
    base_shape: &[u64],
    target_dtype: TensorType,
    target_shape: &[u64],
) -> Option<u8> {
    let base_numel = checked_numel(base_shape)?;
    let target_numel = checked_numel(target_shape)?;
    if base_numel != target_numel {
        return None;
    }
    if base_dtype == target_dtype && base_shape == target_shape {
        return Some(OP_XOR);
    }
    if base_dtype.is_float()
        && target_dtype.is_float()
        && base_dtype != target_dtype
        && base_dtype.block_layout()?.elems == 1
        && target_dtype.block_layout()?.elems == 1
    {
        return Some(OP_FLOAT_CONVERT);
    }
    let quant_ok = matches!(
        target_dtype,
        TensorType::Ggml(2 | 3 | 6 | 7 | 8 | 12 | 13 | 14)
    ) && quant_header_len(target_dtype).is_some()
        && dequant_supported(base_dtype);
    if quant_ok {
        return Some(OP_QUANT);
    }
    None
}

/// Encode a tensor-level delta drop (`MTD1` mode 0) of `target_stored`
/// against a base tensor. Returns `None` when the pair has no
/// supported delta op or the shapes/types do not line up; the caller
/// falls back to a plain drop.
///
/// `base_drop_id` must be `BLAKE3(base_stored)` — the decoder verifies
/// it before using the base bytes.
#[allow(clippy::too_many_arguments)]
pub fn encode_tensor_delta(
    target_stored: &[u8],
    target_dtype: TensorType,
    target_shape: &[u64],
    target_layout: Layout,
    base_drop_id: &[u8; 32],
    base_dtype: TensorType,
    base_shape: &[u64],
    base_layout: Layout,
    base_stored: &[u8],
    tunables: &CodecTunables,
) -> Result<Option<Vec<u8>>, CoreError> {
    let Some(op) = choose_op(base_dtype, base_shape, target_dtype, target_shape) else {
        return Ok(None);
    };
    let numel = checked_numel(target_shape).unwrap_or(0);
    let Some(target_canonical) =
        canonicalize(target_stored, target_dtype, target_shape, target_layout)
    else {
        return Ok(None);
    };
    let Some(base_canonical) = canonicalize(base_stored, base_dtype, base_shape, base_layout)
    else {
        return Ok(None);
    };
    if target_canonical.len() != target_stored.len() {
        // Axis reversal preserves length; a mismatch means a broken
        // descriptor.
        return Ok(None);
    }
    let residual: Vec<u8> = match op {
        OP_XOR | OP_FLOAT_CONVERT => {
            let Some(predictor) =
                predict_plain(op, base_dtype, &base_canonical, target_dtype, numel)
            else {
                return Ok(None);
            };
            if predictor.len() != target_canonical.len() {
                return Ok(None);
            }
            let raw = match xor_vec(&target_canonical, &predictor) {
                Some(v) => v,
                None => return Ok(None),
            };
            let width = shuffle_width(target_dtype);
            if width > 1 {
                shuffle_bytes(&raw, width).unwrap_or(raw)
            } else {
                raw
            }
        }
        OP_QUANT => {
            if target_layout != Layout::Direct {
                return Ok(None);
            }
            let Some(block) = target_dtype.block_layout() else {
                return Ok(None);
            };
            let Some(header_len) = quant_header_len(target_dtype) else {
                return Ok(None);
            };
            let block_bytes = usize::try_from(block.bytes).unwrap_or(0);
            let block_elems = usize::try_from(block.elems).unwrap_or(0);
            if block_bytes == 0 || block_elems == 0 {
                return Ok(None);
            }
            let Some(base_vals) = dequant_to_f32(base_dtype, &base_canonical, numel) else {
                return Ok(None);
            };
            let mut out = Vec::with_capacity(target_canonical.len());
            for (bi, tblock) in target_canonical.chunks_exact(block_bytes).enumerate() {
                let Some((header, codes)) = quant_split_block(target_dtype, tblock) else {
                    return Ok(None);
                };
                if header.len() != header_len {
                    return Ok(None);
                }
                let Some(base_slice) = base_vals.get(bi * block_elems..(bi + 1) * block_elems)
                else {
                    return Ok(None);
                };
                let Some(pred) = quant_predict_block(target_dtype, header, base_slice) else {
                    return Ok(None);
                };
                if pred.len() != codes.len() {
                    return Ok(None);
                }
                let Some(code_xor) = xor_vec(codes, &pred) else {
                    return Ok(None);
                };
                out.extend_from_slice(header);
                out.extend_from_slice(&code_xor);
            }
            if out.len() != target_canonical.len() {
                return Ok(None);
            }
            out
        }
        _ => return Ok(None),
    };
    let Some(payload) = build_tensor_payload(
        op,
        base_drop_id,
        target_dtype,
        target_shape,
        target_layout,
        base_dtype,
        base_shape,
        base_layout,
        &residual,
    ) else {
        return Ok(None);
    };
    Ok(Some(compress_container(
        MODE_TENSOR_DELTA,
        target_stored.len(),
        &payload,
        tunables,
    )?))
}

#[allow(clippy::too_many_arguments)]
fn build_tensor_payload(
    op: u8,
    base_drop_id: &[u8; 32],
    target_dtype: TensorType,
    target_shape: &[u64],
    target_layout: Layout,
    base_dtype: TensorType,
    base_shape: &[u64],
    base_layout: Layout,
    residual: &[u8],
) -> Option<Vec<u8>> {
    if target_shape.len() > MAX_RANK || base_shape.len() > MAX_RANK {
        return None;
    }
    let mut out = Vec::with_capacity(64 + residual.len());
    out.extend_from_slice(base_drop_id);
    out.push(op);
    out.push(target_dtype.wire_code()?);
    out.push(u8::try_from(target_shape.len()).ok()?);
    for &d in target_shape {
        out.extend_from_slice(&d.to_le_bytes());
    }
    out.push(target_layout as u8);
    out.push(base_dtype.wire_code()?);
    out.push(u8::try_from(base_shape.len()).ok()?);
    for &d in base_shape {
        out.extend_from_slice(&d.to_le_bytes());
    }
    out.push(base_layout as u8);
    out.extend_from_slice(residual);
    Some(out)
}

/// Encode a byte-XOR delta drop (`MTD1` mode 1) of `target` against a
/// same-length base (`BLAKE3(base) == base_drop_id`). `None` when the
/// lengths differ.
pub fn encode_byte_xor(
    target: &[u8],
    base_drop_id: &[u8; 32],
    base: &[u8],
    tunables: &CodecTunables,
) -> Result<Option<Vec<u8>>, CoreError> {
    let Some(residual) = xor_vec(target, base) else {
        return Ok(None);
    };
    let mut payload = Vec::with_capacity(32 + residual.len());
    payload.extend_from_slice(base_drop_id);
    payload.extend_from_slice(&residual);
    Ok(Some(compress_container(
        MODE_BYTE_XOR,
        target.len(),
        &payload,
        tunables,
    )?))
}

fn compress_container(
    mode: u8,
    plaintext_len: usize,
    payload: &[u8],
    tunables: &CodecTunables,
) -> Result<Vec<u8>, CoreError> {
    let plaintext_len =
        u32::try_from(plaintext_len).map_err(|_| corrupt("ml-tensor-delta: input exceeds u32"))?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| corrupt("ml-tensor-delta: payload exceeds u32"))?;
    // Delta residuals are mostly zero XOR lanes and sparse changes, so
    // the lazy-parser xz level 1 reaches essentially the same ratio as
    // the optimal parser at a fraction of the CPU on multi-MiB tensors.
    // A profile that leaves xz at its default 0 (the fast tiers, e.g.
    // balanced) therefore gets level 1 for delta residuals; an explicit
    // profile level is honored.
    let mut fast = tunables.clone();
    if fast.xz_level == 0 {
        fast.xz_level = 1;
    }
    let compressed = crate::codec::compress_with_tunables(CODEC_XZ, payload, &fast)?;
    let mut out = Vec::with_capacity(HEADER_LEN + compressed.len());
    out.extend_from_slice(MAGIC);
    out.push(mode);
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&compressed);
    Ok(out)
}

/// Bounded cursor over the decompressed `MTD1` payload.
struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| corrupt("ml-tensor-delta: payload offset overflow"))?;
        let bytes = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| corrupt("ml-tensor-delta: truncated payload"))?;
        self.pos = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64, CoreError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| corrupt("ml-tensor-delta: short u64"))?;
        Ok(u64::from_le_bytes(b))
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

fn read_shape(cur: &mut Cur<'_>) -> Result<Vec<u64>, CoreError> {
    let rank = cur.u8()? as usize;
    if rank > MAX_RANK {
        return Err(corrupt(format!(
            "ml-tensor-delta: rank {rank} out of range"
        )));
    }
    let mut shape = Vec::with_capacity(rank);
    for _ in 0..rank {
        shape.push(cur.u64()?);
    }
    Ok(shape)
}

fn layout_from_u8(v: u8) -> Result<Layout, CoreError> {
    match v {
        0 => Ok(Layout::Direct),
        1 => Ok(Layout::ReverseAxes),
        other => Err(corrupt(format!("ml-tensor-delta: unknown layout {other}"))),
    }
}

/// Decode an `MTD1` container using `base_lookup` to resolve the base
/// drop named inside the payload. `base_lookup` returns the base drop's
/// plaintext; this function verifies `BLAKE3(base) == base_drop_id`
/// before using it.
pub fn decompress_with_base(
    compressed: &[u8],
    expected_len: u32,
    base_lookup: &dyn Fn(&[u8; 32]) -> Option<Result<Vec<u8>, CoreError>>,
) -> Result<Vec<u8>, CoreError> {
    if compressed.len() < HEADER_LEN || &compressed[..4] != MAGIC {
        return Err(corrupt("ml-tensor-delta: bad magic or truncated header"));
    }
    let mode = compressed[4];
    let plaintext_len =
        u32::from_le_bytes([compressed[5], compressed[6], compressed[7], compressed[8]]);
    let payload_len = u32::from_le_bytes([
        compressed[9],
        compressed[10],
        compressed[11],
        compressed[12],
    ]);
    if plaintext_len != expected_len {
        return Err(corrupt(format!(
            "ml-tensor-delta: container plaintext_len {plaintext_len} != expected {expected_len}"
        )));
    }
    let expected = usize::try_from(expected_len)
        .map_err(|_| corrupt("ml-tensor-delta: expected length exceeds usize"))?;
    let payload_len_us = usize::try_from(payload_len)
        .map_err(|_| corrupt("ml-tensor-delta: payload length exceeds usize"))?;
    let sanity = expected.saturating_mul(2).saturating_add(PAYLOAD_SLACK);
    if payload_len_us > sanity {
        return Err(corrupt(format!(
            "ml-tensor-delta: payload_len {payload_len_us} out of range for expected {expected}"
        )));
    }
    let payload = crate::codec::decompress(CODEC_XZ, &compressed[HEADER_LEN..], payload_len)?;
    let mut cur = Cur::new(&payload);
    let base_id_slice = cur.take(32)?;
    let mut base_drop_id = [0u8; 32];
    base_drop_id.copy_from_slice(base_id_slice);
    let base = match base_lookup(&base_drop_id) {
        Some(Ok(bytes)) => bytes,
        Some(Err(e)) => {
            return Err(corrupt(format!(
                "ml-tensor-delta: base drop decode failed: {e}"
            )))
        }
        None => {
            return Err(corrupt(
                "ml-tensor-delta: base drop not found (needs the base image/vault resolution)",
            ))
        }
    };
    let actual = hash_section(&base);
    if actual != base_drop_id {
        return Err(corrupt(format!(
            "ml-tensor-delta: base commitment mismatch — BLAKE3(base) != {}",
            limnifs_format::DropId::from_bytes(base_drop_id).to_text()
        )));
    }
    match mode {
        MODE_BYTE_XOR => {
            let residual = cur.take(cur.remaining())?;
            if residual.len() != expected || base.len() != expected {
                return Err(corrupt(
                    "ml-tensor-delta: byte-XOR lengths disagree with plaintext_len",
                ));
            }
            let mut out = vec![0u8; expected];
            xor_into(&mut out, residual, &base);
            Ok(out)
        }
        MODE_TENSOR_DELTA => {
            let op = cur.u8()?;
            let target_dtype = TensorType::from_wire(cur.u8()?)
                .ok_or_else(|| corrupt("ml-tensor-delta: unknown target dtype"))?;
            let target_shape = read_shape(&mut cur)?;
            let target_layout = layout_from_u8(cur.u8()?)?;
            let base_dtype = TensorType::from_wire(cur.u8()?)
                .ok_or_else(|| corrupt("ml-tensor-delta: unknown base dtype"))?;
            let base_shape = read_shape(&mut cur)?;
            let base_layout = layout_from_u8(cur.u8()?)?;
            let residual = cur.take(cur.remaining())?;
            if residual.len() != expected {
                return Err(corrupt(format!(
                    "ml-tensor-delta: residual {} bytes != plaintext_len {expected}",
                    residual.len()
                )));
            }
            let numel = checked_numel(&target_shape)
                .ok_or_else(|| corrupt("ml-tensor-delta: target shape overflow"))?;
            let base_numel = checked_numel(&base_shape)
                .ok_or_else(|| corrupt("ml-tensor-delta: base shape overflow"))?;
            if numel != base_numel {
                return Err(corrupt(
                    "ml-tensor-delta: base/target element count differs",
                ));
            }
            if target_dtype.checked_bytes(numel) != Some(expected) {
                return Err(corrupt(
                    "ml-tensor-delta: target shape/dtype does not match plaintext_len",
                ));
            }
            let base_canonical = canonicalize(&base, base_dtype, &base_shape, base_layout)
                .ok_or_else(|| corrupt("ml-tensor-delta: base tensor shape/length mismatch"))?;
            let target_canonical: Vec<u8> = match op {
                OP_XOR | OP_FLOAT_CONVERT => {
                    let predictor =
                        predict_plain(op, base_dtype, &base_canonical, target_dtype, numel)
                            .ok_or_else(|| corrupt("ml-tensor-delta: predictor unavailable"))?;
                    if predictor.len() != expected {
                        return Err(corrupt("ml-tensor-delta: predictor length mismatch"));
                    }
                    let width = shuffle_width(target_dtype);
                    let unshuffled = if width > 1 {
                        unshuffle_bytes(residual, width)
                            .ok_or_else(|| corrupt("ml-tensor-delta: residual shuffle invalid"))?
                    } else {
                        residual.to_vec()
                    };
                    xor_vec(&unshuffled, &predictor)
                        .ok_or_else(|| corrupt("ml-tensor-delta: residual length mismatch"))?
                }
                OP_QUANT => {
                    if target_layout != Layout::Direct {
                        return Err(corrupt("ml-tensor-delta: quant op requires direct layout"));
                    }
                    let block = target_dtype
                        .block_layout()
                        .ok_or_else(|| corrupt("ml-tensor-delta: unknown target block layout"))?;
                    let header_len = quant_header_len(target_dtype)
                        .ok_or_else(|| corrupt("ml-tensor-delta: unsupported quant target"))?;
                    let block_bytes = usize::try_from(block.bytes).unwrap_or(0);
                    let block_elems = usize::try_from(block.elems).unwrap_or(0);
                    if block_bytes == 0 || block_elems == 0 {
                        return Err(corrupt("ml-tensor-delta: empty quant block"));
                    }
                    let base_vals = dequant_to_f32(base_dtype, &base_canonical, numel)
                        .ok_or_else(|| corrupt("ml-tensor-delta: base dtype not dequantisable"))?;
                    let mut out = Vec::with_capacity(expected);
                    for (bi, rblock) in residual.chunks_exact(block_bytes).enumerate() {
                        let (rheader, rcodes) = rblock.split_at(header_len);
                        let base_slice = base_vals
                            .get(bi * block_elems..(bi + 1) * block_elems)
                            .ok_or_else(|| corrupt("ml-tensor-delta: base value range"))?;
                        let pred = quant_predict_block(target_dtype, rheader, base_slice)
                            .ok_or_else(|| corrupt("ml-tensor-delta: quant predictor failed"))?;
                        if pred.len() != rcodes.len() {
                            return Err(corrupt("ml-tensor-delta: quant code length mismatch"));
                        }
                        let codes = xor_vec(rcodes, &pred)
                            .ok_or_else(|| corrupt("ml-tensor-delta: quant code xor failed"))?;
                        let block_bytes_out = quant_store_block(target_dtype, rheader, &codes)
                            .ok_or_else(|| {
                                corrupt("ml-tensor-delta: quant block rebuild failed")
                            })?;
                        out.extend_from_slice(&block_bytes_out);
                    }
                    if out.len() != expected {
                        return Err(corrupt("ml-tensor-delta: quant output length mismatch"));
                    }
                    out
                }
                other => {
                    return Err(corrupt(format!(
                        "ml-tensor-delta: unknown tensor op {other}"
                    )))
                }
            };
            let stored = apply_layout(
                &target_canonical,
                target_layout,
                &target_shape,
                elem_size_for_layout(target_dtype, target_layout),
            )
            .ok_or_else(|| corrupt("ml-tensor-delta: target layout reversal failed"))?;
            if stored.len() != expected {
                return Err(corrupt("ml-tensor-delta: decoded length mismatch"));
            }
            Ok(stored)
        }
        other => Err(corrupt(format!("ml-tensor-delta: unknown mode {other}"))),
    }
}

/// Placeholder codec registration for id `0x39`.
///
/// The codec is base-referenced: its real compress/decompress entry
/// points are [`encode_tensor_delta`] / [`encode_byte_xor`] and
/// [`decompress_with_base`], reached through the reader's base-drop
/// lookup ([`super::super::decompress_with_base`]). The registry entry
/// names the id and makes a bare `decompress(0x39, ..)` fail with a
/// clear `UnsupportedFeature` instead of "unknown codec".
pub struct MlTensorDeltaCodec;

impl Codec for MlTensorDeltaCodec {
    fn id(&self) -> u8 {
        super::super::CODEC_ML_TENSOR_DELTA
    }

    fn name(&self) -> &'static str {
        "ml-tensor-delta"
    }

    fn min_compress_size(&self) -> usize {
        1
    }

    fn compress(&self, _plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        Err(unsupported(
            "ml-tensor-delta requires a base drop reference (writer-only transform)",
        ))
    }

    fn compress_with_tunables(
        &self,
        _plaintext: &[u8],
        _tunables: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        Err(unsupported(
            "ml-tensor-delta requires a base drop reference (writer-only transform)",
        ))
    }

    fn decompress(&self, _compressed: &[u8], _expected_len: u32) -> Result<Vec<u8>, CoreError> {
        Err(unsupported(
            "ml-tensor-delta requires a base drop lookup (decode via decompress_with_base)",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::transform_ml::gguf::test_support as gguf_t;
    use crate::codec::transform_ml::tensor::test_support::{
        f16_bits, synthetic_q4_0_block, synthetic_q8_0_block,
    };
    use crate::codec::{compress_with_tunables, CODEC_ML_TENSOR_DELTA};

    fn lookup_of<'a>(
        id: [u8; 32],
        base: &'a [u8],
    ) -> impl Fn(&[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> + 'a {
        move |want: &[u8; 32]| {
            if *want == id {
                Some(Ok(base.to_vec()))
            } else {
                None
            }
        }
    }

    #[test]
    fn tensor_delta_xor_round_trips_f16_and_shuffles() {
        let elems = 1024usize;
        let shape = vec![elems as u64];
        let mut base = vec![0u8; elems * 2];
        for (i, chunk) in base.chunks_exact_mut(2).enumerate() {
            chunk.copy_from_slice(&f16_bits(1.0 + (i % 64) as f32 * 0.25).to_le_bytes());
        }
        // Target differs in a few low bits (like a fine-tune step).
        let mut target = base.clone();
        for i in (0..elems).step_by(7) {
            target[i * 2] ^= 0x01;
            target[i * 2 + 1] ^= 0x03;
        }
        let base_id = hash_section(&base);
        let tunables = CodecTunables::default();
        let compressed = encode_tensor_delta(
            &target,
            TensorType::F16,
            &shape,
            Layout::Direct,
            &base_id,
            TensorType::F16,
            &shape,
            Layout::Direct,
            &base,
            &tunables,
        )
        .expect("encode")
        .expect("delta applicable");
        assert_eq!(&compressed[..4], b"MTD1");
        let lookup = lookup_of(base_id, &base);
        let back = decompress_with_base(&compressed, target.len() as u32, &lookup).expect("decode");
        assert_eq!(back, target);
        // The delta should be far smaller than the raw tensor.
        assert!(
            compressed.len() < target.len(),
            "delta {} vs raw {}",
            compressed.len(),
            target.len()
        );
    }

    #[test]
    fn tensor_delta_reverse_axes_layout_round_trips() {
        // Base stored direct, target stored reversed axes with the same
        // canonical weights: the residual is zero.
        let shape = vec![2u64, 3];
        let base: Vec<u8> = (0..24u8).collect();
        let base_id = hash_section(&base);
        let target_canonical = base.clone();
        let rev_shape = shape.clone();
        let target = reverse_axes(&target_canonical, &rev_shape, 4).expect("reverse");
        assert_ne!(target, base);
        let tunables = CodecTunables::default();
        let compressed = encode_tensor_delta(
            &target,
            TensorType::F32,
            &shape,
            Layout::ReverseAxes,
            &base_id,
            TensorType::F32,
            &shape,
            Layout::Direct,
            &base,
            &tunables,
        )
        .expect("encode")
        .expect("applicable");
        let lookup = lookup_of(base_id, &base);
        let back = decompress_with_base(&compressed, target.len() as u32, &lookup).expect("decode");
        assert_eq!(back, target, "target stored bytes restored");
    }

    #[test]
    fn float_convert_delta_round_trips_f32_to_f16() {
        let shape = vec![64u64];
        let mut base = Vec::new();
        for i in 0..64u32 {
            base.extend_from_slice(&((i as f32) * 0.125 - 4.0).to_le_bytes());
        }
        // Target = exact f16 conversion of the base values.
        let mut target = Vec::new();
        for chunk in base.chunks_exact(4) {
            let v = f32::from_le_bytes(chunk.try_into().unwrap());
            target.extend_from_slice(&f16_bits(v).to_le_bytes());
        }
        let base_id = hash_section(&base);
        let tunables = CodecTunables::default();
        let compressed = encode_tensor_delta(
            &target,
            TensorType::F16,
            &shape,
            Layout::Direct,
            &base_id,
            TensorType::F32,
            &shape,
            Layout::Direct,
            &base,
            &tunables,
        )
        .expect("encode")
        .expect("applicable");
        let lookup = lookup_of(base_id, &base);
        let back = decompress_with_base(&compressed, target.len() as u32, &lookup).expect("decode");
        assert_eq!(back, target);
    }

    #[test]
    fn quant_delta_round_trips_q4_0_and_q8_0() {
        let base_vals: Vec<f32> = (0..32 * 4)
            .map(|i| ((i % 17) as f32 - 8.0) * 0.25)
            .collect();
        let mut base_f32 = Vec::new();
        for v in &base_vals {
            base_f32.extend_from_slice(&v.to_le_bytes());
        }
        // Build target quant tensors from the base values (the same
        // shape, quantised deterministically).
        let target_q8 = synthetic_q8_0_block(&base_vals);
        let target_q4 = synthetic_q4_0_block(&base_vals);
        let base_id = hash_section(&base_f32);
        let lookup = lookup_of(base_id, &base_f32);
        let tunables = CodecTunables::default();
        for (dtype, target) in [
            (TensorType::Ggml(8), target_q8),
            (TensorType::Ggml(2), target_q4),
        ] {
            let shape = vec![base_vals.len() as u64];
            let compressed = encode_tensor_delta(
                &target,
                dtype,
                &shape,
                Layout::Direct,
                &base_id,
                TensorType::F32,
                &shape,
                Layout::Direct,
                &base_f32,
                &tunables,
            )
            .expect("encode")
            .expect("quant applicable");
            let back =
                decompress_with_base(&compressed, target.len() as u32, &lookup).expect("decode");
            assert_eq!(back, target, "quant tensor round-trips byte-exact");
        }
    }

    #[test]
    fn byte_xor_round_trips_and_rejects_tampered_base() {
        let base = b"metadata header bytes, version 1, many fields ...".to_vec();
        let mut target = base.clone();
        target[3] ^= 0x20;
        target[30] ^= 0x01;
        let base_id = hash_section(&base);
        let tunables = CodecTunables::default();
        let compressed = encode_byte_xor(&target, &base_id, &base, &tunables)
            .expect("encode")
            .expect("same length");
        assert_eq!(&compressed[..4], b"MTD1");
        assert_eq!(compressed[4], MODE_BYTE_XOR);
        let lookup = lookup_of(base_id, &base);
        let back = decompress_with_base(&compressed, target.len() as u32, &lookup).expect("decode");
        assert_eq!(back, target);
        // A different base fails the commitment check.
        let bad = lookup_of(base_id, b"tampered metadata bytes.............");
        let err = decompress_with_base(&compressed, target.len() as u32, &bad).expect_err("tamper");
        assert!(matches!(err, CoreError::Corrupt { .. }));
        // Missing base fails closed.
        let none = |_: &[u8; 32]| None;
        let err =
            decompress_with_base(&compressed, target.len() as u32, &none).expect_err("missing");
        assert!(matches!(err, CoreError::Corrupt { .. }));
    }

    #[test]
    fn gguf_quant_tensor_delta_round_trips_through_gguf_descriptors() {
        // A GGUF file with one Q8_0 tensor of 32 elements; base is an F32
        // tensor of the same shape.
        let base_vals: Vec<f32> = (0..32).map(|i| ((i % 9) as f32 - 4.0) * 0.5).collect();
        let mut base_f32 = Vec::new();
        for v in &base_vals {
            base_f32.extend_from_slice(&v.to_le_bytes());
        }
        let target_q8 = synthetic_q8_0_block(&base_vals);
        let gguf = gguf_t::build(&[("blk.0.attn_q.weight", &[32], 8, &target_q8)]);
        let segs = super::super::tensor::file_segments(&gguf).expect("gguf segments");
        let t = &segs.tensors[0];
        let target_stored = t.stored(&gguf).expect("stored");
        assert_eq!(target_stored, &target_q8[..]);
        let base_id = hash_section(&base_f32);
        let compressed = encode_tensor_delta(
            target_stored,
            t.dtype,
            &t.shape,
            t.layout,
            &base_id,
            TensorType::F32,
            &t.shape,
            Layout::Direct,
            &base_f32,
            &CodecTunables::default(),
        )
        .expect("encode")
        .expect("applicable");
        let lookup = lookup_of(base_id, &base_f32);
        let back =
            decompress_with_base(&compressed, target_stored.len() as u32, &lookup).expect("decode");
        assert_eq!(back, target_stored);
    }

    #[test]
    fn registry_entry_reports_unsupported_without_base() {
        assert_eq!(
            crate::codec::codec_name(CODEC_ML_TENSOR_DELTA),
            Some("ml-tensor-delta")
        );
        let err = crate::codec::decompress(CODEC_ML_TENSOR_DELTA, b"MTD1", 0)
            .expect_err("bare decompress fails");
        assert!(matches!(err, CoreError::UnsupportedFeature { .. }));
        let err = compress_with_tunables(CODEC_ML_TENSOR_DELTA, b"x", &CodecTunables::default())
            .expect_err("bare compress fails");
        assert!(matches!(err, CoreError::UnsupportedFeature { .. }));
    }
}
