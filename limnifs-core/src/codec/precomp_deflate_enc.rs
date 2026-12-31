//! Byte-exact zlib re-encoder for `precomp-deflate` (`PCD2`,
//! meta mode 2, #657).
//!
//! The `#614/#635` predictor (meta mode 1) replays zlib's LZ77 parse
//! over the decoded payload and stores only token deviations, but it
//! still keeps every block header verbatim — for a stream the
//! predictor fully reproduces, that header table is the entire
//! metadata cost. This module closes the "byte-exact zlib re-encoder"
//! item from #614's notes: given the decoded payload and the zlib
//! configuration that produced the stream, it re-runs the complete
//! zlib encoder (parse, block splitting, Huffman tree construction,
//! dynamic header serialisation, stored-block choice) and reproduces
//! the original DEFLATE stream bit for bit.
//!
//! The encoder side verifies the re-encoded bytes against the original
//! stream before selecting meta mode 2; a stream is only re-encoded
//! when the replay matches exactly, so the container stays byte-exact
//! for any producer. The per-stream metadata collapses to a single
//! configuration byte (the `PREDICTOR_CONFIGS` wire id, which names
//! the zlib level/strategy pair).
//!
//! ## Scope
//!
//! The port covers zlib's `deflate_slow` (levels 4–9, default and
//! `Z_FILTERED`) and `deflate_fast` (levels 1–3) configurations with
//! `windowBits = 15`, `memLevel = 8`, matching the 15 predictor
//! configurations in [`super::precomp_deflate_v2`]. The LZ77 token
//! stream is produced by the same [`ZlibPredictor`] the predictor mode
//! uses; this module ports zlib's `trees.c` block encoding on top of
//! it:
//!
//! - token buffering and block flushes every `lit_bufsize - 1`
//!   symbols (`memLevel = 8` → 16 383 tokens);
//! - `build_tree` / `gen_bitlen` / `gen_codes` heap-constructed
//!   Huffman trees with zlib's tie-breaking and overflow repair;
//! - `scan_tree` / `send_tree` run-length coding of code lengths and
//!   the dynamic block header;
//! - `_tr_flush_block`'s stored / static / dynamic choice and bit
//!   accounting;
//! - zlib's 16-bit `bi_buf` bit writer and byte-aligned stored blocks.
//!
//! Everything is pure, deterministic and bounded: the encoder never
//! allocates more than the payload plus a small fixed set of tables,
//! and a corrupt configuration byte turns into `CoreError::Corrupt`.

use super::precomp_common::corrupt;
use super::precomp_deflate::{
    decode_len_code, distance_to_symbol, Token, CL_ORDER, DIST_EXTRA, LEN_EXTRA,
};
use super::precomp_deflate_v2::{config_by_id, PredictorConfig, ZlibPredictor};
use crate::error::CoreError;

const LITERALS: usize = 256;
const LENGTH_CODES: usize = 29;
const L_CODES: usize = LITERALS + 1 + LENGTH_CODES;
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP_SIZE: usize = 2 * L_CODES + 1;
const MAX_BITS: usize = 15;
const MAX_BL_BITS: usize = 7;
const END_BLOCK: usize = 256;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;
/// zlib `lit_bufsize - 1` for `memLevel = 8`: a block is flushed when
/// this many symbols have been tallied.
const SYM_END_TOKENS: usize = (1 << (8 + 6)) - 1;

/// One node of a construction-time Huffman tree (zlib `ct_data`).
#[derive(Clone, Copy, Default)]
struct Ct {
    freq: u32,
    code: u16,
    len: u16,
    dad: u16,
}

/// Static-tree description (`static_tree_desc` in zlib's `trees.c`).
struct TreeDesc {
    stree: Option<&'static [Ct]>,
    extra: &'static [u32],
    extra_base: usize,
    elems: usize,
    max_length: usize,
    max_code: usize,
}

struct StaticTrees {
    ltree: Vec<Ct>,
    dtree: Vec<Ct>,
}

/// zlib's static literal and distance trees, built exactly as
/// `tr_static_init` does (canonical codes over the imposed lengths).
fn static_trees() -> &'static StaticTrees {
    static TABLES: std::sync::OnceLock<StaticTrees> = std::sync::OnceLock::new();
    TABLES.get_or_init(|| {
        let mut ltree = vec![Ct::default(); L_CODES + 2];
        let mut bl_count = [0u16; MAX_BITS + 1];
        for (n, node) in ltree.iter_mut().enumerate() {
            node.len = match n {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
            bl_count[node.len as usize] += 1;
        }
        gen_codes(&mut ltree, L_CODES + 1, &bl_count);
        let mut dtree = vec![Ct::default(); D_CODES];
        for (n, node) in dtree.iter_mut().enumerate() {
            node.len = 5;
            node.code = bi_reverse(n as u32, 5) as u16;
        }
        StaticTrees { ltree, dtree }
    })
}

/// Reverse the low `len` bits of `code` (zlib `bi_reverse`).
fn bi_reverse(mut code: u32, mut len: u32) -> u32 {
    let mut res = 0u32;
    loop {
        res |= code & 1;
        code >>= 1;
        res <<= 1;
        len -= 1;
        if len == 0 {
            break;
        }
    }
    res >> 1
}

/// zlib's 16-bit pending-bit writer (`send_bits`, `bi_windup`,
/// `put_short`).
struct ZlibWriter {
    out: Vec<u8>,
    bi_buf: u16,
    bi_valid: u32,
}

impl ZlibWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            bi_buf: 0,
            bi_valid: 0,
        }
    }

    fn put_byte(&mut self, b: u8) {
        self.out.push(b);
    }

    fn put_short(&mut self, w: u16) {
        self.out.push((w & 0xff) as u8);
        self.out.push((w >> 8) as u8);
    }

    /// zlib `send_bits`: LSB-first, 16-bit buffer.
    fn send_bits(&mut self, value: u32, length: u32) {
        let v = value & 0xffff;
        if self.bi_valid > 16 - length {
            let masked = ((v << self.bi_valid) & 0xffff) as u16;
            self.bi_buf |= masked;
            let buf = self.bi_buf;
            self.put_short(buf);
            self.bi_buf = ((v >> (16 - self.bi_valid)) & 0xffff) as u16;
            self.bi_valid -= 16 - length;
        } else {
            let masked = ((v << self.bi_valid) & 0xffff) as u16;
            self.bi_buf |= masked;
            self.bi_valid += length;
        }
    }

    /// zlib `bi_windup`: flush the partial byte and align.
    fn bi_windup(&mut self) {
        if self.bi_valid > 8 {
            let buf = self.bi_buf;
            self.put_short(buf);
        } else if self.bi_valid > 0 {
            let b = (self.bi_buf & 0xff) as u8;
            self.put_byte(b);
        }
        self.bi_buf = 0;
        self.bi_valid = 0;
    }

    fn send_code(&mut self, tree: &[Ct], sym: usize) {
        let node = tree[sym];
        self.send_bits(u32::from(node.code), u32::from(node.len));
    }
}

/// Shared Huffman-construction state (`deflate_state` scratch in zlib).
struct HeapState {
    heap: Vec<usize>,
    heap_len: usize,
    heap_max: usize,
    depth: Vec<u8>,
    bl_count: [u16; MAX_BITS + 1],
    opt_len: u64,
    static_len: u64,
}

impl HeapState {
    fn new() -> Self {
        Self {
            heap: vec![0; HEAP_SIZE],
            heap_len: 0,
            heap_max: 0,
            depth: vec![0; HEAP_SIZE],
            bl_count: [0; MAX_BITS + 1],
            opt_len: 0,
            static_len: 0,
        }
    }
}

/// zlib `smaller`: frequency, then tree depth as tie breaker.
fn smaller(tree: &[Ct], n: usize, m: usize, depth: &[u8]) -> bool {
    tree[n].freq < tree[m].freq || (tree[n].freq == tree[m].freq && depth[n] <= depth[m])
}

/// zlib `pqdownheap`.
fn pqdownheap(tree: &[Ct], hs: &mut HeapState, mut k: usize) {
    let v = hs.heap[k];
    let mut j = k << 1;
    while j <= hs.heap_len {
        if j < hs.heap_len && smaller(tree, hs.heap[j + 1], hs.heap[j], &hs.depth) {
            j += 1;
        }
        if smaller(tree, v, hs.heap[j], &hs.depth) {
            break;
        }
        hs.heap[k] = hs.heap[j];
        k = j;
        j <<= 1;
    }
    hs.heap[k] = v;
}

/// zlib `gen_codes`: canonical codes, bit-reversed for transmission.
fn gen_codes(tree: &mut [Ct], max_code: usize, bl_count: &[u16; MAX_BITS + 1]) {
    let mut next_code = [0u32; MAX_BITS + 1];
    let mut code = 0u32;
    for bits in 1..=MAX_BITS {
        code = (code + u32::from(bl_count[bits - 1])) << 1;
        next_code[bits] = code;
    }
    for n in 0..=max_code {
        let len = usize::from(tree[n].len);
        if len == 0 {
            continue;
        }
        tree[n].code = bi_reverse(next_code[len], len as u32) as u16;
        next_code[len] += 1;
    }
}

/// zlib `gen_bitlen`: optimal lengths from the built tree plus the
/// overflow repair; updates `opt_len` / `static_len`.
fn gen_bitlen(tree: &mut [Ct], desc: &TreeDesc, hs: &mut HeapState) {
    for bits in 0..=MAX_BITS {
        hs.bl_count[bits] = 0;
    }
    let max_code = desc.max_code;
    let root = hs.heap[hs.heap_max];
    tree[root].len = 0;
    let mut overflow: i32 = 0;
    let mut h = hs.heap_max + 1;
    while h < HEAP_SIZE {
        let n = hs.heap[h];
        let mut bits = usize::from(tree[usize::from(tree[n].dad)].len) + 1;
        if bits > desc.max_length {
            bits = desc.max_length;
            overflow += 1;
        }
        tree[n].len = bits as u16;
        if n <= max_code {
            hs.bl_count[bits] += 1;
            let xbits = if n >= desc.extra_base {
                desc.extra[n - desc.extra_base] as usize
            } else {
                0
            };
            let f = u64::from(tree[n].freq);
            hs.opt_len = hs
                .opt_len
                .wrapping_add(f.wrapping_mul((bits as u64).wrapping_add(xbits as u64)));
            if let Some(st) = desc.stree {
                hs.static_len = hs.static_len.wrapping_add(
                    f.wrapping_mul((u64::from(st[n].len)).wrapping_add(xbits as u64)),
                );
            }
        }
        h += 1;
    }
    if overflow == 0 {
        return;
    }
    loop {
        let mut bits = desc.max_length - 1;
        while bits > 0 && hs.bl_count[bits] == 0 {
            bits -= 1;
        }
        hs.bl_count[bits] -= 1;
        hs.bl_count[bits + 1] += 2;
        hs.bl_count[desc.max_length] -= 1;
        overflow -= 2;
        if overflow <= 0 {
            break;
        }
    }
    let mut bits = desc.max_length;
    while bits != 0 {
        let mut n = hs.bl_count[bits];
        while n != 0 {
            h -= 1;
            let m = hs.heap[h];
            if m <= max_code {
                if usize::from(tree[m].len) != bits {
                    let diff = (bits as u64).wrapping_sub(u64::from(tree[m].len));
                    hs.opt_len = hs
                        .opt_len
                        .wrapping_add(diff.wrapping_mul(u64::from(tree[m].freq)));
                    tree[m].len = bits as u16;
                }
                n -= 1;
            }
        }
        bits -= 1;
    }
}

/// zlib `build_tree`: heap-based Huffman construction. Returns the
/// tree's `max_code`.
fn build_tree(tree: &mut [Ct], desc: &mut TreeDesc, hs: &mut HeapState) -> usize {
    let elems = desc.elems;
    let mut max_code: i32 = -1;
    hs.heap_len = 0;
    hs.heap_max = HEAP_SIZE;
    for n in 0..elems {
        if tree[n].freq != 0 {
            hs.heap_len += 1;
            hs.heap[hs.heap_len] = n;
            max_code = n as i32;
            hs.depth[n] = 0;
        } else {
            tree[n].len = 0;
        }
    }
    while hs.heap_len < 2 {
        let node = if max_code < 2 {
            max_code += 1;
            max_code as usize
        } else {
            0
        };
        hs.heap_len += 1;
        hs.heap[hs.heap_len] = node;
        tree[node].freq = 1;
        hs.depth[node] = 0;
        hs.opt_len = hs.opt_len.wrapping_sub(1);
        if let Some(st) = desc.stree {
            hs.static_len = hs.static_len.wrapping_sub(u64::from(st[node].len));
        }
    }
    desc.max_code = max_code as usize;
    for n in (1..=hs.heap_len / 2).rev() {
        pqdownheap(tree, hs, n);
    }
    let mut node = elems;
    loop {
        // pqremove
        let n = hs.heap[1];
        hs.heap[1] = hs.heap[hs.heap_len];
        hs.heap_len -= 1;
        pqdownheap(tree, hs, 1);
        let m = hs.heap[1];
        hs.heap_max -= 1;
        hs.heap[hs.heap_max] = n;
        hs.heap_max -= 1;
        hs.heap[hs.heap_max] = m;
        tree[node].freq = tree[n].freq + tree[m].freq;
        hs.depth[node] = hs.depth[n].max(hs.depth[m]) + 1;
        tree[n].dad = node as u16;
        tree[m].dad = node as u16;
        hs.heap[1] = node;
        node += 1;
        pqdownheap(tree, hs, 1);
        if hs.heap_len < 2 {
            break;
        }
    }
    hs.heap_max -= 1;
    let root = hs.heap[1];
    hs.heap[hs.heap_max] = root;
    gen_bitlen(tree, desc, hs);
    gen_codes(tree, max_code as usize, &hs.bl_count);
    max_code as usize
}

/// zlib `scan_tree`: count the bit-length tree symbol frequencies.
fn scan_tree(tree: &mut [Ct], max_code: usize, bl_tree: &mut [Ct]) {
    let mut prevlen: i32 = -1;
    let mut nextlen = usize::from(tree[0].len) as i32;
    let mut count = 0i32;
    let mut max_count = 7i32;
    let mut min_count = 4i32;
    if nextlen == 0 {
        max_count = 138;
        min_count = 3;
    }
    tree[max_code + 1].len = 0xffff;
    for n in 0..=max_code {
        let curlen = nextlen;
        nextlen = i32::from(tree[n + 1].len);
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        } else if count < min_count {
            bl_tree[curlen as usize].freq += count as u32;
        } else if curlen != 0 {
            if curlen != prevlen {
                bl_tree[curlen as usize].freq += 1;
            }
            bl_tree[REP_3_6].freq += 1;
        } else if count <= 10 {
            bl_tree[REPZ_3_10].freq += 1;
        } else {
            bl_tree[REPZ_11_138].freq += 1;
        }
        count = 0;
        prevlen = curlen;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        } else if curlen == nextlen {
            max_count = 6;
            min_count = 3;
        } else {
            max_count = 7;
            min_count = 4;
        }
    }
}

/// zlib `send_tree`: transmit one code-length tree.
fn send_tree(w: &mut ZlibWriter, tree: &[Ct], max_code: usize, bl_tree: &[Ct]) {
    let mut prevlen: i32 = -1;
    let mut nextlen = i32::from(tree[0].len);
    let mut count = 0i32;
    let mut max_count = 7i32;
    let mut min_count = 4i32;
    if nextlen == 0 {
        max_count = 138;
        min_count = 3;
    }
    for n in 0..=max_code {
        let curlen = nextlen;
        nextlen = i32::from(tree[n + 1].len);
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        } else if count < min_count {
            loop {
                w.send_code(bl_tree, curlen as usize);
                count -= 1;
                if count == 0 {
                    break;
                }
            }
        } else if curlen != 0 {
            if curlen != prevlen {
                w.send_code(bl_tree, curlen as usize);
                count -= 1;
            }
            w.send_code(bl_tree, REP_3_6);
            w.send_bits((count - 3) as u32, 2);
        } else if count <= 10 {
            w.send_code(bl_tree, REPZ_3_10);
            w.send_bits((count - 3) as u32, 3);
        } else {
            w.send_code(bl_tree, REPZ_11_138);
            w.send_bits((count - 11) as u32, 7);
        }
        count = 0;
        prevlen = curlen;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        } else if curlen == nextlen {
            max_count = 6;
            min_count = 3;
        } else {
            max_count = 7;
            min_count = 4;
        }
    }
}

/// Semantic block state: trees plus the per-block symbol buffer.
struct Encoder {
    ltree: Vec<Ct>,
    dtree: Vec<Ct>,
    bltree: Vec<Ct>,
    tokens: Vec<Token>,
    hs: HeapState,
    w: ZlibWriter,
}

impl Encoder {
    fn new(symbols: usize) -> Self {
        Self {
            ltree: vec![Ct::default(); HEAP_SIZE],
            dtree: vec![Ct::default(); 2 * D_CODES + 1],
            bltree: vec![Ct::default(); 2 * BL_CODES + 1],
            tokens: Vec::with_capacity(symbols.min(SYM_END_TOKENS)),
            hs: HeapState::new(),
            w: ZlibWriter::new(),
        }
    }

    fn init_block(&mut self) {
        for node in &mut self.ltree {
            node.freq = 0;
        }
        for node in &mut self.dtree {
            node.freq = 0;
        }
        for node in &mut self.bltree {
            node.freq = 0;
        }
        self.ltree[END_BLOCK].freq = 1;
        self.hs.opt_len = 0;
        self.hs.static_len = 0;
        self.tokens.clear();
    }

    /// zlib `_tr_tally_*`: record one token and bump its symbol
    /// frequencies. Returns true when the block buffer is full.
    fn tally(&mut self, payload: &[u8], pos: usize, tok: Token) -> bool {
        match tok {
            Token::Literal => {
                let byte = usize::from(payload[pos]);
                self.ltree[byte].freq += 1;
            }
            Token::Match { length, distance } => {
                let lc = u8::try_from(usize::from(length) - 3).expect("token length >= 3");
                let (code, _, _, _) = decode_len_code(lc).expect("valid length code");
                let (dsym, _, _) = distance_to_symbol(u32::from(distance)).expect("valid distance");
                self.ltree[LITERALS + 1 + code].freq += 1;
                self.dtree[dsym].freq += 1;
            }
        }
        self.tokens.push(tok);
        self.tokens.len() == SYM_END_TOKENS
    }

    /// zlib `compress_block`: emit the block's symbols with the given
    /// literal and distance trees.
    fn compress_block(&mut self, payload: &[u8], block_start: usize, ltree: &[Ct], dtree: &[Ct]) {
        let mut p = block_start;
        for &tok in &self.tokens {
            match tok {
                Token::Literal => {
                    let sym = usize::from(payload[p]);
                    self.w.send_code(ltree, sym);
                    p += 1;
                }
                Token::Match { length, distance } => {
                    let lc = u8::try_from(usize::from(length) - 3).expect("token length >= 3");
                    let (code, extra, extra_bits, _) =
                        decode_len_code(lc).expect("valid length code");
                    self.w.send_code(ltree, LITERALS + 1 + code);
                    if extra_bits != 0 {
                        self.w.send_bits(extra, extra_bits);
                    }
                    let (dsym, dextra, dextra_bits) =
                        distance_to_symbol(u32::from(distance)).expect("valid distance");
                    self.w.send_code(dtree, dsym);
                    if dextra_bits != 0 {
                        self.w.send_bits(dextra, dextra_bits);
                    }
                    p += usize::from(length);
                }
            }
        }
        self.w.send_code(ltree, END_BLOCK);
    }

    /// zlib `_tr_stored_block`.
    fn stored_block(&mut self, payload: &[u8], block_start: usize, stored_len: usize, last: bool) {
        self.w.send_bits(u32::from(last), 3);
        self.w.bi_windup();
        let len16 = stored_len as u16;
        self.w.put_short(len16);
        self.w.put_short(!len16);
        if stored_len > 0 {
            self.w
                .out
                .extend_from_slice(&payload[block_start..block_start + stored_len]);
        }
    }

    /// zlib `build_bl_tree`.
    fn build_bl_tree(&mut self, lmax: usize, dmax: usize) -> usize {
        scan_tree(&mut self.ltree, lmax, &mut self.bltree);
        scan_tree(&mut self.dtree, dmax, &mut self.bltree);
        let mut bl_desc = TreeDesc {
            stree: None,
            extra: &BL_EXTRA_BITS,
            extra_base: 0,
            elems: BL_CODES,
            max_length: MAX_BL_BITS,
            max_code: 0,
        };
        build_tree(&mut self.bltree, &mut bl_desc, &mut self.hs);
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 {
            if self.bltree[CL_ORDER[max_blindex]].len != 0 {
                break;
            }
            max_blindex -= 1;
        }
        self.hs.opt_len = self
            .hs
            .opt_len
            .wrapping_add(3 * (max_blindex as u64 + 1) + 5 + 5 + 4);
        max_blindex
    }

    /// zlib `send_all_trees`.
    fn send_all_trees(&mut self, lcodes: usize, dcodes: usize, blcodes: usize) {
        self.w.send_bits((lcodes - 257) as u32, 5);
        self.w.send_bits((dcodes - 1) as u32, 5);
        self.w.send_bits((blcodes - 4) as u32, 4);
        for rank in 0..blcodes {
            let len = self.bltree[CL_ORDER[rank]].len;
            self.w.send_bits(u32::from(len), 3);
        }
        send_tree(&mut self.w, &self.ltree, lcodes - 1, &self.bltree);
        send_tree(&mut self.w, &self.dtree, dcodes - 1, &self.bltree);
    }

    /// zlib `_tr_flush_block` + `init_block`.
    fn flush_block(&mut self, payload: &[u8], block_start: usize, stored_len: usize, last: bool) {
        let statics = static_trees();
        let mut lit_desc = TreeDesc {
            stree: Some(&statics.ltree),
            extra: &LEN_EXTRA,
            extra_base: LITERALS + 1,
            elems: L_CODES,
            max_length: MAX_BITS,
            max_code: 0,
        };
        let mut dist_desc = TreeDesc {
            stree: Some(&statics.dtree),
            extra: &DIST_EXTRA,
            extra_base: 0,
            elems: D_CODES,
            max_length: MAX_BITS,
            max_code: 0,
        };
        let lmax = build_tree(&mut self.ltree, &mut lit_desc, &mut self.hs);
        let dmax = build_tree(&mut self.dtree, &mut dist_desc, &mut self.hs);
        let max_blindex = self.build_bl_tree(lmax, dmax);

        let mut opt_lenb = (self.hs.opt_len + 3 + 7) >> 3;
        let static_lenb = (self.hs.static_len + 3 + 7) >> 3;
        if static_lenb <= opt_lenb {
            opt_lenb = static_lenb;
        }
        if stored_len as u64 + 4 <= opt_lenb {
            self.stored_block(payload, block_start, stored_len, last);
        } else if static_lenb == opt_lenb {
            let btype = u32::from(1u8) << 1;
            self.w.send_bits(btype + u32::from(last), 3);
            self.compress_block(payload, block_start, &statics.ltree, &statics.dtree);
        } else {
            let btype = u32::from(2u8) << 1;
            self.w.send_bits(btype + u32::from(last), 3);
            self.send_all_trees(lmax + 1, dmax + 1, max_blindex + 1);
            let ltree = std::mem::take(&mut self.ltree);
            let dtree = std::mem::take(&mut self.dtree);
            self.compress_block(payload, block_start, &ltree, &dtree);
            self.ltree = ltree;
            self.dtree = dtree;
        }
        self.init_block();
        if last {
            self.w.bi_windup();
        }
    }
}

/// zlib `extra_blbits`.
const BL_EXTRA_BITS: [u32; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];

/// Encode `payload` exactly as zlib's raw DEFLATE encoder would for
/// `config` (`windowBits = 15`, `memLevel = 8`).
///
/// The token stream comes from the same [`ZlibPredictor`] the
/// predictor metadata mode uses; this is a full `trees.c` port on top.
/// Returns an error only for internal invariant violations (the
/// decoder treats the same failures as corrupt metadata).
///
/// # Errors
///
/// [`CoreError::Corrupt`] if the token stream does not cover the
/// payload exactly or a configuration has no encoder mapping.
pub(super) fn encode_deflate_stream(
    payload: &[u8],
    config: &'static PredictorConfig,
) -> Result<Vec<u8>, CoreError> {
    let mut pred = ZlibPredictor::with_config(payload, config);
    let mut enc = Encoder::new(payload.len());
    enc.init_block();
    let mut pos = 0usize;
    let mut block_start = 0usize;
    loop {
        let Some(tok) = pred.next_token() else {
            break;
        };
        let full = enc.tally(payload, pos, tok);
        pos += tok.output_len();
        if pos > payload.len() {
            return Err(corrupt("deflate re-encode: token past payload"));
        }
        if full {
            let stored_len = pos - block_start;
            enc.flush_block(payload, block_start, stored_len, false);
            block_start = pos;
        }
    }
    if pos != payload.len() {
        return Err(corrupt("deflate re-encode: token stream short"));
    }
    let stored_len = pos - block_start;
    enc.flush_block(payload, block_start, stored_len, true);
    Ok(enc.w.out)
}

/// Rebuild one stream from meta mode 2 metadata: `meta` is the single
/// configuration byte.
///
/// # Errors
///
/// [`CoreError::Corrupt`] for a malformed metadata blob, an unknown
/// configuration id, or a re-encoded length mismatch.
pub(super) fn reconstruct_reencoded(
    stream_len: usize,
    payload: &[u8],
    meta: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let [id] = meta else {
        return Err(corrupt(
            "deflate: re-encode metadata must be one config id byte",
        ));
    };
    let Some(config) = config_by_id(*id) else {
        return Err(corrupt(format!(
            "deflate: unknown re-encoder config id {id}"
        )));
    };
    let out = encode_deflate_stream(payload, config)?;
    if out.len() != stream_len {
        return Err(corrupt(format!(
            "deflate: re-encoded {} bytes, expected {stream_len}",
            out.len()
        )));
    }
    Ok(out)
}
