//! 100% pure-Rust RFC 1950 (Zlib) + RFC 1951 (DEFLATE) codec:
//! - Stored (`BTYPE=00`) & Fixed-Huffman + LZ77 (`BTYPE=01`) Zlib encoders
//! - Full Stored, Static, and Dynamic canonical Huffman Zlib decoder
//! - Streaming [`inflate_git_header_only`] short-circuiting after `<kind> <size>\0` and
//!   commit `tree`/`parent`/`committer` lines without inflating message bodies or large blobs.

use drongo_cas::GitOid20;

use crate::GitError;
use crate::odb::GitObjectKind;

const MOD_ADLER: u32 = 65_521;
const ADLER_NMAX: usize = 5_552;
const MAX_HUFF_BITS: usize = 15;

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Header-only preview extracted by [`inflate_git_header_only`] without inflating object bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHeaderPreview {
    pub kind: GitObjectKind,
    pub payload_size: usize,
    pub tree: Option<GitOid20>,
    pub parents: Vec<GitOid20>,
    pub committer: Option<String>,
}

/// Computes the RFC 1950 Adler-32 checksum of `data`.
#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for chunk in data.chunks(ADLER_NMAX) {
        for &b in chunk {
            s1 = s1.wrapping_add(u32::from(b));
            s2 = s2.wrapping_add(s1);
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

/// Encodes `data` as a valid RFC 1950 Zlib stream using uncompressed stored (`BTYPE = 00`) blocks.
#[must_use]
pub fn zlib_compress_stored(data: &[u8]) -> Vec<u8> {
    let block_count = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(65_535)
    };
    let mut out = Vec::with_capacity(2 + block_count * 5 + data.len() + 4);
    // CMF=0x78 (32K deflate), FLG=0x01 (0x7801 % 31 == 0)
    out.extend_from_slice(&[0x78, 0x01]);

    if data.is_empty() {
        out.push(0x01); // BFINAL=1, BTYPE=00
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    } else {
        let mut offset = 0usize;
        while offset < data.len() {
            let take = (data.len() - offset).min(65_535);
            let is_final = offset + take == data.len();
            out.push(u8::from(is_final));
            let len16 = u16::try_from(take).unwrap_or(u16::MAX);
            out.extend_from_slice(&len16.to_le_bytes());
            out.extend_from_slice(&(!len16).to_le_bytes());
            out.extend_from_slice(&data[offset..offset + take]);
            offset += take;
        }
    }

    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

/// Encodes `data` as an RFC 1950 Zlib stream using Fixed Huffman + 3-byte hash-chain LZ77
/// (`BTYPE = 01`), automatically falling back to stored blocks when incompressible.
#[must_use]
pub fn zlib_compress(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return zlib_compress_stored(data);
    }
    let mut bw = BitWriter::with_capacity(data.len() + 16);
    bw.out.extend_from_slice(&[0x78, 0x9C]); // 0x789C % 31 == 0
    bw.write_bits(1, 1); // BFINAL = 1
    bw.write_bits(1, 2); // BTYPE = 01 (Fixed Huffman)
    encode_fixed_lz77(data, &mut bw);
    emit_fixed_lit_len(&mut bw, 256); // End-of-block
    bw.flush_to_byte();
    bw.out.extend_from_slice(&adler32(data).to_be_bytes());

    if bw.out.len() <= data.len() + 11 {
        bw.out
    } else {
        zlib_compress_stored(data)
    }
}

/// Decompresses an RFC 1950 Zlib stream up to `max_out` uncompressed bytes and verifies Adler-32.
pub fn zlib_decompress(data: &[u8], max_out: usize) -> Result<Vec<u8>, GitError> {
    let (out, _) = zlib_decompress_with_consumed(data, max_out)?;
    Ok(out)
}

/// Decompresses an RFC 1950 Zlib stream up to `max_out` bytes, verifying Adler-32 and returning
/// `(uncompressed_bytes, compressed_bytes_consumed)`.
pub fn zlib_decompress_with_consumed(
    data: &[u8],
    max_out: usize,
) -> Result<(Vec<u8>, usize), GitError> {
    validate_zlib_header(data)?;
    let mut br = BitReader::new(&data[2..]);
    let mut out = Vec::new();
    inflate_stream(&mut br, &mut out, max_out, None)?;

    br.align_to_byte();
    let trailer = br.read_aligned_array::<4>()?;
    let expected_adler = u32::from_be_bytes(trailer);
    if adler32(&out) != expected_adler {
        return Err(GitError::CorruptDeflate("zlib Adler-32 checksum mismatch"));
    }
    let consumed = 2 + br.consumed_bytes();
    Ok((out, consumed))
}

/// Inflates strictly enough of a loose Zlib-compressed Git object to parse `<kind> <size>\0`
/// and (for commits) `tree`, `parent`, and `committer` headers without inflating the object body.
pub fn inflate_git_header_only(
    data: &[u8],
    max_header: usize,
) -> Result<GitHeaderPreview, GitError> {
    validate_zlib_header(data)?;
    let cap = max_header.max(64);
    let mut br = BitReader::new(&data[2..]);
    let mut out = Vec::with_capacity(cap.min(1024));
    let mut stop = HeaderStopDetector::default();
    inflate_stream(&mut br, &mut out, cap, Some(&mut stop))?;
    parse_header_preview(&out)
}

fn validate_zlib_header(data: &[u8]) -> Result<(), GitError> {
    if data.len() < 6 {
        return Err(GitError::CorruptDeflate("zlib stream shorter than 6 bytes"));
    }
    let cmf = data[0];
    let flg = data[1];
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 {
        return Err(GitError::CorruptDeflate("invalid zlib CM/CINFO"));
    }
    let hdr = (u16::from(cmf) << 8) | u16::from(flg);
    if hdr % 31 != 0 {
        return Err(GitError::CorruptDeflate("zlib FCHECK mod-31 failure"));
    }
    if (flg & 0x20) != 0 {
        return Err(GitError::CorruptDeflate(
            "zlib FDICT preset dictionary unsupported",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct HeaderStopDetector {
    nul_pos: Option<usize>,
    is_commit: bool,
}

impl HeaderStopDetector {
    fn should_stop(&mut self, buf: &[u8], max_header: usize) -> bool {
        if self.nul_pos.is_none()
            && let Some(idx) = buf.iter().position(|&b| b == 0)
        {
            self.nul_pos = Some(idx);
            self.is_commit = buf[..idx].starts_with(b"commit ");
            if !self.is_commit {
                return true;
            }
        }
        if let Some(nul_idx) = self.nul_pos
            && self.is_commit
        {
            let hdr_body = &buf[nul_idx + 1..];
            if hdr_body.windows(2).any(|w| w == b"\n\n") {
                return true;
            }
        }
        buf.len() >= max_header
    }
}

fn parse_header_preview(buf: &[u8]) -> Result<GitHeaderPreview, GitError> {
    let nul_idx = buf
        .iter()
        .position(|&b| b == 0)
        .ok_or(GitError::CorruptDeflate("missing NUL in Git object header"))?;
    let hdr_str = std::str::from_utf8(&buf[..nul_idx])
        .map_err(|_| GitError::CorruptObject("non-UTF8 Git object header".to_string()))?;
    let (kind_str, size_str) = hdr_str
        .split_once(' ')
        .ok_or_else(|| GitError::CorruptObject("malformed '<kind> <size>' header".to_string()))?;
    let kind = GitObjectKind::from_name(kind_str)
        .ok_or_else(|| GitError::CorruptObject(format!("unknown Git object kind '{kind_str}'")))?;
    let payload_size = size_str
        .parse::<usize>()
        .map_err(|_| GitError::CorruptObject("invalid Git object size".to_string()))?;

    let mut preview = GitHeaderPreview {
        kind,
        payload_size,
        tree: None,
        parents: Vec::new(),
        committer: None,
    };
    if kind == GitObjectKind::Commit {
        parse_commit_preview_lines(&buf[nul_idx + 1..], &mut preview);
    }
    Ok(preview)
}

fn parse_commit_preview_lines(after_nul: &[u8], preview: &mut GitHeaderPreview) {
    let end = after_nul
        .windows(2)
        .position(|w| w == b"\n\n")
        .unwrap_or(after_nul.len());
    let text = String::from_utf8_lossy(&after_nul[..end]);
    for line in text.lines() {
        if let Some(hex) = line.strip_prefix("tree ") {
            preview.tree = GitOid20::from_hex(hex.trim());
        } else if let Some(hex) = line.strip_prefix("parent ")
            && let Some(oid) = GitOid20::from_hex(hex.trim())
        {
            preview.parents.push(oid);
        } else if let Some(committer) = line.strip_prefix("committer ") {
            preview.committer = Some(committer.to_string());
        }
    }
}

struct BitReader<'a> {
    src: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        while self.bit_cnt <= 56 && self.pos < self.src.len() {
            self.bit_buf |= u64::from(self.src[self.pos]) << self.bit_cnt;
            self.pos += 1;
            self.bit_cnt += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, GitError> {
        if n == 0 {
            return Ok(0);
        }
        self.refill();
        if self.bit_cnt < n {
            return Err(GitError::CorruptDeflate(
                "unexpected EOF in deflate bitstream",
            ));
        }
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    #[inline]
    fn align_to_byte(&mut self) {
        let rem = self.bit_cnt & 7;
        if rem != 0 {
            self.bit_buf >>= rem;
            self.bit_cnt -= rem;
        }
    }

    fn read_aligned_array<const N: usize>(&mut self) -> Result<[u8; N], GitError> {
        let mut out = [0u8; N];
        for slot in &mut out {
            *slot = self.read_bits(8)? as u8;
        }
        Ok(out)
    }

    fn copy_aligned_bytes(
        &mut self,
        len: usize,
        dst: &mut Vec<u8>,
        max_out: usize,
        stop: &mut Option<&mut HeaderStopDetector>,
    ) -> Result<bool, GitError> {
        for _ in 0..len {
            if dst.len() >= max_out {
                if stop.is_some() {
                    return Ok(true);
                }
                return Err(GitError::OutputTooLarge { limit: max_out });
            }
            let byte = if self.bit_cnt >= 8 {
                let b = (self.bit_buf & 0xFF) as u8;
                self.bit_buf >>= 8;
                self.bit_cnt -= 8;
                b
            } else {
                let b = *self
                    .src
                    .get(self.pos)
                    .ok_or(GitError::CorruptDeflate("truncated stored deflate block"))?;
                self.pos += 1;
                b
            };
            dst.push(byte);
            if let Some(det) = stop.as_deref_mut()
                && det.should_stop(dst, max_out)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn consumed_bytes(&self) -> usize {
        self.pos.saturating_sub((self.bit_cnt / 8) as usize)
    }
}

struct HuffTable {
    max_bits: u32,
    mask: usize,
    /// Packed `(bit_len << 16) | symbol`; `0` indicates an unassigned prefix.
    entries: Vec<u32>,
}

impl HuffTable {
    fn from_code_lengths(lengths: &[u8]) -> Result<Self, GitError> {
        let mut bl_count = [0u32; MAX_HUFF_BITS + 1];
        let mut max_len = 0usize;
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_HUFF_BITS {
                return Err(GitError::CorruptDeflate("Huffman code length > 15"));
            }
            if l > 0 {
                bl_count[l] += 1;
                max_len = max_len.max(l);
            }
        }
        if max_len == 0 {
            return Ok(Self {
                max_bits: 1,
                mask: 1,
                entries: vec![0; 2],
            });
        }

        // Verify Kraft inequality (`<= 1 << max_len` so over-subscribed trees fail closed).
        let mut space = 1i32 << max_len;
        for (bits, &cnt) in bl_count.iter().enumerate().take(max_len + 1).skip(1) {
            space -= i32::try_from(cnt).unwrap_or(i32::MAX) << (max_len - bits);
            if space < 0 {
                return Err(GitError::CorruptDeflate("over-subscribed Huffman tree"));
            }
        }

        let mut next_code = [0u16; MAX_HUFF_BITS + 1];
        let mut code = 0u16;
        for bits in 1..=MAX_HUFF_BITS {
            code = code.wrapping_add(bl_count[bits - 1] as u16) << 1;
            next_code[bits] = code;
        }

        let table_len = 1usize << max_len;
        let mut entries = vec![0u32; table_len];
        for (sym, &len_u8) in lengths.iter().enumerate() {
            let len = usize::from(len_u8);
            if len == 0 {
                continue;
            }
            let cw = next_code[len];
            next_code[len] = cw.wrapping_add(1);
            let rev = usize::from(reverse_bits_u16(cw, len));
            let packed = ((len as u32) << 16) | (sym as u32);
            let step = 1usize << len;
            let mut idx = rev;
            while idx < table_len {
                entries[idx] = packed;
                idx += step;
            }
        }

        Ok(Self {
            max_bits: max_len as u32,
            mask: table_len - 1,
            entries,
        })
    }

    fn fixed_lit_len() -> Result<Self, GitError> {
        let mut lens = [0u8; 288];
        lens[..144].fill(8);
        lens[144..256].fill(9);
        lens[256..280].fill(7);
        lens[280..288].fill(8);
        Self::from_code_lengths(&lens)
    }

    fn fixed_dist() -> Result<Self, GitError> {
        let lens = [5u8; 32];
        Self::from_code_lengths(&lens)
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, GitError> {
        br.refill();
        let idx = (br.bit_buf as usize) & self.mask;
        let packed = self.entries[idx];
        let len = packed >> 16;
        if len == 0 || br.bit_cnt < len {
            return Err(GitError::CorruptDeflate(
                "invalid or truncated Huffman symbol",
            ));
        }
        let _ = self.max_bits;
        br.bit_buf >>= len;
        br.bit_cnt -= len;
        Ok((packed & 0xFFFF) as u16)
    }
}

#[inline]
fn reverse_bits_u16(mut val: u16, len: usize) -> u16 {
    let mut rev = 0u16;
    for _ in 0..len {
        rev = (rev << 1) | (val & 1);
        val >>= 1;
    }
    rev
}

fn inflate_stream(
    br: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    max_out: usize,
    mut stop: Option<&mut HeaderStopDetector>,
) -> Result<(), GitError> {
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        let halted = match btype {
            0 => inflate_stored_block(br, out, max_out, &mut stop)?,
            1 => {
                let lit = HuffTable::fixed_lit_len()?;
                let dist = HuffTable::fixed_dist()?;
                inflate_huffman_block(br, &lit, &dist, out, max_out, &mut stop)?
            }
            2 => {
                let (lit, dist) = read_dynamic_tables(br)?;
                inflate_huffman_block(br, &lit, &dist, out, max_out, &mut stop)?
            }
            _ => return Err(GitError::CorruptDeflate("reserved deflate block type 3")),
        };
        if halted || bfinal == 1 {
            break;
        }
    }
    Ok(())
}

fn inflate_stored_block(
    br: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    max_out: usize,
    stop: &mut Option<&mut HeaderStopDetector>,
) -> Result<bool, GitError> {
    br.align_to_byte();
    let hdr = br.read_aligned_array::<4>()?;
    let len = u16::from_le_bytes([hdr[0], hdr[1]]);
    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
    if (len ^ nlen) != 0xFFFF {
        return Err(GitError::CorruptDeflate("stored block LEN/NLEN mismatch"));
    }
    br.copy_aligned_bytes(usize::from(len), out, max_out, stop)
}

fn read_dynamic_tables(br: &mut BitReader<'_>) -> Result<(HuffTable, HuffTable), GitError> {
    let hlit = (br.read_bits(5)? as usize) + 257;
    let hdist = (br.read_bits(5)? as usize) + 1;
    let hclen = (br.read_bits(4)? as usize) + 4;
    if hlit > 286 || hdist > 32 {
        return Err(GitError::CorruptDeflate("dynamic HLIT/HDIST out of range"));
    }

    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_table = HuffTable::from_code_lengths(&cl_lens)?;

    let total_codes = hlit + hdist;
    let mut all_lens = Vec::with_capacity(total_codes);
    while all_lens.len() < total_codes {
        decode_next_code_length(br, &cl_table, total_codes, &mut all_lens)?;
    }

    let lit_slice = &all_lens[..hlit];
    if lit_slice.get(256).copied().unwrap_or(0) == 0 {
        return Err(GitError::CorruptDeflate(
            "dynamic table missing EOB code 256",
        ));
    }
    let lit_table = HuffTable::from_code_lengths(lit_slice)?;
    let dist_table = HuffTable::from_code_lengths(&all_lens[hlit..total_codes])?;
    Ok((lit_table, dist_table))
}

fn decode_next_code_length(
    br: &mut BitReader<'_>,
    cl_table: &HuffTable,
    total_codes: usize,
    all_lens: &mut Vec<u8>,
) -> Result<(), GitError> {
    let sym = cl_table.decode(br)?;
    match sym {
        0..=15 => all_lens.push(sym as u8),
        16 => {
            let prev = *all_lens
                .last()
                .ok_or(GitError::CorruptDeflate("repeat code 16 at start of table"))?;
            let count = (br.read_bits(2)? as usize) + 3;
            append_repeated_len(all_lens, prev, count, total_codes)?;
        }
        17 => {
            let count = (br.read_bits(3)? as usize) + 3;
            append_repeated_len(all_lens, 0, count, total_codes)?;
        }
        18 => {
            let count = (br.read_bits(7)? as usize) + 11;
            append_repeated_len(all_lens, 0, count, total_codes)?;
        }
        _ => return Err(GitError::CorruptDeflate("invalid code-length symbol")),
    }
    Ok(())
}

fn append_repeated_len(
    all_lens: &mut Vec<u8>,
    val: u8,
    count: usize,
    total_codes: usize,
) -> Result<(), GitError> {
    if all_lens.len() + count > total_codes {
        return Err(GitError::CorruptDeflate(
            "code-length repeat overflows HLIT+HDIST",
        ));
    }
    all_lens.resize(all_lens.len() + count, val);
    Ok(())
}

fn inflate_huffman_block(
    br: &mut BitReader<'_>,
    lit_table: &HuffTable,
    dist_table: &HuffTable,
    out: &mut Vec<u8>,
    max_out: usize,
    stop: &mut Option<&mut HeaderStopDetector>,
) -> Result<bool, GitError> {
    loop {
        let sym = lit_table.decode(br)?;
        if sym < 256 {
            if push_checked_byte(out, sym as u8, max_out, stop)? {
                return Ok(true);
            }
        } else if sym == 256 {
            return Ok(false);
        } else {
            let (match_len, match_dist) = decode_lz_pair(br, sym, dist_table)?;
            if copy_backref(out, match_len, match_dist, max_out, stop)? {
                return Ok(true);
            }
        }
    }
}

fn push_checked_byte(
    out: &mut Vec<u8>,
    byte: u8,
    max_out: usize,
    stop: &mut Option<&mut HeaderStopDetector>,
) -> Result<bool, GitError> {
    if out.len() >= max_out {
        if stop.is_some() {
            return Ok(true);
        }
        return Err(GitError::OutputTooLarge { limit: max_out });
    }
    out.push(byte);
    if let Some(det) = stop.as_deref_mut()
        && det.should_stop(out, max_out)
    {
        return Ok(true);
    }
    Ok(false)
}

fn decode_lz_pair(
    br: &mut BitReader<'_>,
    lit_sym: u16,
    dist_table: &HuffTable,
) -> Result<(usize, usize), GitError> {
    let len_idx = usize::from(lit_sym - 257);
    if len_idx >= LEN_BASE.len() {
        return Err(GitError::CorruptDeflate("invalid length symbol >= 286"));
    }
    let len_extra = br.read_bits(u32::from(LEN_EXTRA[len_idx]))? as usize;
    let match_len = usize::from(LEN_BASE[len_idx]) + len_extra;

    let dist_sym = usize::from(dist_table.decode(br)?);
    if dist_sym >= DIST_BASE.len() {
        return Err(GitError::CorruptDeflate("invalid distance symbol >= 30"));
    }
    let dist_extra = br.read_bits(u32::from(DIST_EXTRA[dist_sym]))? as usize;
    let match_dist = usize::from(DIST_BASE[dist_sym]) + dist_extra;
    Ok((match_len, match_dist))
}

fn copy_backref(
    out: &mut Vec<u8>,
    match_len: usize,
    match_dist: usize,
    max_out: usize,
    stop: &mut Option<&mut HeaderStopDetector>,
) -> Result<bool, GitError> {
    if match_dist == 0 || match_dist > out.len() {
        return Err(GitError::CorruptDeflate(
            "back-reference distance exceeds output",
        ));
    }
    for _ in 0..match_len {
        let b = out[out.len() - match_dist];
        if push_checked_byte(out, b, max_out, stop)? {
            return Ok(true);
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// Fixed-Huffman + LZ77 Encoder (RFC 1951 BTYPE = 01)
// ---------------------------------------------------------------------------

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u64,
    bit_cnt: u32,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, val: u32, n: u32) {
        if n == 0 {
            return;
        }
        self.bit_buf |= u64::from(val) << self.bit_cnt;
        self.bit_cnt += n;
        while self.bit_cnt >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
        }
    }

    #[inline]
    fn write_huff(&mut self, code_msb: u16, len: usize) {
        let rev = u32::from(reverse_bits_u16(code_msb, len));
        self.write_bits(rev, len as u32);
    }

    fn flush_to_byte(&mut self) {
        if self.bit_cnt > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf = 0;
            self.bit_cnt = 0;
        }
    }
}

fn emit_fixed_lit_len(bw: &mut BitWriter, sym: u16) {
    match sym {
        0..=143 => bw.write_huff(0x30 + sym, 8),
        144..=255 => bw.write_huff(0x190 + (sym - 144), 9),
        256..=279 => bw.write_huff(sym - 256, 7),
        _ => bw.write_huff(0xC0 + (sym - 280), 8),
    }
}

fn emit_fixed_match(bw: &mut BitWriter, len: usize, dist: usize) {
    let len_idx = find_base_index(&LEN_BASE, len as u16);
    emit_fixed_lit_len(bw, 257 + (len_idx as u16));
    let len_extra = u32::from(LEN_EXTRA[len_idx]);
    if len_extra > 0 {
        bw.write_bits((len - usize::from(LEN_BASE[len_idx])) as u32, len_extra);
    }

    let dist_idx = find_base_index(&DIST_BASE, dist as u16);
    bw.write_huff(dist_idx as u16, 5);
    let dist_extra = u32::from(DIST_EXTRA[dist_idx]);
    if dist_extra > 0 {
        bw.write_bits((dist - usize::from(DIST_BASE[dist_idx])) as u32, dist_extra);
    }
}

fn find_base_index(bases: &[u16], target: u16) -> usize {
    let mut best = 0usize;
    for (idx, &base) in bases.iter().enumerate() {
        if base <= target {
            best = idx;
        } else {
            break;
        }
    }
    best
}

fn hash3(data: &[u8], pos: usize) -> usize {
    let v =
        (u32::from(data[pos]) << 16) | (u32::from(data[pos + 1]) << 8) | u32::from(data[pos + 2]);
    (v.wrapping_mul(0x1e35_a7bd) >> 19) as usize
}

fn encode_fixed_lz77(data: &[u8], bw: &mut BitWriter) {
    let mut head = vec![usize::MAX; 8_192];
    let mut prev = vec![usize::MAX; 32_768];
    let mut pos = 0usize;

    while pos < data.len() {
        if pos + 3 <= data.len() {
            let h = hash3(data, pos);
            let cand = head[h];
            prev[pos & 32_767] = cand;
            head[h] = pos;

            if let Some((best_len, best_dist)) = find_best_lz_match(data, pos, cand, &prev) {
                emit_fixed_match(bw, best_len, best_dist);
                record_skipped_hashes(data, pos, best_len, &mut head, &mut prev);
                pos += best_len;
                continue;
            }
        }
        emit_fixed_lit_len(bw, u16::from(data[pos]));
        pos += 1;
    }
}

fn find_best_lz_match(
    data: &[u8],
    pos: usize,
    first_cand: usize,
    prev: &[usize],
) -> Option<(usize, usize)> {
    let max_len = (data.len() - pos).min(258);
    if max_len < 4 {
        return None;
    }
    let mut best_len = 3usize;
    let mut best_dist = 0usize;
    let mut cand = first_cand;
    let mut steps = 0usize;

    while cand != usize::MAX && pos > cand && pos - cand <= 32_768 && steps < 24 {
        let len = common_prefix_len(&data[cand..], &data[pos..], max_len);
        if len > best_len {
            best_len = len;
            best_dist = pos - cand;
            if best_len == max_len {
                break;
            }
        }
        cand = prev[cand & 32_767];
        steps += 1;
    }
    (best_dist > 0).then_some((best_len, best_dist))
}

fn common_prefix_len(a: &[u8], b: &[u8], limit: usize) -> usize {
    let cap = a.len().min(b.len()).min(limit);
    let mut n = 0usize;
    while n < cap && a[n] == b[n] {
        n += 1;
    }
    n
}

fn record_skipped_hashes(
    data: &[u8],
    pos: usize,
    match_len: usize,
    head: &mut [usize],
    prev: &mut [usize],
) {
    for step in 1..match_len {
        let p = pos + step;
        if p + 3 <= data.len() {
            let h = hash3(data, p);
            prev[p & 32_767] = head[h];
            head[h] = p;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_and_fixed_huffman_zlib_roundtrip_and_adler32_check() {
        for payload in [
            &[][..],
            b"hello world",
            &b"fn drongo_vcs() { let x = 42; }\n".repeat(400),
            &(0u32..70_000)
                .map(|i| (i.wrapping_mul(37) & 0xFF) as u8)
                .collect::<Vec<_>>(),
        ] {
            let z_stored = zlib_compress_stored(payload);
            let dec_stored = zlib_decompress(&z_stored, payload.len() + 16).unwrap();
            assert_eq!(dec_stored, payload);

            let mut z_fixed = zlib_compress(payload);
            let (dec_fixed, consumed) =
                zlib_decompress_with_consumed(&z_fixed, payload.len() + 16).unwrap();
            assert_eq!(dec_fixed, payload);
            assert_eq!(consumed, z_fixed.len());

            // Corrupting Adler-32 trailer must fail closed.
            let last = z_fixed.len() - 1;
            z_fixed[last] ^= 0x01;
            assert!(zlib_decompress(&z_fixed, payload.len() + 16).is_err());
        }
    }

    #[test]
    fn decodes_canonical_dynamic_huffman_zlib_block_with_rle_tables_and_lz77() {
        let expected = b"abracadabra! ".repeat(32);
        let dynamic_zlib = build_test_dynamic_abracadabra_zlib(&expected);
        let decoded = zlib_decompress(&dynamic_zlib, 1024).unwrap();
        assert_eq!(decoded, expected);
    }

    /// Synthesizes a mathematical RFC 1950 + RFC 1951 `BTYPE = 10` (Dynamic Huffman) stream
    /// exercising `HLIT`/`HDIST`/`HCLEN`, code-length RLE opcodes `17` & `18`, and LZ77 matches.
    fn build_test_dynamic_abracadabra_zlib(expected: &[u8]) -> Vec<u8> {
        let mut bw = BitWriter::with_capacity(128);
        bw.out.extend_from_slice(&[0x78, 0x9C]);
        bw.write_bits(1, 1); // BFINAL = 1
        bw.write_bits(2, 2); // BTYPE = 10 (Dynamic Huffman)

        // HLIT = 267 - 257 = 10 (codes 0..=266), HDIST = 8 - 1 = 7 (codes 0..=7), HCLEN = 19 - 4 = 15
        bw.write_bits(10, 5);
        bw.write_bits(7, 5);
        bw.write_bits(15, 4);

        // 5 active code-length symbols {0, 1, 4, 17, 18}, each assigned length 3 bits:
        // Canonical 3-bit codewords in symbol order: 0->0, 1->1, 4->2, 17->3, 18->4.
        for &sym in &CL_ORDER {
            let cl = u32::from(matches!(sym, 0 | 1 | 4 | 17 | 18)) * 3;
            bw.write_bits(cl, 3);
        }

        // Emit 267 lit/len code lengths: {32, 33, 97, 98, 99, 100, 114, 256, 266} = 4 bits; rest 0.
        // 0..32 (32 zeros -> opcode 18 with count 32 => extra = 32 - 11 = 21)
        bw.write_huff(4, 3);
        bw.write_bits(21, 7);
        // 32 (' ') = 4, 33 ('!') = 4
        bw.write_huff(2, 3);
        bw.write_huff(2, 3);
        // 34..97 (63 zeros -> opcode 18 with extra = 63 - 11 = 52)
        bw.write_huff(4, 3);
        bw.write_bits(52, 7);
        // 97..=100 ('a','b','c','d') = four 4s
        for _ in 0..4 {
            bw.write_huff(2, 3);
        }
        // 101..114 (13 zeros -> opcode 18 with extra = 13 - 11 = 2)
        bw.write_huff(4, 3);
        bw.write_bits(2, 7);
        // 114 ('r') = 4
        bw.write_huff(2, 3);
        // 115..256 (141 zeros = 138 [opcode 18, extra 127] + 3 [opcode 17, extra 0])
        bw.write_huff(4, 3);
        bw.write_bits(127, 7);
        bw.write_huff(3, 3);
        bw.write_bits(0, 3);
        // 256 (EOB) = 4
        bw.write_huff(2, 3);
        // 257..266 (9 zeros -> opcode 17 with extra = 9 - 3 = 6)
        bw.write_huff(3, 3);
        bw.write_bits(6, 3);
        // 266 (LEN_BASE[9] = 13, LEN_EXTRA[9] = 1 bit) = 4
        bw.write_huff(2, 3);

        // Emit 8 dist code lengths: dist 0 = 1 bit, dist 1..7 (6 zeros via opcode 17, extra 3), dist 7 (base 13) = 1 bit
        bw.write_huff(1, 3); // dist 0 -> len 1 (codeword 0)
        bw.write_huff(3, 3); // opcode 17
        bw.write_bits(3, 3); // 6 zeros (dist 1..=6)
        bw.write_huff(1, 3); // dist 7 -> len 1 (codeword 1)

        // Canonical 4-bit lit/len codewords:
        // ' '(32)->0, '!'(33)->1, 'a'(97)->2, 'b'(98)->3, 'c'(99)->4, 'd'(100)->5, 'r'(114)->6, 256->7, 267->8
        for &b in b"abracadabra! " {
            let cw = match b {
                b' ' => 0,
                b'!' => 1,
                b'a' => 2,
                b'b' => 3,
                b'c' => 4,
                b'd' => 5,
                _ => 6,
            };
            bw.write_huff(cw, 4);
        }
        // 31 repeats of (len=13 -> sym 267 [cw 8, 4b] + extra 0 [1b], dist=13 -> sym 7 [cw 1, 1b] + extra 0 [2b])
        for _ in 0..31 {
            bw.write_huff(8, 4);
            bw.write_bits(0, 1);
            bw.write_huff(1, 1);
            bw.write_bits(0, 2);
        }
        bw.write_huff(7, 4); // EOB 256
        bw.flush_to_byte();
        bw.out.extend_from_slice(&adler32(expected).to_be_bytes());
        bw.out
    }

    #[test]
    fn inflate_git_header_only_short_circuits_without_inflating_large_commit_body() {
        let tree_hex = "1111111111111111111111111111111111111111";
        let parent_hex = "2222222222222222222222222222222222222222";
        let body = "huge commit message line\n".repeat(4_000);
        let commit_payload = format!(
            "tree {tree_hex}\nparent {parent_hex}\nauthor Dev <d@e.com> 1700000000 +0000\ncommitter Dev <d@e.com> 1700000000 +0000\n\n{body}"
        );
        let raw_git = format!("commit {}\0{commit_payload}", commit_payload.len());
        let compressed = zlib_compress(raw_git.as_bytes());

        // max_header = 512 is 200x smaller than raw_git, proving short-circuit works!
        let preview = inflate_git_header_only(&compressed, 512).unwrap();
        assert_eq!(preview.kind, GitObjectKind::Commit);
        assert_eq!(preview.payload_size, commit_payload.len());
        assert_eq!(preview.tree, GitOid20::from_hex(tree_hex));
        assert_eq!(
            preview.parents,
            vec![GitOid20::from_hex(parent_hex).unwrap()]
        );
        assert_eq!(
            preview.committer.as_deref(),
            Some("Dev <d@e.com> 1700000000 +0000")
        );
    }
}
