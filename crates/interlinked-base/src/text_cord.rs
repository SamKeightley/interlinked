//! `128-byte` UTF-8 [`TextChunk`] with four `u128` `POPCNT` bitplanes, associative
//! non-commutative [`TextMeasure`] monoid, and persistent [`TextCord`] rope.

use std::fmt;
use std::ops::Range;

use crate::sum_tree::{Dimension, SeekBias, SumTree, Summary, TreeItem};

/// Maximum UTF-8 bytes stored inside one [`TextChunk`] (`128` bytes = `128` bits per `u128` plane).
pub const MAX_CHUNK_BYTES: usize = 128;

/// Target minimum UTF-8 bytes per interior [`TextChunk`] (`64` bytes).
pub const MIN_CHUNK_BYTES: usize = 64;

/// 0-indexed `(row, col)` document coordinate where `col` is the UTF-8 byte offset within `row`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct GridPoint {
    pub row: u32,
    pub col: u32,
}

impl GridPoint {
    /// Creates a `GridPoint` at `(row, col)`.
    #[inline]
    #[must_use]
    pub const fn new(row: u32, col: u32) -> Self {
        Self { row, col }
    }
}

/// Non-commutative associative monoid summary tracking bytes, scalars, UTF-16 units, lines,
/// and exact document-wide `widest_row_chars` in `O(1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TextMeasure {
    pub bytes: usize,
    pub chars: usize,
    pub utf16_len: usize,
    /// Additive newline (`\n`) count in this span (`eof_point.row`).
    pub lines: usize,
    pub eof_point: GridPoint,
    pub first_line_chars: usize,
    pub trailing_line_chars: usize,
    pub trailing_line_utf16: usize,
    pub widest_row: u32,
    pub widest_row_chars: usize,
}

impl Summary for TextMeasure {
    fn add_summary(&mut self, other: &Self) {
        if other.bytes == 0 {
            return;
        }
        if self.bytes == 0 {
            *self = *other;
            return;
        }

        let junction_row = self.eof_point.row;
        let joined_chars = self.trailing_line_chars + other.first_line_chars;
        let mut best_chars = self.widest_row_chars;
        let mut best_row = self.widest_row;

        if is_wider_row(best_chars, best_row, joined_chars, junction_row) {
            best_chars = joined_chars;
            best_row = junction_row;
        }
        let shifted_other_row = junction_row.saturating_add(other.widest_row);
        if is_wider_row(
            best_chars,
            best_row,
            other.widest_row_chars,
            shifted_other_row,
        ) {
            best_chars = other.widest_row_chars;
            best_row = shifted_other_row;
        }

        if self.lines == 0 {
            self.first_line_chars = joined_chars;
        }
        if other.lines == 0 {
            self.trailing_line_chars = joined_chars;
            self.trailing_line_utf16 += other.trailing_line_utf16;
            self.eof_point.col = self.eof_point.col.saturating_add(other.eof_point.col);
        } else {
            self.trailing_line_chars = other.trailing_line_chars;
            self.trailing_line_utf16 = other.trailing_line_utf16;
            self.eof_point = GridPoint {
                row: junction_row.saturating_add(other.eof_point.row),
                col: other.eof_point.col,
            };
        }

        self.bytes += other.bytes;
        self.chars += other.chars;
        self.utf16_len += other.utf16_len;
        self.lines += other.lines;
        self.widest_row = best_row;
        self.widest_row_chars = best_chars;
    }
}

#[inline]
const fn is_wider_row(cur_chars: usize, cur_row: u32, cand_chars: usize, cand_row: u32) -> bool {
    cand_chars > cur_chars || (cand_chars == cur_chars && cand_row < cur_row)
}

#[inline]
const fn mask_before(k: usize) -> u128 {
    if k == 0 {
        0
    } else if k >= 128 {
        u128::MAX
    } else {
        (1u128 << k) - 1
    }
}

#[inline]
const fn select_nth_bit_u128(mut word: u128, mut rank: u32) -> usize {
    let mut pos = 0usize;
    let lo64 = (word as u64).count_ones();
    if rank >= lo64 {
        rank -= lo64;
        word >>= 64;
        pos += 64;
    }
    let lo32 = (word as u32).count_ones();
    if rank >= lo32 {
        rank -= lo32;
        word >>= 32;
        pos += 32;
    }
    let lo16 = (word as u16).count_ones();
    if rank >= lo16 {
        rank -= lo16;
        word >>= 16;
        pos += 16;
    }
    let lo8 = (word as u8).count_ones();
    if rank >= lo8 {
        rank -= lo8;
        word >>= 8;
        pos += 8;
    }
    let lo4 = ((word as u8) & 0x0F).count_ones();
    if rank >= lo4 {
        rank -= lo4;
        word >>= 4;
        pos += 4;
    }
    let lo2 = ((word as u8) & 0x03).count_ones();
    if rank >= lo2 {
        rank -= lo2;
        word >>= 2;
        pos += 2;
    }
    let lo1 = ((word as u8) & 0x01) as u32;
    if rank >= lo1 {
        pos += 1;
    }
    pos
}

/// Up to `128` UTF-8 bytes paired with four `u128` structural bitplanes.
#[derive(Clone, PartialEq, Eq)]
pub struct TextChunk {
    bytes: [u8; MAX_CHUNK_BYTES],
    len: u8,
    /// Bit `i = 1` iff `(bytes[i] & 0xC0) != 0x80` (UTF-8 codepoint start).
    pub char_starts: u128,
    /// `char_starts | (four_byte_starts << 1)` where `bytes[i] >= 0xF0` adds surrogate-pair unit.
    pub utf16_units: u128,
    /// Bit `i = 1` iff `bytes[i] == b'\n'`.
    pub newlines: u128,
    /// Bit `i = 1` iff `bytes[i] == b'\t'`.
    pub tabs: u128,
    measure: TextMeasure,
}

impl fmt::Debug for TextChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TextChunk")
            .field("len", &self.len)
            .field("text", &self.as_str())
            .finish()
    }
}

impl TextChunk {
    /// Builds a `TextChunk` from a UTF-8 slice of length `<= 128` bytes.
    #[must_use]
    pub fn from_chunk_str(s: &str) -> Self {
        let clamped_end = snap_char_boundary_down(s, s.len().min(MAX_CHUNK_BYTES));
        let raw = &s.as_bytes()[..clamped_end];
        let mut bytes = [0u8; MAX_CHUNK_BYTES];
        bytes[..raw.len()].copy_from_slice(raw);

        let mut char_starts = 0u128;
        let mut four_byte_starts = 0u128;
        let mut newlines = 0u128;
        let mut tabs = 0u128;

        for (i, &b) in raw.iter().enumerate() {
            let bit = 1u128 << i;
            if (b & 0xC0) != 0x80 {
                char_starts |= bit;
            }
            if b >= 0xF0 {
                four_byte_starts |= bit;
            }
            if b == b'\n' {
                newlines |= bit;
            }
            if b == b'\t' {
                tabs |= bit;
            }
        }

        let utf16_units = char_starts | (four_byte_starts << 1);
        let measure = compute_chunk_measure(raw.len(), char_starts, utf16_units, newlines);

        Self {
            bytes,
            len: u8::try_from(raw.len()).unwrap_or(128),
            char_starts,
            utf16_units,
            newlines,
            tabs,
            measure,
        }
    }

    /// UTF-8 byte length of this chunk (`0..=128`).
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` when this chunk contains `0` bytes.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Raw UTF-8 bytes of this chunk.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Borrowed `&str` view of this chunk.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Precomputed [`TextMeasure`] summary of this chunk.
    #[inline]
    #[must_use]
    pub const fn measure(&self) -> &TextMeasure {
        &self.measure
    }

    /// Exact 3-instruction `POPCNT` conversion from intra-chunk byte offset `k` to UTF-16 offset.
    #[inline]
    #[must_use]
    pub const fn byte_to_utf16(&self, k: usize) -> u32 {
        (self.utf16_units & mask_before(k)).count_ones()
    }

    /// Inverse `O(1)` conversion from intra-chunk UTF-16 offset to valid UTF-8 char-boundary byte.
    #[inline]
    #[must_use]
    pub const fn utf16_to_byte(&self, target_utf16: u32) -> usize {
        let total = self.measure.utf16_len as u32;
        if target_utf16 == 0 {
            return 0;
        }
        if target_utf16 >= total {
            return self.len as usize;
        }
        let mut bit_idx = select_nth_bit_u128(self.utf16_units, target_utf16);
        if bit_idx > 0 && (self.char_starts & (1u128 << bit_idx)) == 0 {
            bit_idx -= 1;
        }
        bit_idx
    }

    /// Snaps an intra-chunk byte index down to the containing UTF-8 codepoint boundary via bitplane.
    #[inline]
    #[must_use]
    pub const fn snap_byte_down(&self, k: usize) -> usize {
        let len = self.len as usize;
        if k >= len {
            return len;
        }
        if (self.char_starts & (1u128 << k)) != 0 {
            return k;
        }
        let before = self.char_starts & mask_before(k);
        if before == 0 {
            0
        } else {
            127 - before.leading_zeros() as usize
        }
    }

    /// Converts intra-chunk byte offset `k` into a relative `(row_delta, col, has_newline)` tuple.
    #[inline]
    #[must_use]
    pub const fn byte_to_relative_point(&self, k: usize) -> (u32, u32, bool) {
        let clamped = if k > self.len as usize {
            self.len as usize
        } else {
            k
        };
        let nl_before = self.newlines & mask_before(clamped);
        if nl_before == 0 {
            (0, clamped as u32, false)
        } else {
            let row_delta = nl_before.count_ones();
            let last_nl = 127 - nl_before.leading_zeros() as usize;
            let col = clamped.saturating_sub(last_nl + 1) as u32;
            (row_delta, col, true)
        }
    }

    /// Sub-slices `[start..end]` in `O(1)` by shifting the 4 bitplanes without re-scanning UTF-8.
    #[must_use]
    pub fn slice(&self, range: Range<usize>) -> Self {
        let start = self.snap_byte_down(range.start.min(self.len()));
        let end = self.snap_byte_down(range.end.min(self.len())).max(start);
        let sub_len = end - start;
        if sub_len == 0 {
            return Self::from_chunk_str("");
        }

        let mut bytes = [0u8; MAX_CHUNK_BYTES];
        bytes[..sub_len].copy_from_slice(&self.bytes[start..end]);

        let sub_mask = mask_before(sub_len);
        let char_starts = (self.char_starts >> start) & sub_mask;
        let utf16_units = (self.utf16_units >> start) & sub_mask;
        let newlines = (self.newlines >> start) & sub_mask;
        let tabs = (self.tabs >> start) & sub_mask;
        let measure = compute_chunk_measure(sub_len, char_starts, utf16_units, newlines);

        Self {
            bytes,
            len: u8::try_from(sub_len).unwrap_or(128),
            char_starts,
            utf16_units,
            newlines,
            tabs,
            measure,
        }
    }
    /// Concatenates two small [`TextChunk`]s in `O(1)` via bitplane shift when `<= 128` bytes.
    #[must_use]
    pub fn concat_small(&self, other: &Self) -> Option<Self> {
        let a_len = self.len();
        let b_len = other.len();
        let total = a_len + b_len;
        if total > MAX_CHUNK_BYTES {
            return None;
        }
        if a_len == 0 {
            return Some(other.clone());
        }
        if b_len == 0 {
            return Some(self.clone());
        }

        let mut bytes = [0u8; MAX_CHUNK_BYTES];
        bytes[..a_len].copy_from_slice(&self.bytes[..a_len]);
        bytes[a_len..total].copy_from_slice(&other.bytes[..b_len]);

        let char_starts = self.char_starts | (other.char_starts << a_len);
        let utf16_units = self.utf16_units | (other.utf16_units << a_len);
        let newlines = self.newlines | (other.newlines << a_len);
        let tabs = self.tabs | (other.tabs << a_len);
        let mut measure = self.measure;
        measure.add_summary(&other.measure);

        Some(Self {
            bytes,
            len: u8::try_from(total).unwrap_or(128),
            char_starts,
            utf16_units,
            newlines,
            tabs,
            measure,
        })
    }
}

impl TreeItem for TextChunk {
    type Summary = TextMeasure;

    #[inline]
    fn summary(&self) -> Self::Summary {
        self.measure
    }
}

fn compute_chunk_measure(
    len: usize,
    char_starts: u128,
    utf16_units: u128,
    newlines: u128,
) -> TextMeasure {
    if len == 0 {
        return TextMeasure::default();
    }
    let chars = char_starts.count_ones() as usize;
    let utf16_len = utf16_units.count_ones() as usize;
    let lines = newlines.count_ones() as usize;

    if newlines == 0 {
        return TextMeasure {
            bytes: len,
            chars,
            utf16_len,
            lines: 0,
            eof_point: GridPoint::new(0, len as u32),
            first_line_chars: chars,
            trailing_line_chars: chars,
            trailing_line_utf16: utf16_len,
            widest_row: 0,
            widest_row_chars: chars,
        };
    }

    let first_nl = newlines.trailing_zeros() as usize;
    let first_line_chars = (char_starts & mask_before(first_nl)).count_ones() as usize;

    let mut widest_row = 0u32;
    let mut widest_row_chars = first_line_chars;
    let mut rem_nl = newlines;
    let mut prev_start = 0usize;
    let mut row_idx = 0u32;

    while rem_nl != 0 {
        let nl_pos = rem_nl.trailing_zeros() as usize;
        let line_mask = mask_before(nl_pos) & !mask_before(prev_start);
        let line_chars = (char_starts & line_mask).count_ones() as usize;
        if line_chars > widest_row_chars {
            widest_row_chars = line_chars;
            widest_row = row_idx;
        }
        prev_start = nl_pos + 1;
        row_idx += 1;
        rem_nl &= rem_nl - 1;
    }

    let tail_mask = mask_before(len) & !mask_before(prev_start);
    let trailing_line_chars = (char_starts & tail_mask).count_ones() as usize;
    let trailing_line_utf16 = (utf16_units & tail_mask).count_ones() as usize;
    if trailing_line_chars > widest_row_chars {
        widest_row_chars = trailing_line_chars;
        widest_row = row_idx;
    }

    TextMeasure {
        bytes: len,
        chars,
        utf16_len,
        lines,
        eof_point: GridPoint::new(lines as u32, (len - prev_start) as u32),
        first_line_chars,
        trailing_line_chars,
        trailing_line_utf16,
        widest_row,
        widest_row_chars,
    }
}

fn snap_char_boundary_down(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn split_str_into_chunks(s: &str) -> Vec<TextChunk> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(s.len() / MIN_CHUNK_BYTES + 1);
    let mut offset = 0usize;
    while offset < s.len() {
        let rem = s.len() - offset;
        let take = if rem <= MAX_CHUNK_BYTES {
            rem
        } else if rem <= MAX_CHUNK_BYTES + MIN_CHUNK_BYTES {
            snap_char_boundary_down(&s[offset..], rem / 2).max(1)
        } else {
            snap_char_boundary_down(&s[offset..], MAX_CHUNK_BYTES).max(1)
        };
        out.push(TextChunk::from_chunk_str(&s[offset..offset + take]));
        offset += take;
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct ByteDim(usize);

impl<'a> Dimension<'a, TextMeasure> for ByteDim {
    #[inline]
    fn from_summary(summary: &'a TextMeasure) -> Self {
        Self(summary.bytes)
    }

    #[inline]
    fn add_assign(&mut self, other: &Self) {
        self.0 += other.0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct Utf16Dim(usize);

impl<'a> Dimension<'a, TextMeasure> for Utf16Dim {
    #[inline]
    fn from_summary(summary: &'a TextMeasure) -> Self {
        Self(summary.utf16_len)
    }

    #[inline]
    fn add_assign(&mut self, other: &Self) {
        self.0 += other.0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct LineBreakDim(usize);

impl<'a> Dimension<'a, TextMeasure> for LineBreakDim {
    #[inline]
    fn from_summary(summary: &'a TextMeasure) -> Self {
        Self(summary.lines)
    }

    #[inline]
    fn add_assign(&mut self, other: &Self) {
        self.0 += other.0;
    }
}

/// Persistent Copy-on-Write rope built over `SumTree<TextChunk>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextCord {
    tree: SumTree<TextChunk>,
}

impl TextCord {
    /// Creates an empty `TextCord`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tree: SumTree::new(),
        }
    }

    /// Constructs a `TextCord` from `s`, partitioning into `[64, 128]`-byte 4-bitplane chunks.
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn from_str(s: &str) -> Self {
        Self {
            tree: split_str_into_chunks(s).into_iter().collect(),
        }
    }

    /// Total UTF-8 byte length in `O(1)`.
    #[inline]
    #[must_use]
    pub fn len_bytes(&self) -> usize {
        self.tree.summary().bytes
    }

    /// Total Unicode scalar count (`char`s) in `O(1)`.
    #[inline]
    #[must_use]
    pub fn len_chars(&self) -> usize {
        self.tree.summary().chars
    }

    /// Total UTF-16 code-unit length in `O(1)`.
    #[inline]
    #[must_use]
    pub fn len_utf16(&self) -> usize {
        self.tree.summary().utf16_len
    }

    /// Total addressable line count (`1` for empty or single-line buffers, `newlines + 1` overall).
    #[inline]
    #[must_use]
    pub fn line_count(&self) -> usize {
        self.tree.summary().lines + 1
    }

    /// Document-wide maximum line character width in `O(1)`.
    #[inline]
    #[must_use]
    pub fn widest_row_chars(&self) -> usize {
        self.tree.summary().widest_row_chars
    }

    /// Returns `true` if `len_bytes() == 0`.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len_bytes() == 0
    }

    /// Root [`TextMeasure`] summary in `O(1)`.
    #[inline]
    #[must_use]
    pub fn measure(&self) -> &TextMeasure {
        self.tree.summary()
    }

    /// Iterates over the underlying `128`-byte [`TextChunk`] leaves.
    pub fn chunks(&self) -> impl Iterator<Item = &TextChunk> {
        self.tree.iter()
    }

    /// Translates a UTF-8 byte offset into a UTF-16 offset in one `O(log N)` descent + 3-op `POPCNT`.
    #[must_use]
    pub fn byte_to_utf16(&self, byte_offset: usize) -> usize {
        if byte_offset >= self.len_bytes() {
            return self.len_utf16();
        }
        let res = self.tree.seek(&ByteDim(byte_offset), SeekBias::Right);
        let Some(chunk) = res.item else {
            return self.len_utf16();
        };
        let local_byte = chunk.snap_byte_down(byte_offset.saturating_sub(res.prefix_dim.0));
        res.prefix_summary.utf16_len + chunk.byte_to_utf16(local_byte) as usize
    }

    /// Translates a UTF-16 offset into a valid UTF-8 char-boundary byte offset in `O(log N)`.
    #[must_use]
    pub fn utf16_to_byte(&self, utf16_offset: usize) -> usize {
        if utf16_offset >= self.len_utf16() {
            return self.len_bytes();
        }
        let res = self.tree.seek(&Utf16Dim(utf16_offset), SeekBias::Right);
        let Some(chunk) = res.item else {
            return self.len_bytes();
        };
        let local_u16 = (utf16_offset.saturating_sub(res.prefix_dim.0)) as u32;
        res.prefix_summary.bytes + chunk.utf16_to_byte(local_u16)
    }

    /// Translates a UTF-8 byte offset into a 0-indexed [`GridPoint`] in `O(log N)`.
    #[must_use]
    pub fn byte_to_point(&self, byte_offset: usize) -> GridPoint {
        if byte_offset >= self.len_bytes() {
            return self.tree.summary().eof_point;
        }
        let res = self.tree.seek(&ByteDim(byte_offset), SeekBias::Right);
        let Some(chunk) = res.item else {
            return self.tree.summary().eof_point;
        };
        let local_byte = chunk.snap_byte_down(byte_offset.saturating_sub(res.prefix_dim.0));
        let (row_delta, local_col, has_nl) = chunk.byte_to_relative_point(local_byte);
        if has_nl {
            GridPoint::new(res.prefix_summary.eof_point.row + row_delta, local_col)
        } else {
            GridPoint::new(
                res.prefix_summary.eof_point.row,
                res.prefix_summary.eof_point.col + local_col,
            )
        }
    }

    /// Translates a 0-indexed [`GridPoint`] into a valid UTF-8 char-boundary byte offset in `O(log N)`.
    #[must_use]
    pub fn point_to_byte(&self, point: GridPoint) -> usize {
        let total_nl = self.tree.summary().lines;
        if (point.row as usize) > total_nl {
            return self.len_bytes();
        }
        let line_start = self.line_start_byte(point.row as usize);
        let line_end = if (point.row as usize) == total_nl {
            self.len_bytes()
        } else {
            self.nth_newline_byte(point.row as usize + 1)
        };
        let raw_target = line_start.saturating_add(point.col as usize).min(line_end);
        self.snap_byte_to_char_boundary(raw_target)
    }

    /// Snaps an arbitrary byte index down to a valid UTF-8 codepoint boundary in `O(log N)`.
    #[must_use]
    pub fn snap_byte_to_char_boundary(&self, byte_offset: usize) -> usize {
        if byte_offset >= self.len_bytes() {
            return self.len_bytes();
        }
        let res = self.tree.seek(&ByteDim(byte_offset), SeekBias::Right);
        let Some(chunk) = res.item else {
            return self.len_bytes();
        };
        let local = chunk.snap_byte_down(byte_offset.saturating_sub(res.prefix_dim.0));
        res.prefix_dim.0 + local
    }

    /// Returns the UTF-8 byte range `[start..end)` of 0-indexed `row` (excluding trailing `\n`).
    #[must_use]
    pub fn line_byte_range(&self, row: u32) -> Range<usize> {
        let total_nl = self.tree.summary().lines;
        if (row as usize) > total_nl {
            let eof = self.len_bytes();
            return eof..eof;
        }
        let start = self.line_start_byte(row as usize);
        let end = if (row as usize) == total_nl {
            self.len_bytes()
        } else {
            self.nth_newline_byte(row as usize + 1)
        };
        start..end
    }

    /// Materializes `range` (`[start_byte..end_byte)`) into a `String` in `O(log N + |range|)`.
    #[must_use]
    pub fn slice_to_string(&self, range: Range<usize>) -> String {
        let len = self.len_bytes();
        let start = self.snap_byte_to_char_boundary(range.start.min(len));
        let end = self
            .snap_byte_to_char_boundary(range.end.min(len))
            .max(start);
        if start == end {
            return String::new();
        }

        let mut out = String::with_capacity(end - start);
        let mut cursor = self.tree.cursor();
        cursor.seek(&ByteDim(start), SeekBias::Right);

        while let Some(chunk) = cursor.item() {
            let c_start = cursor.start().bytes;
            if c_start >= end {
                break;
            }
            let c_end = c_start + chunk.len();
            let lo = start.saturating_sub(c_start);
            let hi = end.min(c_end).saturating_sub(c_start);
            if lo < hi
                && let Some(sub) = chunk.as_str().get(lo..hi)
            {
                out.push_str(sub);
            }
            cursor.next_item();
        }
        out
    }

    /// Splits this `TextCord` at `byte_offset` into `(prefix, suffix)` in `O(log N)`.
    #[must_use]
    pub fn split_at_byte(&self, byte_offset: usize) -> (Self, Self) {
        let clamped = self.snap_byte_to_char_boundary(byte_offset);
        if clamped == 0 {
            return (Self::new(), self.clone());
        }
        if clamped >= self.len_bytes() {
            return (self.clone(), Self::new());
        }
        let (mut left_tree, straddling, mut right_tree, left_sum) =
            self.tree.split_at(&ByteDim(clamped), SeekBias::Right);

        if let Some(chunk) = straddling {
            let rel = clamped.saturating_sub(left_sum.bytes);
            if rel > 0 {
                left_tree.push(chunk.slice(0..rel));
            }
            if rel < chunk.len() {
                let mut head = SumTree::from_item(chunk.slice(rel..chunk.len()));
                head.append(right_tree);
                right_tree = head;
            }
        }
        (Self { tree: left_tree }, Self { tree: right_tree })
    }

    /// Concatenates `other` onto the end of `self` in `O(log N)`, coalescing underfull boundary chunks.
    pub fn append(&mut self, other: Self) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = other;
            return;
        }
        if let (Some(last_l), Some(first_r)) = (self.tree.last(), other.tree.first())
            && let Some(merged) = last_l.concat_small(first_r)
        {
            let (mut left_head, _) = self.tree.split_at_index(self.tree.len() - 1);
            let (_, right_tail) = other.tree.split_at_index(1);
            left_head.push(merged);
            left_head.append(right_tail);
            self.tree = left_head;
            return;
        }
        self.tree.append(other.tree);
    }

    /// Replaces byte `range` with `replacement` in `O(log N + |replacement|)`.
    pub fn replace(&mut self, range: Range<usize>, replacement: &str) {
        let start = self.snap_byte_to_char_boundary(range.start);
        let end = self.snap_byte_to_char_boundary(range.end).max(start);
        let (mut prefix, rest) = self.split_at_byte(start);
        let (_, suffix) = rest.split_at_byte(end - start);
        if !replacement.is_empty() {
            prefix.append(Self::from_str(replacement));
        }
        prefix.append(suffix);
        *self = prefix;
    }

    /// Inserts `text` at `byte_offset` in `O(log N + |text|)`.
    pub fn insert(&mut self, byte_offset: usize, text: &str) {
        self.replace(byte_offset..byte_offset, text);
    }

    /// Deletes `range` in `O(log N)`.
    pub fn delete(&mut self, range: Range<usize>) {
        self.replace(range, "");
    }

    fn line_start_byte(&self, row: usize) -> usize {
        if row == 0 {
            0
        } else {
            self.nth_newline_byte(row) + 1
        }
    }

    /// Finds the exact byte index of the 1-indexed `nth` `\n` (`1 <= nth <= summary.lines`).
    fn nth_newline_byte(&self, nth: usize) -> usize {
        let res = self.tree.seek(&LineBreakDim(nth), SeekBias::Left);
        let Some(chunk) = res.item else {
            return self.len_bytes();
        };
        let rank_in_chunk = nth.saturating_sub(res.prefix_summary.lines + 1) as u32;
        let bit_idx = select_nth_bit_u128(chunk.newlines, rank_in_chunk);
        res.prefix_summary.bytes + bit_idx
    }
}

impl From<&str> for TextCord {
    #[inline]
    fn from(value: &str) -> Self {
        Self::from_str(value)
    }
}

impl From<String> for TextCord {
    #[inline]
    fn from(value: String) -> Self {
        Self::from_str(&value)
    }
}

impl fmt::Display for TextCord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for chunk in self.tree.iter() {
            f.write_str(chunk.as_str())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitplane_popcnt_utf16_and_emoji_surrogate_bijection() {
        let sample = "fn αβγ() {\n\tlet rocket = \"🚀🔥✨\";\n\tlet cafe = \"café\";\n}\n";
        let chunk = TextChunk::from_chunk_str(sample);
        assert_eq!(chunk.as_str(), sample);
        assert_eq!(chunk.tabs.count_ones(), 2);
        assert_eq!(chunk.newlines.count_ones(), 4);

        // Verify byte_to_utf16 & utf16_to_byte match std::str::encode_utf16 at EVERY char boundary!
        let mut expected_u16 = 0u32;
        for (byte_idx, ch) in sample.char_indices() {
            assert_eq!(chunk.byte_to_utf16(byte_idx), expected_u16);
            assert_eq!(chunk.utf16_to_byte(expected_u16), byte_idx);
            if ch.len_utf16() == 2 {
                // Mid-surrogate offset snaps cleanly to start of the 4-byte emoji.
                assert_eq!(chunk.utf16_to_byte(expected_u16 + 1), byte_idx);
            }
            expected_u16 += ch.len_utf16() as u32;
        }
        assert_eq!(chunk.byte_to_utf16(sample.len()), expected_u16);
        assert_eq!(chunk.utf16_to_byte(expected_u16), sample.len());
    }

    #[test]
    fn multi_chunk_cord_widest_row_and_point_conversions() {
        let mut doc = String::new();
        for i in 0..120 {
            if i == 73 {
                doc.push_str("🚀_widest_row_with_unicode_αβγ_1234567890_end_🚀\n");
            } else {
                doc.push_str(&format!("line_{i:03}\tval\n"));
            }
        }
        let cord = TextCord::from_str(&doc);
        assert_eq!(cord.len_bytes(), doc.len());
        assert_eq!(cord.len_utf16(), doc.encode_utf16().count());
        assert_eq!(cord.line_count(), 121);

        let expected_widest = doc.lines().map(|l| l.chars().count()).max().unwrap();
        assert_eq!(cord.widest_row_chars(), expected_widest);
        assert_eq!(cord.measure().widest_row, 73);

        // Verify point <-> byte and utf16 <-> byte across chunk boundaries.
        let mut cur_u16 = 0usize;
        let mut row = 0u32;
        let mut line_start = 0usize;
        for (b_idx, ch) in doc.char_indices() {
            let pt = GridPoint::new(row, (b_idx - line_start) as u32);
            assert_eq!(cord.byte_to_point(b_idx), pt);
            assert_eq!(cord.point_to_byte(pt), b_idx);
            assert_eq!(cord.byte_to_utf16(b_idx), cur_u16);
            assert_eq!(cord.utf16_to_byte(cur_u16), b_idx);
            cur_u16 += ch.len_utf16();
            if ch == '\n' {
                row += 1;
                line_start = b_idx + 1;
            }
        }

        // Verify replace updates widest_row_chars in O(1) when widest line is deleted!
        let r73 = cord.line_byte_range(73);
        let mut edited = cord;
        edited.replace(r73.start..r73.end + 1, "");
        let new_expected_widest = edited
            .to_string()
            .lines()
            .map(|l| l.chars().count())
            .max()
            .unwrap();
        assert_eq!(edited.widest_row_chars(), new_expected_widest);
        assert!(edited.widest_row_chars() < expected_widest);
    }
}
