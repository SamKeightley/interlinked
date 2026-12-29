//! Bounded zero-dependency LZ77 sliding-window compressor and bomb-guarded decompressor.

use crate::CasError;

const WINDOW_BITS: usize = 12;
const WINDOW_SIZE: usize = 1 << WINDOW_BITS; // 4096 bytes
const WINDOW_MASK: usize = WINDOW_SIZE - 1;

const HASH_BITS: usize = 12;
const HASH_SIZE: usize = 1 << HASH_BITS;
const MAX_CHAIN_STEPS: usize = 32;

const MIN_MATCH: usize = 4;
const MAX_MATCH: usize = 131; // tag 0x80..=0xFF encodes len = (tag & 0x7F) + 4 (4..=131)
const MAX_LITERAL_RUN: usize = 128; // tag 0x00..=0x7F encodes len = tag + 1 (1..=128)
const EMPTY_SLOT: usize = usize::MAX;
const MAX_PREALLOC: usize = 64 * 1024;

#[inline]
fn hash4(data: &[u8], pos: usize) -> usize {
    let word = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    (word.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

#[inline]
fn insert_position(data: &[u8], pos: usize, head: &mut [usize], prev: &mut [usize]) {
    if pos + MIN_MATCH <= data.len() {
        let h = hash4(data, pos);
        prev[pos & WINDOW_MASK] = head[h];
        head[h] = pos;
    }
}

#[inline]
fn flush_literal_span(data: &[u8], start: usize, end: usize, out: &mut Vec<u8>) {
    let mut cur = start;
    while cur < end {
        let chunk = (end - cur).min(MAX_LITERAL_RUN);
        out.push((chunk - 1) as u8);
        out.extend_from_slice(&data[cur..cur + chunk]);
        cur += chunk;
    }
}

#[inline]
fn measure_match_len(data: &[u8], cand: usize, pos: usize, max_len: usize) -> usize {
    if data[cand..cand + MIN_MATCH] != data[pos..pos + MIN_MATCH] {
        return 0;
    }
    let mut mlen = MIN_MATCH;
    while mlen < max_len && data[cand + mlen] == data[pos + mlen] {
        mlen += 1;
    }
    mlen
}

fn find_best_match(
    data: &[u8],
    pos: usize,
    head: &[usize],
    prev: &[usize],
) -> Option<(usize, usize)> {
    if pos + MIN_MATCH > data.len() {
        return None;
    }
    let max_len = (data.len() - pos).min(MAX_MATCH);
    let mut cand = head[hash4(data, pos)];
    let mut best_len = 0usize;
    let mut best_offset = 0usize;
    let mut steps = 0usize;

    while cand != EMPTY_SLOT && cand < pos && pos - cand <= WINDOW_SIZE && steps < MAX_CHAIN_STEPS {
        let mlen = measure_match_len(data, cand, pos, max_len);
        if mlen > best_len {
            best_len = mlen;
            best_offset = pos - cand;
            if best_len == max_len {
                break;
            }
        }
        let next = prev[cand & WINDOW_MASK];
        if next >= cand {
            break;
        }
        cand = next;
        steps += 1;
    }

    (best_len >= MIN_MATCH).then_some((best_len, best_offset))
}

/// Compresses `data` deterministically using a bounded 4 KiB sliding-window LZ77 encoder.
#[must_use]
pub fn lz77_compress(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(data.len() + data.len().div_ceil(MAX_LITERAL_RUN));
    if data.len() < MIN_MATCH {
        flush_literal_span(data, 0, data.len(), &mut out);
        return out;
    }

    let mut head = vec![EMPTY_SLOT; HASH_SIZE];
    let mut prev = vec![EMPTY_SLOT; WINDOW_SIZE];
    let mut pos = 0usize;
    let mut lit_start = 0usize;

    while pos < data.len() {
        if let Some((match_len, match_offset)) = find_best_match(data, pos, &head, &prev) {
            if lit_start < pos {
                flush_literal_span(data, lit_start, pos, &mut out);
            }
            out.push(0x80 | ((match_len - MIN_MATCH) as u8));
            let encoded_off = ((match_offset - 1) as u16).to_le_bytes();
            out.extend_from_slice(&encoded_off);

            let next_pos = pos + match_len;
            for p in pos..next_pos {
                insert_position(data, p, &mut head, &mut prev);
            }
            pos = next_pos;
            lit_start = pos;
        } else {
            insert_position(data, pos, &mut head, &mut prev);
            pos += 1;
        }
    }

    if lit_start < data.len() {
        flush_literal_span(data, lit_start, data.len(), &mut out);
    }
    out
}

#[inline]
fn ensure_capacity_within_limit(
    cur_len: usize,
    add_len: usize,
    max_out: usize,
) -> Result<(), CasError> {
    let next_len = cur_len
        .checked_add(add_len)
        .ok_or(CasError::DecompressionLimitExceeded {
            decoded: usize::MAX,
            max_out,
        })?;
    if next_len > max_out {
        return Err(CasError::DecompressionLimitExceeded {
            decoded: next_len,
            max_out,
        });
    }
    Ok(())
}

fn copy_backref(
    out: &mut Vec<u8>,
    offset: usize,
    len: usize,
    max_out: usize,
) -> Result<(), CasError> {
    if offset == 0 || offset > WINDOW_SIZE || offset > out.len() {
        return Err(CasError::InvalidCompressedStream(
            "LZ77 back-reference offset out of bounds",
        ));
    }
    ensure_capacity_within_limit(out.len(), len, max_out)?;
    let start = out.len() - offset;
    for i in 0..len {
        let byte = out[start + i];
        out.push(byte);
    }
    Ok(())
}

/// Decompresses an [`lz77_compress`] stream while strictly enforcing `max_out` against
/// decompression bombs before allocating or emitting bytes.
pub fn lz77_decompress(data: &[u8], max_out: usize) -> Result<Vec<u8>, CasError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }

    let initial_cap = data.len().saturating_mul(2).min(max_out).min(MAX_PREALLOC);
    let mut out = Vec::with_capacity(initial_cap);
    let mut pos = 0usize;

    while pos < data.len() {
        let tag = data[pos];
        pos += 1;

        if (tag & 0x80) == 0 {
            let len = usize::from(tag) + 1;
            let end = pos
                .checked_add(len)
                .ok_or(CasError::InvalidCompressedStream(
                    "truncated LZ77 literal run",
                ))?;
            let slice = data.get(pos..end).ok_or(CasError::InvalidCompressedStream(
                "truncated LZ77 literal run",
            ))?;
            ensure_capacity_within_limit(out.len(), len, max_out)?;
            out.extend_from_slice(slice);
            pos = end;
        } else {
            let len = usize::from(tag & 0x7F) + MIN_MATCH;
            let end = pos.checked_add(2).ok_or(CasError::InvalidCompressedStream(
                "truncated LZ77 match offset",
            ))?;
            let off_bytes = data.get(pos..end).ok_or(CasError::InvalidCompressedStream(
                "truncated LZ77 match offset",
            ))?;
            pos = end;
            let offset = usize::from(u16::from_le_bytes([off_bytes[0], off_bytes[1]])) + 1;
            copy_backref(&mut out, offset, len, max_out)?;
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_empty_short_repetitive_and_random_window() {
        assert!(lz77_compress(&[]).is_empty());
        assert_eq!(lz77_decompress(&[], 0).unwrap(), Vec::<u8>::new());

        for len in 1..=16usize {
            let sample: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let c = lz77_compress(&sample);
            assert_eq!(lz77_decompress(&c, len).unwrap(), sample);
        }

        let mut source_text = Vec::new();
        for i in 0u32..250 {
            source_text.extend_from_slice(
                b"pub fn drongo_symbol_node(ctx: &Context) -> Result<u64, Error> // ",
            );
            source_text.extend_from_slice(&i.to_le_bytes());
        }
        let compressed = lz77_compress(&source_text);
        assert!(compressed.len() < source_text.len() / 3);
        assert_eq!(
            lz77_decompress(&compressed, source_text.len()).unwrap(),
            source_text
        );

        // High-repetition RLE overlap (offset == 1) works cleanly within caller's max_out.
        let zeroes = vec![0xAB; 32_768];
        let c_zeroes = lz77_compress(&zeroes);
        assert!(c_zeroes.len() < 800);
        assert_eq!(lz77_decompress(&c_zeroes, zeroes.len()).unwrap(), zeroes);
    }

    #[test]
    fn decompression_bomb_guard_and_malformed_stream_rejection() {
        let bomb_payload = vec![b'Z'; 65_536];
        let compressed_bomb = lz77_compress(&bomb_payload);
        assert!(compressed_bomb.len() < 1600);

        let err = lz77_decompress(&compressed_bomb, 4096).unwrap_err();
        assert!(matches!(
            err,
            CasError::DecompressionLimitExceeded { max_out: 4096, .. }
        ));

        // Truncated literal run.
        assert!(lz77_decompress(&[0x04, 1, 2], 64).is_err());
        // Truncated back-reference offset.
        assert!(lz77_decompress(&[0x00, b'a', 0x80, 0x00], 64).is_err());
        // Out-of-range offset exceeding already-decoded output.
        assert!(lz77_decompress(&[0x00, b'a', 0x80, 0x02, 0x00], 64).is_err());
    }
}
