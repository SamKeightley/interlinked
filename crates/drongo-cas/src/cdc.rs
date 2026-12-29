//! Two-stage normalized Gear-table FastCDC content-defined chunking (`4 KB..64 KB`).

/// Minimum chunk size (`4 KiB` cut-point suppression window).
pub const MIN_CHUNK: usize = 4 * 1024;

/// Target average chunk size (`16 KiB` normalization inflection point).
pub const AVG_CHUNK: usize = 16 * 1024;

/// Hard maximum chunk size (`64 KiB`).
pub const MAX_CHUNK: usize = 64 * 1024;

/// Stricter 15-bit mask applied below [`AVG_CHUNK`] to suppress small-chunk skew.
pub const MASK_S: u64 = 0x0000_7fff_0000_0000;

/// Looser 13-bit mask applied at or above [`AVG_CHUNK`] to curb oversized long-tail chunks.
pub const MASK_L: u64 = 0x0000_1fff_0000_0000;

const fn splitmix64_gear(byte: u8) -> u64 {
    let mut z = ((byte as u64) ^ 0x9e37_79b9_7f4a_7c15).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

const fn build_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        table[i] = splitmix64_gear(i as u8);
        i += 1;
    }
    table
}

/// Compile-time 256-entry 64-bit Gear rolling-hash lookup table.
pub const GEAR_TABLE: [u64; 256] = build_gear_table();

#[inline]
fn find_cut_point(window: &[u8]) -> usize {
    let len = window.len();
    if len <= MIN_CHUNK {
        return len;
    }

    let norm_end = len.min(AVG_CHUNK);
    let mut fp: u64 = 0;

    for (idx, &byte) in window[MIN_CHUNK..norm_end].iter().enumerate() {
        fp = (fp << 1).wrapping_add(GEAR_TABLE[usize::from(byte)]);
        if (fp & MASK_S) == 0 {
            return MIN_CHUNK + idx + 1;
        }
    }

    for (idx, &byte) in window[norm_end..len].iter().enumerate() {
        fp = (fp << 1).wrapping_add(GEAR_TABLE[usize::from(byte)]);
        if (fp & MASK_L) == 0 {
            return norm_end + idx + 1;
        }
    }

    len
}

/// Splits `data` into content-defined chunks using two-stage normalized Gear-table FastCDC.
///
/// Satisfies byte-exact concatenation identity (`fastcdc_chunks(data).concat() == data`)
/// and bounds every non-final chunk within `MIN_CHUNK..=MAX_CHUNK`.
#[must_use]
pub fn fastcdc_chunks(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }

    let mut chunks = Vec::with_capacity(data.len() / AVG_CHUNK + 2);
    let mut start = 0usize;
    while start < data.len() {
        let end_cap = (start + MAX_CHUNK).min(data.len());
        let cut_offset = find_cut_point(&data[start..end_cap]);
        chunks.push(&data[start..start + cut_offset]);
        start += cut_offset;
    }
    chunks
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::ObjectId;

    fn deterministic_bytes(len: usize, mut seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            out.push((seed >> 56) as u8);
        }
        out
    }

    #[test]
    fn concatenation_identity_and_chunk_bounds() {
        assert!(fastcdc_chunks(&[]).is_empty());

        for size in [
            1,
            MIN_CHUNK - 1,
            MIN_CHUNK,
            MIN_CHUNK + 1,
            MAX_CHUNK,
            300_000,
        ] {
            let payload = deterministic_bytes(size, 0x1234_5678);
            let chunks = fastcdc_chunks(&payload);
            assert_eq!(chunks.concat(), payload);
            for (idx, chunk) in chunks.iter().enumerate() {
                assert!(chunk.len() <= MAX_CHUNK);
                if idx + 1 < chunks.len() {
                    assert!(chunk.len() >= MIN_CHUNK);
                }
            }
        }
    }

    #[test]
    fn localized_4kb_mutation_preserves_over_90_percent_of_chunks() {
        // 1 MiB buffer (~64 chunks): mutating a localized 4 KiB region affects at most 1-2 chunks.
        let original = deterministic_bytes(1024 * 1024, 0xDEAD_BEEF_CAFE_BABE);
        let orig_chunks = fastcdc_chunks(&original);
        assert!(orig_chunks.len() >= 25);
        let orig_ids: BTreeSet<ObjectId> = orig_chunks
            .iter()
            .map(|c| ObjectId::from_bytes(c))
            .collect();

        // In-place 4 KiB mutation near the middle.
        let mut mutated = original.clone();
        let mut_start = 512 * 1024;
        for b in &mut mutated[mut_start..mut_start + 4096] {
            *b ^= 0xA5;
        }
        let mut_chunks = fastcdc_chunks(&mutated);
        assert_eq!(mut_chunks.concat(), mutated);

        let preserved = mut_chunks
            .iter()
            .filter(|c| orig_ids.contains(&ObjectId::from_bytes(c)))
            .count();
        let stability = (preserved as f64) / (orig_chunks.len() as f64);
        assert!(
            stability > 0.90,
            "expected >90% chunk stability after 4KB mutation, got {:.2}% ({preserved}/{})",
            stability * 100.0,
            orig_chunks.len()
        );

        // Localized 4 KiB insertion (byte-shift resynchronization check).
        let mut shifted = Vec::with_capacity(original.len() + 4096);
        shifted.extend_from_slice(&original[..mut_start]);
        shifted.extend_from_slice(&deterministic_bytes(4096, 0x9999));
        shifted.extend_from_slice(&original[mut_start..]);
        let shifted_chunks = fastcdc_chunks(&shifted);
        assert_eq!(shifted_chunks.concat(), shifted);
        let shifted_preserved = shifted_chunks
            .iter()
            .filter(|c| orig_ids.contains(&ObjectId::from_bytes(c)))
            .count();
        let shifted_stability = (shifted_preserved as f64) / (orig_chunks.len() as f64);
        assert!(
            shifted_stability > 0.90,
            "expected >90% shift stability, got {:.2}%",
            shifted_stability * 100.0
        );
    }
}
