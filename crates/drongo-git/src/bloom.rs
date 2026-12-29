//! Git `commit-graph` Murmur3 32-bit double-hashed (`0x293ae76f`, `0x7e646e2c`) `BIDX`/`BDAT`
//! changed-path Bloom filter evaluator and builder (`bloom_may_contain_path`).

use crate::GitError;

/// First Git `commit-graph` Murmur3 32-bit Bloom seed (`bloom.c`).
pub const BLOOM_SEED1: u32 = 0x293a_e76f;
/// Second Git `commit-graph` Murmur3 32-bit Bloom seed (`bloom.c`).
pub const BLOOM_SEED2: u32 = 0x7e64_6e2c;
/// Default Git `commit-graph` double-hash count (`k = 7`).
pub const DEFAULT_BLOOM_HASHES: u32 = 7;

const MURMUR_C1: u32 = 0xcc9e_2d51;
const MURMUR_C2: u32 = 0x1b87_3593;

/// Computes Git `commit-graph` v2 unsigned-byte Murmur3 32-bit digest.
#[must_use]
pub fn murmur3_32(seed: u32, data: &[u8]) -> u32 {
    murmur3_inner(seed, data, false)
}

/// Computes Git `commit-graph` v1 signed-`char`-widened Murmur3 32-bit digest
/// (matching pre-Git-2.39 `signed char` widening on non-ASCII UTF-8 paths).
#[must_use]
pub fn murmur3_32_signed_v1(seed: u32, data: &[u8]) -> u32 {
    murmur3_inner(seed, data, true)
}

#[inline]
fn widen_byte(b: u8, signed_v1: bool) -> u32 {
    if signed_v1 {
        (b as i8) as i32 as u32
    } else {
        u32::from(b)
    }
}

fn murmur3_inner(seed: u32, data: &[u8], signed_v1: bool) -> u32 {
    let mut hash = seed;
    let blocks = data.len() / 4;
    for i in 0..blocks {
        let base = i * 4;
        let b0 = widen_byte(data[base], signed_v1);
        let b1 = widen_byte(data[base + 1], signed_v1) << 8;
        let b2 = widen_byte(data[base + 2], signed_v1) << 16;
        let b3 = widen_byte(data[base + 3], signed_v1) << 24;
        let k1 = (b0 | b1 | b2 | b3)
            .wrapping_mul(MURMUR_C1)
            .rotate_left(15)
            .wrapping_mul(MURMUR_C2);
        hash ^= k1;
        hash = hash
            .rotate_left(13)
            .wrapping_mul(5)
            .wrapping_add(0xe654_6b64);
    }

    let tail = &data[blocks * 4..];
    let mut k1 = 0u32;
    if tail.len() == 3 {
        k1 ^= widen_byte(tail[2], signed_v1) << 16;
    }
    if tail.len() >= 2 {
        k1 ^= widen_byte(tail[1], signed_v1) << 8;
    }
    if !tail.is_empty() {
        k1 ^= widen_byte(tail[0], signed_v1);
        k1 = k1
            .wrapping_mul(MURMUR_C1)
            .rotate_left(15)
            .wrapping_mul(MURMUR_C2);
        hash ^= k1;
    }

    hash ^= u32::try_from(data.len()).unwrap_or(u32::MAX);
    fmix32(hash)
}

#[inline]
const fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

/// Evaluates whether a Git `commit-graph` `BDAT` slice `filter` may contain `path`
/// using Murmur3 double-hashing (`BLOOM_SEED1`, `BLOOM_SEED2`).
///
/// Honors Git's 1-byte sentinels (`[]` and `[0xff]` = overflow/unknown `true`,
/// `[0x00]` = zero-changes `false`) and checks both v2 unsigned and v1 signed byte
/// widening for non-ASCII paths so zero false negatives occur across v1 and v2 graphs.
#[must_use]
pub fn bloom_may_contain_path(filter: &[u8], num_hashes: u32, path: &str) -> bool {
    if filter.is_empty() || (filter.len() == 1 && filter[0] == 0xFF) {
        return true;
    }
    if filter.len() == 1 && filter[0] == 0x00 {
        return false;
    }
    let clean = normalize_git_path(path);
    if clean.is_empty() {
        return true;
    }
    let k = if num_hashes == 0 {
        DEFAULT_BLOOM_HASHES
    } else {
        num_hashes
    };
    for prefix in path_prefixes(&clean) {
        let bytes = prefix.as_bytes();
        let v2_hit = filter_contains_key(filter, k, bytes, false);
        if !v2_hit && (prefix.is_ascii() || !filter_contains_key(filter, k, bytes, true)) {
            return false;
        }
    }
    true
}

fn filter_contains_key(filter: &[u8], num_hashes: u32, key: &[u8], signed_v1: bool) -> bool {
    let bit_len = u32::try_from(filter.len().saturating_mul(8)).unwrap_or(u32::MAX);
    if bit_len == 0 {
        return true;
    }
    let h1 = murmur3_inner(BLOOM_SEED1, key, signed_v1);
    let h2 = murmur3_inner(BLOOM_SEED2, key, signed_v1);
    for i in 0..num_hashes {
        let pos = h1.wrapping_add(i.wrapping_mul(h2)) % bit_len;
        let byte_idx = (pos / 8) as usize;
        let mask = 1u8 << (pos % 8);
        if (filter[byte_idx] & mask) == 0 {
            return false;
        }
    }
    true
}

fn insert_key_v2(filter: &mut [u8], num_hashes: u32, key: &[u8]) {
    let bit_len = u32::try_from(filter.len().saturating_mul(8)).unwrap_or(u32::MAX);
    if bit_len == 0 {
        return;
    }
    let h1 = murmur3_32(BLOOM_SEED1, key);
    let h2 = murmur3_32(BLOOM_SEED2, key);
    for i in 0..num_hashes {
        let pos = h1.wrapping_add(i.wrapping_mul(h2)) % bit_len;
        filter[(pos / 8) as usize] |= 1u8 << (pos % 8);
    }
}

fn normalize_git_path(path: &str) -> String {
    let slash = path.replace('\\', "/");
    let trimmed = slash.trim_matches('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if !seg.is_empty() && seg != "." {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn path_prefixes(clean_path: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for (idx, ch) in clean_path.char_indices() {
        if ch == '/' {
            out.push(&clean_path[..idx]);
        }
    }
    out.push(clean_path);
    out
}

/// Parsed Git `commit-graph` `BIDX` + `BDAT` changed-path Bloom table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitGraphBloom {
    pub hash_version: u32,
    pub num_hashes: u32,
    pub bits_per_entry: u32,
    bidx: Vec<u32>,
    bdat_payload: Vec<u8>,
}

impl CommitGraphBloom {
    /// Builds a `BIDX`/`BDAT` v2 Bloom filter table over per-commit `changed_paths`.
    #[must_use]
    pub fn build_for_commits(
        changed_paths: &[Vec<String>],
        bits_per_entry: u32,
        num_hashes: u32,
    ) -> Self {
        let k = num_hashes.max(1);
        let bpe = bits_per_entry.max(8);
        let mut bidx = Vec::with_capacity(changed_paths.len());
        let mut bdat_payload = Vec::new();

        for paths in changed_paths {
            let filter = encode_single_commit_filter(paths, bpe, k);
            bdat_payload.extend_from_slice(&filter);
            let cum = u32::try_from(bdat_payload.len()).unwrap_or(u32::MAX);
            bidx.push(cum);
        }

        Self {
            hash_version: 2,
            num_hashes: k,
            bits_per_entry: bpe,
            bidx,
            bdat_payload,
        }
    }

    /// Parses raw `BIDX` and `BDAT` chunks from a Git `commit-graph` file.
    pub fn from_chunks(bidx_raw: &[u8], bdat_raw: &[u8]) -> Result<Self, GitError> {
        if !bidx_raw.len().is_multiple_of(4) {
            return Err(GitError::CorruptIndex(
                "BIDX chunk length is not a multiple of 4".to_string(),
            ));
        }
        if bdat_raw.len() < 12 {
            return Err(GitError::CorruptIndex(
                "BDAT chunk shorter than 12-byte header".to_string(),
            ));
        }
        let hash_version = u32::from_be_bytes([bdat_raw[0], bdat_raw[1], bdat_raw[2], bdat_raw[3]]);
        let num_hashes = u32::from_be_bytes([bdat_raw[4], bdat_raw[5], bdat_raw[6], bdat_raw[7]]);
        let bits_per_entry =
            u32::from_be_bytes([bdat_raw[8], bdat_raw[9], bdat_raw[10], bdat_raw[11]]);
        let payload = &bdat_raw[12..];

        let mut bidx = Vec::with_capacity(bidx_raw.len() / 4);
        let mut prev = 0u32;
        for chunk in bidx_raw.as_chunks::<4>().0 {
            let off = u32::from_be_bytes(*chunk);
            if off < prev || (off as usize) > payload.len() {
                return Err(GitError::CorruptIndex(
                    "non-monotonic or out-of-bounds BIDX offset".to_string(),
                ));
            }
            prev = off;
            bidx.push(off);
        }

        Ok(Self {
            hash_version,
            num_hashes,
            bits_per_entry,
            bidx,
            bdat_payload: payload.to_vec(),
        })
    }

    /// Serializes this Bloom table into `(bidx_chunk, bdat_chunk)` bytes.
    #[must_use]
    pub fn to_chunks(&self) -> (Vec<u8>, Vec<u8>) {
        let mut bidx_raw = Vec::with_capacity(self.bidx.len() * 4);
        for &off in &self.bidx {
            bidx_raw.extend_from_slice(&off.to_be_bytes());
        }
        let mut bdat_raw = Vec::with_capacity(12 + self.bdat_payload.len());
        bdat_raw.extend_from_slice(&self.hash_version.to_be_bytes());
        bdat_raw.extend_from_slice(&self.num_hashes.to_be_bytes());
        bdat_raw.extend_from_slice(&self.bits_per_entry.to_be_bytes());
        bdat_raw.extend_from_slice(&self.bdat_payload);
        (bidx_raw, bdat_raw)
    }

    /// Evaluates whether commit `commit_row` may have touched `path`.
    #[must_use]
    pub fn commit_may_contain_path(&self, commit_row: u32, path: &str) -> bool {
        let idx = commit_row as usize;
        let Some(&end_u32) = self.bidx.get(idx) else {
            return true;
        };
        let start_u32 = if idx == 0 { 0 } else { self.bidx[idx - 1] };
        let Some(slice) = self.bdat_payload.get(start_u32 as usize..end_u32 as usize) else {
            return true;
        };
        bloom_may_contain_path(slice, self.num_hashes, path)
    }
}

fn encode_single_commit_filter(paths: &[String], bits_per_entry: u32, num_hashes: u32) -> Vec<u8> {
    if paths.is_empty() {
        return vec![0x00];
    }
    if paths.len() > 512 {
        return vec![0xFF];
    }
    let mut keys = Vec::new();
    for raw in paths {
        let clean = normalize_git_path(raw);
        for p in path_prefixes(&clean) {
            if !p.is_empty() && !keys.iter().any(|existing: &String| existing == p) {
                keys.push(p.to_string());
            }
        }
    }
    if keys.is_empty() {
        return vec![0x00];
    }
    let total_bits = (keys.len() as u32).saturating_mul(bits_per_entry).max(8);
    let byte_len = total_bits.div_ceil(8).max(2) as usize;
    let mut filter = vec![0u8; byte_len];
    for key in &keys {
        insert_key_v2(&mut filter, num_hashes, key.as_bytes());
    }
    filter
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn murmur3_and_bidx_bdat_bloom_filter_have_zero_false_negatives() {
        assert_ne!(murmur3_32(BLOOM_SEED1, b"crates/drongo-git/src/lib.rs"), 0);
        assert_ne!(
            murmur3_32(BLOOM_SEED1, "café/résumé.rs".as_bytes()),
            murmur3_32_signed_v1(BLOOM_SEED1, "café/résumé.rs".as_bytes())
        );

        let commits = vec![
            vec![],
            vec![
                "crates/drongo-git/src/bloom.rs".to_string(),
                "docs/SPECIFICATION.md".to_string(),
            ],
            vec!["crates/mia-ui/src/layout.rs".to_string()],
        ];
        let table = CommitGraphBloom::build_for_commits(&commits, 10, DEFAULT_BLOOM_HASHES);
        let (bidx, bdat) = table.to_chunks();
        let parsed = CommitGraphBloom::from_chunks(&bidx, &bdat).unwrap();

        // Row 0 is empty `[0x00]` sentinel -> false.
        assert!(!parsed.commit_may_contain_path(0, "crates/drongo-git/src/bloom.rs"));
        // Row 1 contains bloom.rs, its parent directories, and docs/SPECIFICATION.md!
        assert!(parsed.commit_may_contain_path(1, "crates/drongo-git/src/bloom.rs"));
        assert!(parsed.commit_may_contain_path(1, "crates/drongo-git"));
        assert!(parsed.commit_may_contain_path(1, "docs/SPECIFICATION.md"));
        assert!(!parsed.commit_may_contain_path(1, "unrelated/missing/file.txt"));
        // Row 2 contains mia-ui/src/layout.rs, not drongo-git.
        assert!(parsed.commit_may_contain_path(2, "crates/mia-ui/src/layout.rs"));
        assert!(!parsed.commit_may_contain_path(2, "docs/SPECIFICATION.md"));
    }
}
