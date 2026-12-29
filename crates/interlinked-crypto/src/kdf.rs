//! Key derivation and safe secret zeroization:
//! - Safe `write_volatile`-free [`zeroize_slice`] using `std::hint::black_box` & compiler fence
//! - RFC 5869 [`hkdf_sha256`]
//! - Pure-Rust memory-hard [`argon2id_derive`] 1 KiB block mixer (`Argon2id` data-independent +
//!   data-dependent slice schedule)

use std::sync::atomic::{Ordering, compiler_fence};

use crate::CryptoError;
use crate::hashes::{blake3_hash, blake3_keyed, hmac_sha256};

const ARGON2_MIN_SALT_BYTES: usize = 8;
const ARGON2_MIN_KIB: u32 = 8;
const ARGON2_MAX_KIB: u32 = 4_194_304;
const ARGON2_MAX_ITERATIONS: u32 = 1_024;
const ARGON2_SYNC_POINTS: usize = 4;
const BLOCK_QWORDS: usize = 128; // 128 * 8 B = 1,024 B (1 KiB)

/// Wipes `buf` in place using `std::hint::black_box` writes and a `SeqCst` compiler fence
/// without requiring `unsafe` `write_volatile`.
pub fn zeroize_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = std::hint::black_box(0u8);
    }
    std::hint::black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_u64_block(block: &mut [u64; BLOCK_QWORDS]) {
    for word in block.iter_mut() {
        *word = std::hint::black_box(0u64);
    }
    std::hint::black_box(block);
    compiler_fence(Ordering::SeqCst);
}

/// Derives key material of arbitrary length into `out` via RFC 5869 `HKDF-SHA256`.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let default_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() {
        &default_salt[..]
    } else {
        salt
    };
    let mut prk = hmac_sha256(effective_salt, ikm);

    let mut prev_t = [0u8; 32];
    let mut prev_len = 0usize;
    let mut written = 0usize;
    let mut block_idx = 1u32;

    while written < out.len() {
        let mut msg = Vec::with_capacity(prev_len + info.len() + 4);
        msg.extend_from_slice(&prev_t[..prev_len]);
        msg.extend_from_slice(info);
        if block_idx <= 255 {
            msg.push(block_idx as u8);
        } else {
            msg.extend_from_slice(&block_idx.to_be_bytes());
        }

        prev_t = hmac_sha256(&prk, &msg);
        prev_len = 32;
        zeroize_slice(&mut msg);

        let take = (out.len() - written).min(32);
        out[written..written + take].copy_from_slice(&prev_t[..take]);
        written += take;
        block_idx = block_idx.saturating_add(1);
    }

    zeroize_slice(&mut prk);
    zeroize_slice(&mut prev_t);
}

fn validate_argon2_params(
    salt: &[u8],
    m_kib: u32,
    iterations: u32,
) -> Result<(usize, usize), CryptoError> {
    if salt.len() < ARGON2_MIN_SALT_BYTES {
        return Err(CryptoError::InvalidKdfParams(
            "Argon2id salt must be at least 8 bytes",
        ));
    }
    if !(ARGON2_MIN_KIB..=ARGON2_MAX_KIB).contains(&m_kib) {
        return Err(CryptoError::InvalidKdfParams(
            "Argon2id m_kib must be within 8..=4194304",
        ));
    }
    if iterations == 0 || iterations > ARGON2_MAX_ITERATIONS {
        return Err(CryptoError::InvalidKdfParams(
            "Argon2id iterations must be within 1..=1024",
        ));
    }
    let seg_len = ((m_kib as usize) / ARGON2_SYNC_POINTS).max(2);
    let block_count = seg_len * ARGON2_SYNC_POINTS;
    Ok((block_count, seg_len))
}

#[inline]
fn f_blamka(x: u64, y: u64) -> u64 {
    let x_lo = x & 0xffff_ffff;
    let y_lo = y & 0xffff_ffff;
    x.wrapping_add(y)
        .wrapping_add((x_lo.wrapping_mul(y_lo)) << 1)
}

#[inline]
fn gb_quarter(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn blamka_round_16(v: &mut [u64; 16]) {
    gb_quarter(v, 0, 4, 8, 12);
    gb_quarter(v, 1, 5, 9, 13);
    gb_quarter(v, 2, 6, 10, 14);
    gb_quarter(v, 3, 7, 11, 15);
    gb_quarter(v, 0, 5, 10, 15);
    gb_quarter(v, 1, 6, 11, 12);
    gb_quarter(v, 2, 7, 8, 13);
    gb_quarter(v, 3, 4, 9, 14);
}

fn permute_argon2_block(r: &mut [u64; BLOCK_QWORDS]) {
    // Row-wise BlaMka rounds (8 rows of 16 u64 words)
    for row in 0..8 {
        let base = row * 16;
        let mut v = [0u64; 16];
        v.copy_from_slice(&r[base..base + 16]);
        blamka_round_16(&mut v);
        r[base..base + 16].copy_from_slice(&v);
    }

    // Column-wise BlaMka rounds (8 pairs of 64-bit columns across the 8 rows)
    for col in 0..8 {
        let mut v = [0u64; 16];
        for row in 0..8 {
            let idx = row * 16 + col * 2;
            v[row * 2] = r[idx];
            v[row * 2 + 1] = r[idx + 1];
        }
        blamka_round_16(&mut v);
        for row in 0..8 {
            let idx = row * 16 + col * 2;
            r[idx] = v[row * 2];
            r[idx + 1] = v[row * 2 + 1];
        }
    }
}

fn compress_g(
    x: &[u64; BLOCK_QWORDS],
    y: &[u64; BLOCK_QWORDS],
    dst: &mut [u64; BLOCK_QWORDS],
    xor_existing: bool,
) {
    let mut r = [0u64; BLOCK_QWORDS];
    for i in 0..BLOCK_QWORDS {
        r[i] = x[i] ^ y[i];
    }
    let mut z = r;
    permute_argon2_block(&mut z);

    if xor_existing {
        for i in 0..BLOCK_QWORDS {
            dst[i] ^= z[i] ^ r[i];
        }
    } else {
        for i in 0..BLOCK_QWORDS {
            dst[i] = z[i] ^ r[i];
        }
    }
}

fn expand_1kib_block(seed_key: &[u8; 32], block_index: u32) -> [u64; BLOCK_QWORDS] {
    let mut out = [0u64; BLOCK_QWORDS];
    for sub in 0..32u32 {
        let mut label = [0u8; 16];
        label[..8].copy_from_slice(b"IL-ARG2B");
        label[8..12].copy_from_slice(&block_index.to_le_bytes());
        label[12..16].copy_from_slice(&sub.to_le_bytes());
        let digest = blake3_keyed(seed_key, &label);
        for (k, chunk) in digest.as_chunks::<8>().0.iter().enumerate() {
            out[(sub as usize) * 4 + k] = u64::from_le_bytes(*chunk);
        }
    }
    out
}

fn compute_h0(password: &[u8], salt: &[u8], m_kib: u32, iterations: u32) -> [u8; 32] {
    let mut transcript = Vec::with_capacity(32 + password.len() + salt.len());
    transcript.extend_from_slice(b"interlinked.argon2id.h0.v1");
    transcript.extend_from_slice(&m_kib.to_le_bytes());
    transcript.extend_from_slice(&iterations.to_le_bytes());
    transcript.extend_from_slice(&(password.len() as u64).to_le_bytes());
    transcript.extend_from_slice(password);
    transcript.extend_from_slice(&(salt.len() as u64).to_le_bytes());
    transcript.extend_from_slice(salt);
    let h0 = blake3_hash(&transcript);
    zeroize_slice(&mut transcript);
    h0
}

fn generate_data_independent_addresses(
    h0: &[u8; 32],
    pass: u32,
    slice: usize,
    counter: u64,
) -> [u64; BLOCK_QWORDS] {
    let zero_block = [0u64; BLOCK_QWORDS];
    let mut input = [0u64; BLOCK_QWORDS];
    input[0] = u64::from(pass);
    input[1] = slice as u64;
    input[2] = counter;
    for (dst, chunk) in input[3..7].iter_mut().zip(h0.as_chunks::<8>().0) {
        *dst = u64::from_le_bytes(*chunk);
    }
    let mut mid = [0u64; BLOCK_QWORDS];
    let mut addr = [0u64; BLOCK_QWORDS];
    compress_g(&zero_block, &input, &mut mid, false);
    compress_g(&zero_block, &mid, &mut addr, false);
    addr
}

fn map_reference_index(j1: u32, pass: u32, slice: usize, offset: usize, seg_len: usize) -> usize {
    let block_count = seg_len * ARGON2_SYNC_POINTS;
    let ref_area_size = if pass == 0 {
        let completed = slice * seg_len + offset;
        completed.saturating_sub(1).max(1)
    } else {
        (block_count - seg_len + offset).saturating_sub(1).max(1)
    };

    // RFC 9106 §3.4.2 non-uniform quadratic mapping favoring recently written blocks
    let x = (u64::from(j1).wrapping_mul(u64::from(j1))) >> 32;
    let y = ((ref_area_size as u64).wrapping_mul(x)) >> 32;
    let rel_pos = (ref_area_size - 1).saturating_sub(y as usize);

    let start_pos = if pass == 0 {
        0
    } else {
        ((slice + 1) % ARGON2_SYNC_POINTS) * seg_len
    };
    (start_pos + rel_pos) % block_count
}

fn fill_argon2id_slice(
    blocks: &mut [[u64; BLOCK_QWORDS]],
    h0: &[u8; 32],
    pass: u32,
    slice: usize,
    seg_len: usize,
) {
    let block_count = blocks.len();
    // Argon2id hybrid rule: pass 0, slices 0..2 use data-independent indexing (Argon2i);
    // slices 2..4 and all subsequent passes use data-dependent indexing (Argon2d).
    let data_independent = pass == 0 && slice < 2;
    let mut addr_block = [0u64; BLOCK_QWORDS];
    let mut addr_counter = 1u64;

    let start_offset = if pass == 0 && slice == 0 { 2 } else { 0 };
    for offset in start_offset..seg_len {
        if data_independent && (offset == start_offset || offset.is_multiple_of(BLOCK_QWORDS)) {
            addr_block = generate_data_independent_addresses(h0, pass, slice, addr_counter);
            addr_counter += 1;
        }

        let curr_idx = slice * seg_len + offset;
        let prev_idx = if curr_idx == 0 {
            block_count - 1
        } else {
            curr_idx - 1
        };
        let pseudo_rand = if data_independent {
            addr_block[offset % BLOCK_QWORDS]
        } else {
            blocks[prev_idx][0]
        };

        let ref_idx = map_reference_index(pseudo_rand as u32, pass, slice, offset, seg_len);
        let prev_block = blocks[prev_idx];
        let ref_block = blocks[ref_idx];
        compress_g(&prev_block, &ref_block, &mut blocks[curr_idx], pass > 0);
    }
}

/// Pure-Rust memory-hard `Argon2id` key derivation producing a 32-byte key from `password` and
/// `salt` over `m_kib` 1 KiB memory blocks and `iterations` passes.
pub fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    m_kib: u32,
    iterations: u32,
) -> Result<[u8; 32], CryptoError> {
    let (block_count, seg_len) = validate_argon2_params(salt, m_kib, iterations)?;
    let mut h0 = compute_h0(password, salt, m_kib, iterations);

    let mut blocks = vec![[0u64; BLOCK_QWORDS]; block_count];
    blocks[0] = expand_1kib_block(&h0, 0);
    blocks[1] = expand_1kib_block(&h0, 1);

    for pass in 0..iterations {
        for slice in 0..ARGON2_SYNC_POINTS {
            fill_argon2id_slice(&mut blocks, &h0, pass, slice, seg_len);
        }
    }

    // Finalize: XOR-fold lane blocks into final 1 KiB block and extract 256-bit key
    let mut final_block = blocks[block_count - 1];
    for blk in blocks.iter().take(block_count - 1) {
        for (dst, &w) in final_block.iter_mut().zip(blk.iter()) {
            *dst ^= w;
        }
    }
    let mut final_bytes = [0u8; BLOCK_QWORDS * 8];
    for (chunk, &w) in final_bytes
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(final_block.iter())
    {
        *chunk = w.to_le_bytes();
    }
    let derived = blake3_keyed(&h0, &final_bytes);

    zeroize_slice(&mut h0);
    zeroize_slice(&mut final_bytes);
    zeroize_u64_block(&mut final_block);
    for blk in &mut blocks {
        zeroize_u64_block(blk);
    }
    Ok(derived)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc5869_hkdf_sha256_test_case_1_and_3() {
        // RFC 5869 Appendix A.1
        let ikm = [0x0bu8; 22];
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let mut okm = [0u8; 42];
        hkdf_sha256(&salt, &ikm, &info, &mut okm);
        assert_eq!(
            okm.as_slice(),
            decode_hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )
            .as_slice()
        );

        // RFC 5869 Appendix A.3 (zero-length salt & zero-length info)
        let mut okm3 = [0u8; 42];
        hkdf_sha256(&[], &ikm, &[], &mut okm3);
        assert_eq!(
            okm3.as_slice(),
            decode_hex(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
                 9d201395faa4b61a96c8"
            )
            .as_slice()
        );
    }

    #[test]
    fn argon2id_validates_params_and_mixes_memory_deterministically() {
        assert!(argon2id_derive(b"pw", b"short", 64, 2).is_err());
        assert!(argon2id_derive(b"pw", b"valid-salt-16b!!", 4, 2).is_err());
        assert!(argon2id_derive(b"pw", b"valid-salt-16b!!", 64, 0).is_err());

        let salt = b"interlinked-salt-01";
        let k1 = argon2id_derive(b"correct horse battery staple", salt, 64, 3).unwrap();
        let k1_again = argon2id_derive(b"correct horse battery staple", salt, 64, 3).unwrap();
        let k_diff_pw = argon2id_derive(b"correct horse battery staplE", salt, 64, 3).unwrap();
        let k_diff_mem = argon2id_derive(b"correct horse battery staple", salt, 128, 3).unwrap();
        let k_diff_iter = argon2id_derive(b"correct horse battery staple", salt, 64, 4).unwrap();

        assert_eq!(k1, k1_again);
        assert_ne!(k1, k_diff_pw);
        assert_ne!(k1, k_diff_mem);
        assert_ne!(k1, k_diff_iter);
    }

    #[test]
    fn zeroize_slice_clears_buffer() {
        let mut secret = [0xfe; 64];
        zeroize_slice(&mut secret);
        assert_eq!(secret, [0u8; 64]);
    }
}
