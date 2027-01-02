//! Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD and constant-time comparison.

use crate::CryptoError;
use crate::kdf::zeroize_slice;

const CHACHA_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
const POLY1305_TAG_BYTES: usize = 16;

/// Constant-time byte-slice equality check using `std::hint::black_box` to prevent
/// compiler short-circuit optimizations on MAC tags and cryptographic digests.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        let x = std::hint::black_box(lhs) ^ std::hint::black_box(rhs);
        diff = std::hint::black_box(diff | x);
    }
    std::hint::black_box(diff) == 0
}

#[inline]
fn read_le32(slice: &[u8]) -> u32 {
    let mut b = [0u8; 4];
    let take = slice.len().min(4);
    b[..take].copy_from_slice(&slice[..take]);
    u32::from_le_bytes(b)
}

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[..4].copy_from_slice(&CHACHA_SIGMA);
    for (dst, chunk) in init[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
        *dst = u32::from_le_bytes(*chunk);
    }
    init[12] = counter;
    for (dst, chunk) in init[13..16].iter_mut().zip(nonce.as_chunks::<4>().0) {
        *dst = u32::from_le_bytes(*chunk);
    }

    let mut s = init;
    for _ in 0..10 {
        quarter_round(&mut s, 0, 4, 8, 12);
        quarter_round(&mut s, 1, 5, 9, 13);
        quarter_round(&mut s, 2, 6, 10, 14);
        quarter_round(&mut s, 3, 7, 11, 15);
        quarter_round(&mut s, 0, 5, 10, 15);
        quarter_round(&mut s, 1, 6, 11, 12);
        quarter_round(&mut s, 2, 7, 8, 13);
        quarter_round(&mut s, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        *chunk = s[i].wrapping_add(init[i]).to_le_bytes();
    }
    s.fill(std::hint::black_box(0));
    init.fill(std::hint::black_box(0));
    out
}

#[inline]
const fn chacha20_counter_fits(start_counter: u32, byte_len: usize) -> bool {
    let blocks = byte_len.div_ceil(64) as u64;
    let remaining = (u32::MAX - start_counter) as u64 + 1;
    blocks <= remaining
}

fn chacha20_apply(key: &[u8; 32], start_counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
    for (idx, chunk) in buf.chunks_mut(64).enumerate() {
        let ctr = start_counter.wrapping_add(u32::try_from(idx).unwrap_or(u32::MAX));
        let mut ks = chacha20_block(key, ctr, nonce);
        for (dst, &k) in chunk.iter_mut().zip(ks.iter()) {
            *dst ^= k;
        }
        zeroize_slice(&mut ks);
    }
}

struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            r: [
                read_le32(&key[0..4]) & 0x03ff_ffff,
                (read_le32(&key[3..7]) >> 2) & 0x03ff_ff03,
                (read_le32(&key[6..10]) >> 4) & 0x03ff_c0ff,
                (read_le32(&key[9..13]) >> 6) & 0x03f0_3fff,
                (read_le32(&key[12..16]) >> 8) & 0x000f_ffff,
            ],
            s: [
                read_le32(&key[16..20]),
                read_le32(&key[20..24]),
                read_le32(&key[24..28]),
                read_le32(&key[28..32]),
            ],
            h: [0; 5],
        }
    }

    fn absorb_block(&mut self, m: &[u8; 16], hibit: u32) {
        const MASK26: u64 = 0x03ff_ffff;
        let [r0, r1, r2, r3, r4] = self.r.map(u64::from);
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);

        self.h[0] += read_le32(&m[0..4]) & 0x03ff_ffff;
        self.h[1] += (read_le32(&m[3..7]) >> 2) & 0x03ff_ffff;
        self.h[2] += (read_le32(&m[6..10]) >> 4) & 0x03ff_ffff;
        self.h[3] += (read_le32(&m[9..13]) >> 6) & 0x03ff_ffff;
        self.h[4] += (read_le32(&m[12..16]) >> 8) | hibit;

        let [h0, h1, h2, h3, h4] = self.h.map(u64::from);
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        d1 += d0 >> 26;
        d2 += d1 >> 26;
        d3 += d2 >> 26;
        d4 += d3 >> 26;
        let mut n0 = (d0 & MASK26) + (d4 >> 26) * 5;
        let n1 = (d1 & MASK26) + (n0 >> 26);
        n0 &= MASK26;

        self.h = [
            n0 as u32,
            n1 as u32,
            (d2 & MASK26) as u32,
            (d3 & MASK26) as u32,
            (d4 & MASK26) as u32,
        ];
    }

    fn absorb_padded16(&mut self, data: &[u8]) {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            self.absorb_block(&block, 1 << 24);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        const MASK26: u32 = 0x03ff_ffff;
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= MASK26;
        h2 += c;
        c = h2 >> 26;
        h2 &= MASK26;
        h3 += c;
        c = h3 >> 26;
        h3 &= MASK26;
        h4 += c;
        c = h4 >> 26;
        h4 &= MASK26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= MASK26;
        h1 += c;

        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= MASK26;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= MASK26;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= MASK26;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= MASK26;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let use_g = (g4 >> 31).wrapping_sub(1);
        let keep_h = !use_g;
        h0 = (h0 & keep_h) | (g0 & use_g);
        h1 = (h1 & keep_h) | (g1 & use_g);
        h2 = (h2 & keep_h) | (g2 & use_g);
        h3 = (h3 & keep_h) | (g3 & use_g);
        h4 = (h4 & keep_h) | (g4 & use_g);

        let words = [
            h0 | (h1 << 26),
            (h1 >> 6) | (h2 << 20),
            (h2 >> 12) | (h3 << 14),
            (h3 >> 18) | (h4 << 8),
        ];
        let mut tag = [0u8; 16];
        let mut carry = 0u64;
        for (i, chunk) in tag.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let acc = u64::from(words[i]) + u64::from(self.s[i]) + carry;
            *chunk = (acc as u32).to_le_bytes();
            carry = acc >> 32;
        }
        self.r.fill(std::hint::black_box(0));
        self.s.fill(std::hint::black_box(0));
        self.h.fill(std::hint::black_box(0));
        tag
    }
}

fn compute_poly1305_aead_tag(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 16] {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    zeroize_slice(&mut block0);

    let mut mac = Poly1305::new(&otk);
    zeroize_slice(&mut otk);
    mac.absorb_padded16(aad);
    mac.absorb_padded16(ciphertext);

    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.absorb_block(&lengths, 1 << 24);
    mac.finalize()
}

/// Encrypts `buf` in place with RFC 8439 `ChaCha20-Poly1305`, returning the 16-byte tag
/// (or `None` on ChaCha20 32-bit block counter overflow).
#[must_use]
pub fn chacha20_poly1305_try_seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Option<[u8; 16]> {
    if !chacha20_counter_fits(1, buf.len()) {
        return None;
    }
    chacha20_apply(key, 1, nonce, buf);
    Some(compute_poly1305_aead_tag(key, nonce, aad, buf))
}

/// Verifies `tag` in constant time via [`ct_eq`] and decrypts `buf` in place.
/// Returns `false` without mutating `buf` if authentication fails or counter overflows.
#[must_use]
pub fn chacha20_poly1305_open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    if !chacha20_counter_fits(1, buf.len()) {
        return false;
    }
    let mut expected_tag = compute_poly1305_aead_tag(key, nonce, aad, buf);
    let tag_ok = ct_eq(&expected_tag, tag);
    zeroize_slice(&mut expected_tag);
    if !tag_ok {
        return false;
    }
    chacha20_apply(key, 1, nonce, buf);
    true
}

/// Encrypts `plaintext` with RFC 8439 `ChaCha20-Poly1305` and returns `ciphertext || 16B_tag`.
#[must_use]
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + POLY1305_TAG_BYTES);
    out.extend_from_slice(plaintext);
    chacha20_apply(key, 1, nonce, &mut out);
    let tag = compute_poly1305_aead_tag(key, nonce, aad, &out);
    out.extend_from_slice(&tag);
    out
}

/// Verifies the trailing 16-byte Poly1305 tag in constant time via [`ct_eq`] and decrypts
/// `ciphertext_and_tag` using RFC 8439 `ChaCha20-Poly1305`.
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext_and_tag.len() < POLY1305_TAG_BYTES {
        return Err(CryptoError::AeadPayloadTooShort);
    }
    let ct_len = ciphertext_and_tag.len() - POLY1305_TAG_BYTES;
    if !chacha20_counter_fits(1, ct_len) {
        return Err(CryptoError::AeadCounterOverflow);
    }

    let (ciphertext, received_tag) = ciphertext_and_tag.split_at(ct_len);
    let mut expected_tag = compute_poly1305_aead_tag(key, nonce, aad, ciphertext);
    let tag_ok = ct_eq(&expected_tag, received_tag);
    zeroize_slice(&mut expected_tag);
    if !tag_ok {
        return Err(CryptoError::AeadAuthFailed);
    }

    let mut plaintext = ciphertext.to_vec();
    chacha20_apply(key, 1, nonce, &mut plaintext);
    Ok(plaintext)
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
    fn rfc8439_section_2_8_2_sunscreen_vector() {
        let key: [u8; 32] =
            decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = decode_hex("070000004041424344454647").try_into().unwrap();
        let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let sealed = chacha20_poly1305_seal(&key, &nonce, &aad, plaintext);
        let expected_ct = decode_hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        );
        let expected_tag = decode_hex("1ae10b594f09e26a7e902ecbd0600691");

        assert_eq!(&sealed[..plaintext.len()], expected_ct.as_slice());
        assert_eq!(&sealed[plaintext.len()..], expected_tag.as_slice());

        let opened = chacha20_poly1305_open(&key, &nonce, &aad, &sealed).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn rejects_tampering_truncation_and_wrong_aad() {
        let key = [0x5au8; 32];
        let nonce = [0x11u8; 12];
        let aad = b"interlinked-frame-v1";
        let msg = b"zero-dependency post-quantum transport payload";

        let sealed = chacha20_poly1305_seal(&key, &nonce, aad, msg);
        assert_eq!(
            chacha20_poly1305_open(&key, &nonce, aad, &sealed[..15]),
            Err(CryptoError::AeadPayloadTooShort)
        );
        assert_eq!(
            chacha20_poly1305_open(&key, &nonce, b"wrong-aad", &sealed),
            Err(CryptoError::AeadAuthFailed)
        );

        for pos in [0, msg.len() / 2, msg.len() - 1, sealed.len() - 1] {
            let mut corrupted = sealed.clone();
            corrupted[pos] ^= 0x01;
            assert_eq!(
                chacha20_poly1305_open(&key, &nonce, aad, &corrupted),
                Err(CryptoError::AeadAuthFailed)
            );
        }

        // Empty plaintext roundtrip
        let empty_sealed = chacha20_poly1305_seal(&key, &nonce, aad, b"");
        assert_eq!(empty_sealed.len(), 16);
        assert_eq!(
            chacha20_poly1305_open(&key, &nonce, aad, &empty_sealed).unwrap(),
            b""
        );
    }

    #[test]
    fn ct_eq_covers_all_bit_positions_and_lengths() {
        assert!(ct_eq(b"", b""));
        assert!(!ct_eq(b"a", b"ab"));
        let base = [0xa5u8; 32];
        assert!(ct_eq(&base, &base));
        for idx in 0..32 {
            let mut other = base;
            other[idx] ^= 0x80;
            assert!(!ct_eq(&base, &other));
        }
    }
}
