//! Pure-Rust zero-dependency cryptographic hash functions, XOF sponges, and MAC primitives:
//! - FIPS 180-4 SHA-256 & HMAC-SHA256
//! - FIPS 180-4 SHA-1 (for Git 20-byte OID compatibility)
//! - FIPS 202 SHA3-256, SHA3-512, SHAKE128, and SHAKE256 (`Keccak-f[1600]`)
//! - BLAKE3 (7-round G permutation + 1024-byte chunk Merkle CV tree, standard & keyed)
//! - SipHash-2-4 (64-bit keyed short-ID PRF)

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (word, chunk) in w.iter_mut().take(16).zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let w15 = w[i - 15];
        let w2 = w[i - 2];
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    let next = [a, b, c, d, e, f, g, h];
    for (dst, addend) in state.iter_mut().zip(next) {
        *dst = dst.wrapping_add(addend);
    }
}

fn pad_md_be64(data: &[u8]) -> Vec<u8> {
    let bit_len = (data.len() as u64).saturating_mul(8);
    let rem = (data.len() + 1) & 63;
    let zero_pad = if rem <= 56 { 56 - rem } else { 120 - rem };
    let mut padded = Vec::with_capacity(data.len() + 1 + zero_pad + 8);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(padded.len() + zero_pad, 0);
    padded.extend_from_slice(&bit_len.to_be_bytes());
    padded
}

/// Computes the 32-byte FIPS 180-4 SHA-256 digest of `data`.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_IV;
    let padded = pad_md_be64(data);
    for block in padded.as_chunks::<64>().0 {
        sha256_compress(&mut state, block);
    }
    let mut out = [0u8; 32];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    out
}

/// Computes the 32-byte RFC 2104 HMAC-SHA256 tag over `data` using `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner_buf = Vec::with_capacity(64 + data.len());
    inner_buf.extend_from_slice(&ipad);
    inner_buf.extend_from_slice(data);
    let inner_hash = sha256_bytes(&inner_buf);

    let mut outer_buf = [0u8; 96];
    outer_buf[..64].copy_from_slice(&opad);
    outer_buf[64..].copy_from_slice(&inner_hash);
    let tag = sha256_bytes(&outer_buf);

    crate::kdf::zeroize_slice(&mut key_block);
    crate::kdf::zeroize_slice(&mut ipad);
    crate::kdf::zeroize_slice(&mut opad);
    crate::kdf::zeroize_slice(&mut outer_buf);
    tag
}

#[inline]
const fn sha1_round_fn(step: usize, b: u32, c: u32, d: u32) -> (u32, u32) {
    if step < 20 {
        ((b & c) | ((!b) & d), 0x5a82_7999)
    } else if step < 40 {
        (b ^ c ^ d, 0x6ed9_eba1)
    } else if step < 60 {
        ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc)
    } else {
        (b ^ c ^ d, 0xca62_c1d6)
    }
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (word, chunk) in w.iter_mut().take(16).zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (step, &wi) in w.iter().enumerate() {
        let (f, k) = sha1_round_fn(step, b, c, d);
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

/// Computes the 20-byte FIPS 180-4 SHA-1 digest of `data` (used strictly for Git OID parity).
#[must_use]
pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let padded = pad_md_be64(data);
    for block in padded.as_chunks::<64>().0 {
        sha1_compress(&mut state, block);
    }
    let mut out = [0u8; 20];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    out
}

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_theta(a: &mut [u64; 25]) {
    let mut c = [0u64; 5];
    for x in 0..5 {
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    for x in 0..5 {
        let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        for y in 0..5 {
            a[x + 5 * y] ^= d;
        }
    }
}

fn keccak_rho_pi_chi(a: &mut [u64; 25]) {
    let mut moving = a[1];
    for i in 0..24 {
        let dst = KECCAK_PI[i];
        let displaced = a[dst];
        a[dst] = moving.rotate_left(KECCAK_RHO[i]);
        moving = displaced;
    }
    for y in 0..5 {
        let base = 5 * y;
        let row = [a[base], a[base + 1], a[base + 2], a[base + 3], a[base + 4]];
        for x in 0..5 {
            a[base + x] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
        }
    }
}

fn keccak_f1600(state: &mut [u64; 25]) {
    for rc in KECCAK_RC {
        keccak_theta(state);
        keccak_rho_pi_chi(state);
        state[0] ^= rc;
    }
}

/// Computes the 32-byte FIPS 202 SHA3-256 digest of `data`.
#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    const SHA3_SUFFIX: u64 = 0x06;

    let mut state = [0u64; 25];
    keccak_absorb_padded::<RATE>(&mut state, data, SHA3_SUFFIX);

    let mut out = [0u8; 32];
    for (chunk, &lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(state.iter()) {
        *chunk = lane.to_le_bytes();
    }
    out
}

/// Computes the 64-byte FIPS 202 SHA3-512 digest of `data` (FIPS 203 `G` function).
#[must_use]
pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    const RATE: usize = 72;
    const SHA3_SUFFIX: u64 = 0x06;

    let mut state = [0u64; 25];
    keccak_absorb_padded::<RATE>(&mut state, data, SHA3_SUFFIX);

    let mut out = [0u8; 64];
    for (chunk, &lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(state.iter()) {
        *chunk = lane.to_le_bytes();
    }
    out
}

fn keccak_absorb_padded<const RATE: usize>(state: &mut [u64; 25], data: &[u8], suffix: u64) {
    let (blocks, rem) = data.as_chunks::<RATE>();
    for block in blocks {
        for (lane, chunk) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*chunk);
        }
        keccak_f1600(state);
    }

    for (i, &byte) in rem.iter().enumerate() {
        state[i / 8] ^= u64::from(byte) << (8 * (i % 8));
    }
    state[rem.len() / 8] ^= suffix << (8 * (rem.len() % 8));
    state[(RATE - 1) / 8] ^= 0x80u64 << (8 * ((RATE - 1) % 8));
    keccak_f1600(state);
}

/// Streaming FIPS 202 extendable-output sponge (`SHAKE128` at `RATE = 168`, `SHAKE256` at `RATE = 136`).
#[derive(Clone)]
pub(crate) struct ShakeXof<const RATE: usize> {
    state: [u64; 25],
    pos: usize,
    squeezing: bool,
}

pub(crate) type Shake128 = ShakeXof<168>;
pub(crate) type Shake256 = ShakeXof<136>;

impl<const RATE: usize> Drop for ShakeXof<RATE> {
    fn drop(&mut self) {
        for word in &mut self.state {
            *word = std::hint::black_box(0);
        }
    }
}

impl<const RATE: usize> ShakeXof<RATE> {
    pub(crate) const fn new() -> Self {
        Self {
            state: [0u64; 25],
            pos: 0,
            squeezing: false,
        }
    }

    pub(crate) fn absorb(&mut self, data: &[u8]) {
        if self.squeezing {
            return;
        }
        for &byte in data {
            self.state[self.pos / 8] ^= u64::from(byte) << (8 * (self.pos % 8));
            self.pos += 1;
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    pub(crate) fn finalize_absorb(&mut self) {
        if self.squeezing {
            return;
        }
        const SHAKE_SUFFIX: u64 = 0x1f;
        self.state[self.pos / 8] ^= SHAKE_SUFFIX << (8 * (self.pos % 8));
        self.state[(RATE - 1) / 8] ^= 0x80u64 << (8 * ((RATE - 1) % 8));
        keccak_f1600(&mut self.state);
        self.pos = 0;
        self.squeezing = true;
    }

    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.finalize_absorb();
        }
        for dst in out {
            if self.pos == RATE {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            *dst = ((self.state[self.pos / 8] >> (8 * (self.pos % 8))) & 0xff) as u8;
            self.pos += 1;
        }
    }
}

/// One-shot FIPS 202 `SHAKE256` squeeze over concatenated `parts`.
pub(crate) fn shake256_squeezed(parts: &[&[u8]], out: &mut [u8]) {
    let mut xof = Shake256::new();
    for part in parts {
        xof.absorb(part);
    }
    xof.squeeze(out);
}

const BLAKE3_IV: [u32; 8] = SHA256_IV;
const BLAKE3_CHUNK_START: u32 = 1 << 0;
const BLAKE3_CHUNK_END: u32 = 1 << 1;
const BLAKE3_PARENT: u32 = 1 << 2;
const BLAKE3_ROOT: u32 = 1 << 3;
const BLAKE3_KEYED_HASH: u32 = 1 << 4;
const BLAKE3_BLOCK_LEN: usize = 64;
const BLAKE3_CHUNK_LEN: usize = 1024;

const BLAKE3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn blake3_g(state: &mut [u32; 16], idxs: (usize, usize, usize, usize), mx: u32, my: u32) {
    let (a, b, c, d) = idxs;
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn blake3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(state, (0, 4, 8, 12), m[0], m[1]);
    blake3_g(state, (1, 5, 9, 13), m[2], m[3]);
    blake3_g(state, (2, 6, 10, 14), m[4], m[5]);
    blake3_g(state, (3, 7, 11, 15), m[6], m[7]);
    blake3_g(state, (0, 5, 10, 15), m[8], m[9]);
    blake3_g(state, (1, 6, 11, 12), m[10], m[11]);
    blake3_g(state, (2, 7, 8, 13), m[12], m[13]);
    blake3_g(state, (3, 4, 9, 14), m[14], m[15]);
}

fn blake3_compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 8] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for round_idx in 0..7 {
        blake3_round(&mut state, &m);
        if round_idx < 6 {
            let mut permuted = [0u32; 16];
            for (dst, &src_idx) in permuted.iter_mut().zip(BLAKE3_MSG_PERM.iter()) {
                *dst = m[src_idx];
            }
            m = permuted;
        }
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = state[i] ^ state[i + 8];
    }
    out
}

#[derive(Clone, Copy)]
struct Blake3Node {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Blake3Node {
    fn chaining_value(&self) -> [u32; 8] {
        blake3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        )
    }

    fn root_bytes(&self) -> [u8; 32] {
        let words = blake3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags | BLAKE3_ROOT,
        );
        let mut out = [0u8; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *chunk = word.to_le_bytes();
        }
        out
    }
}

fn block_to_le_words(bytes: &[u8]) -> [u32; 16] {
    let mut buf = [0u8; BLAKE3_BLOCK_LEN];
    buf[..bytes.len()].copy_from_slice(bytes);
    let mut words = [0u32; 16];
    for (word, chunk) in words.iter_mut().zip(buf.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    words
}

fn blake3_chunk_node(
    key_words: [u32; 8],
    base_flags: u32,
    chunk: &[u8],
    chunk_counter: u64,
) -> Blake3Node {
    if chunk.is_empty() {
        return Blake3Node {
            input_cv: key_words,
            block_words: [0u32; 16],
            counter: chunk_counter,
            block_len: 0,
            flags: base_flags | BLAKE3_CHUNK_START | BLAKE3_CHUNK_END,
        };
    }

    let mut cv = key_words;
    let total_blocks = chunk.len().div_ceil(BLAKE3_BLOCK_LEN);
    for (idx, block) in chunk.chunks(BLAKE3_BLOCK_LEN).enumerate() {
        let start_flag = if idx == 0 { BLAKE3_CHUNK_START } else { 0 };
        let is_last = idx + 1 == total_blocks;
        let words = block_to_le_words(block);
        let block_len = u32::try_from(block.len()).unwrap_or(64);
        if is_last {
            return Blake3Node {
                input_cv: cv,
                block_words: words,
                counter: chunk_counter,
                block_len,
                flags: base_flags | start_flag | BLAKE3_CHUNK_END,
            };
        }
        cv = blake3_compress(
            &cv,
            &words,
            chunk_counter,
            block_len,
            base_flags | start_flag,
        );
    }

    Blake3Node {
        input_cv: cv,
        block_words: [0u32; 16],
        counter: chunk_counter,
        block_len: 0,
        flags: base_flags | BLAKE3_CHUNK_START | BLAKE3_CHUNK_END,
    }
}

fn blake3_parent_node(
    left_cv: [u32; 8],
    right_cv: [u32; 8],
    key_words: [u32; 8],
    base_flags: u32,
) -> Blake3Node {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Blake3Node {
        input_cv: key_words,
        block_words,
        counter: 0,
        block_len: 64,
        flags: base_flags | BLAKE3_PARENT,
    }
}

fn blake3_tree(key_words: [u32; 8], base_flags: u32, data: &[u8]) -> [u8; 32] {
    if data.len() <= BLAKE3_CHUNK_LEN {
        return blake3_chunk_node(key_words, base_flags, data, 0).root_bytes();
    }

    let mut stack: Vec<[u32; 8]> = Vec::with_capacity(54);
    let total_chunks = data.len().div_ceil(BLAKE3_CHUNK_LEN);
    let mut last_node = Blake3Node {
        input_cv: key_words,
        block_words: [0u32; 16],
        counter: 0,
        block_len: 0,
        flags: base_flags,
    };

    for (idx, chunk) in data.chunks(BLAKE3_CHUNK_LEN).enumerate() {
        let node = blake3_chunk_node(key_words, base_flags, chunk, idx as u64);
        if idx + 1 == total_chunks {
            last_node = node;
            break;
        }
        let mut new_cv = node.chaining_value();
        let mut completed = (idx + 1) as u64;
        while (completed & 1) == 0 {
            if let Some(left_cv) = stack.pop() {
                new_cv =
                    blake3_parent_node(left_cv, new_cv, key_words, base_flags).chaining_value();
            }
            completed >>= 1;
        }
        stack.push(new_cv);
    }

    let mut root_node = last_node;
    while let Some(left_cv) = stack.pop() {
        root_node = blake3_parent_node(left_cv, root_node.chaining_value(), key_words, base_flags);
    }
    root_node.root_bytes()
}

/// Computes the 32-byte BLAKE3 Merkle digest of `data`.
#[must_use]
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    blake3_tree(BLAKE3_IV, 0, data)
}

/// Computes the 32-byte keyed BLAKE3 PRF/MAC of `data` under 256-bit `key`.
#[must_use]
pub fn blake3_keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut key_words = [0u32; 8];
    for (word, chunk) in key_words.iter_mut().zip(key.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    let out = blake3_tree(key_words, BLAKE3_KEYED_HASH, data);
    key_words.fill(std::hint::black_box(0));
    out
}

#[inline]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

/// Computes the 64-bit SipHash-2-4 PRF over `data` keyed by `(k0, k1)`.
#[must_use]
pub fn siphash24(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let (blocks, rem) = data.as_chunks::<8>();
    for block in blocks {
        let m = u64::from_le_bytes(*block);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut last = ((data.len() as u64) & 0xff) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        last |= u64::from(byte) << (8 * i);
    }
    v3 ^= last;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;

    v2 ^= 0xff;
    for _ in 0..4 {
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_str(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn fips_180_4_sha256_vectors() {
        assert_eq!(
            hex_str(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_str(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_str(&sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn fips_180_4_sha1_vectors() {
        assert_eq!(
            hex_str(&sha1_bytes(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex_str(&sha1_bytes(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex_str(&sha1_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn fips_202_sha3_256_vectors() {
        assert_eq!(
            hex_str(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex_str(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        let two_blocks = [0xa3u8; 200];
        assert_eq!(
            hex_str(&sha3_256(&two_blocks)),
            "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
        );
    }

    #[test]
    fn fips_202_sha3_512_and_shake_xof_vectors() {
        assert_eq!(
            hex_str(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            hex_str(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );

        let mut s128 = [0u8; 32];
        let mut x128 = Shake128::new();
        x128.absorb(b"");
        x128.squeeze(&mut s128);
        assert_eq!(
            hex_str(&s128),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );

        let mut s256 = [0u8; 32];
        shake256_squeezed(&[b"abc"], &mut s256);
        assert_eq!(
            hex_str(&s256),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }

    #[test]
    fn blake3_standard_merkle_tree_and_keyed_mode() {
        assert_eq!(
            hex_str(&blake3_hash(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );

        // Official BLAKE3 sequential input pattern (i % 251) across multi-chunk boundaries
        let pattern: Vec<u8> = (0..5000usize).map(|i| (i % 251) as u8).collect();
        let d_1024 = blake3_hash(&pattern[..1024]);
        let d_1025 = blake3_hash(&pattern[..1025]);
        let d_2048 = blake3_hash(&pattern[..2048]);
        let d_3072 = blake3_hash(&pattern[..3072]);
        let d_5000 = blake3_hash(&pattern);
        assert_ne!(d_1024, d_1025);
        assert_ne!(d_2048, d_3072);
        assert_ne!(d_3072, d_5000);

        // Verify 2-chunk tree explicitly matches parent(chunk0_cv, chunk1_cv)
        let c0 = blake3_chunk_node(BLAKE3_IV, 0, &pattern[..1024], 0).chaining_value();
        let c1 = blake3_chunk_node(BLAKE3_IV, 0, &pattern[1024..2048], 1).chaining_value();
        let manual_two_chunk = blake3_parent_node(c0, c1, BLAKE3_IV, 0).root_bytes();
        assert_eq!(d_2048, manual_two_chunk);

        // Keyed mode domain-separates from unkeyed and across distinct keys
        let k1 = *b"whats the Elvish word for friend";
        let mut k2 = k1;
        k2[0] ^= 0x01;
        let mac1 = blake3_keyed(&k1, &pattern);
        let mac2 = blake3_keyed(&k2, &pattern);
        assert_ne!(mac1, d_5000);
        assert_ne!(mac1, mac2);
        assert_eq!(mac1, blake3_keyed(&k1, &pattern));
    }

    #[test]
    fn siphash24_official_reference_vector() {
        let k0 = 0x0706_0504_0302_0100u64;
        let k1 = 0x0f0e_0d0c_0b0a_0908u64;
        let msg: Vec<u8> = (0u8..15).collect();
        assert_eq!(siphash24(k0, k1, &msg), 0xa129_ca61_49be_45e5);
        assert_ne!(siphash24(k0 ^ 1, k1, &msg), 0xa129_ca61_49be_45e5);
    }
}
