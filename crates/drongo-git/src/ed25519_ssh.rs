//! Pure-Rust, `#![forbid(unsafe_code)]` FIPS 180-4 `SHA-512`, RFC 8032 `Ed25519` signing and
//! verification, and OpenSSH `PROTOCOL.sshsig` signed-data reconstruction.

use interlinked_crypto::{ct_eq, sha256_bytes};

use crate::GitError;

// ---------------------------------------------------------------------------
// FIPS 180-4 `SHA-512`
// ---------------------------------------------------------------------------

const SHA512_H0: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Computes the 64-byte FIPS 180-4 `SHA-512` digest of `data`.
#[must_use]
pub fn sha512_bytes(data: &[u8]) -> [u8; 64] {
    let bit_len = (data.len() as u128) * 8;
    let rem = (data.len() + 1) % 128;
    let zero_pad = if rem <= 112 { 112 - rem } else { 240 - rem };

    let mut padded = Vec::with_capacity(data.len() + 1 + zero_pad + 16);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(padded.len() + zero_pad, 0);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut state = SHA512_H0;
    for block in padded.as_chunks::<128>().0 {
        sha512_compress(&mut state, block);
    }

    let mut out = [0u8; 64];
    for (i, word) in state.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
        w[i] = u64::from_be_bytes(*chunk);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = big_s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

// ---------------------------------------------------------------------------
// OpenSSH `PROTOCOL.sshsig` Signed-Data Reconstruction
// ---------------------------------------------------------------------------

/// Reconstructs the canonical OpenSSH `PROTOCOL.sshsig` v1 signed-data byte stream:
/// `"SSHSIG" || string(namespace) || string(reserved) || string(hash_algorithm) || string(H(message))`.
pub fn build_sshsig_signed_data(
    namespace: &str,
    reserved: &[u8],
    hash_algorithm: &str,
    message: &[u8],
) -> Result<Vec<u8>, GitError> {
    if namespace.is_empty() {
        return Err(GitError::SignatureInvalid(
            "SSHSIG namespace must not be empty".to_string(),
        ));
    }

    let digest_vec: Vec<u8> = match hash_algorithm {
        "sha512" => sha512_bytes(message).to_vec(),
        "sha256" => sha256_bytes(message).to_vec(),
        other => {
            return Err(GitError::SignatureInvalid(format!(
                "unsupported SSHSIG hash algorithm '{other}'"
            )));
        }
    };

    let mut out = Vec::with_capacity(26 + namespace.len() + reserved.len() + digest_vec.len());
    out.extend_from_slice(b"SSHSIG");
    push_ssh_string(&mut out, namespace.as_bytes());
    push_ssh_string(&mut out, reserved);
    push_ssh_string(&mut out, hash_algorithm.as_bytes());
    push_ssh_string(&mut out, &digest_vec);
    Ok(out)
}

fn push_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

// ---------------------------------------------------------------------------
// RFC 8032 `Ed25519` over $\mathbb{F}_{2^{255}-19}$
// ---------------------------------------------------------------------------

const MASK51: u64 = (1u64 << 51) - 1;
const SUB_BIAS_0: u64 = (1u64 << 52) - 38;
const SUB_BIAS_N: u64 = (1u64 << 52) - 2;

/// RFC 8032 §5.1 subgroup order $L = 2^{252} + 27742317777372353535851937790883648493$.
const ED25519_L_LOW: u128 = 27_742_317_777_372_353_535_851_937_790_883_648_493u128;
const ED25519_L: [u64; 4] = [
    ED25519_L_LOW as u64,
    (ED25519_L_LOW >> 64) as u64,
    0,
    0x1000_0000_0000_0000,
];

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    const fn from_u64(v: u64) -> Self {
        Self([v & MASK51, v >> 51, 0, 0, 0])
    }

    fn from_bytes_masked(b: &[u8; 32]) -> Self {
        let load64 = |start: usize| -> u64 {
            u64::from_le_bytes([
                b[start],
                b[start + 1],
                b[start + 2],
                b[start + 3],
                b[start + 4],
                b[start + 5],
                b[start + 6],
                b[start + 7],
            ])
        };
        Self([
            load64(0) & MASK51,
            (load64(6) >> 3) & MASK51,
            (load64(12) >> 6) & MASK51,
            (load64(19) >> 1) & MASK51,
            (load64(24) >> 12) & MASK51,
        ])
    }

    fn reduce_weak(self) -> Self {
        let mut l = self.0;
        for _ in 0..2 {
            let c0 = l[0] >> 51;
            l[0] &= MASK51;
            l[1] += c0;
            let c1 = l[1] >> 51;
            l[1] &= MASK51;
            l[2] += c1;
            let c2 = l[2] >> 51;
            l[2] &= MASK51;
            l[3] += c2;
            let c3 = l[3] >> 51;
            l[3] &= MASK51;
            l[4] += c3;
            let c4 = l[4] >> 51;
            l[4] &= MASK51;
            l[0] += 19 * c4;
        }
        Self(l)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut l = self.reduce_weak().0;
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;

        l[0] += 19 * q;
        let c0 = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c0;
        let c1 = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += c1;
        let c2 = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += c2;
        let c3 = l[3] >> 51;
        l[3] &= MASK51;
        l[4] = (l[4] + c3) & MASK51;

        let w0 = l[0] | (l[1] << 51);
        let w1 = (l[1] >> 13) | (l[2] << 38);
        let w2 = (l[2] >> 26) | (l[3] << 25);
        let w3 = (l[3] >> 39) | (l[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce_weak()
    }

    fn sub(self, rhs: Self) -> Self {
        let b = rhs.reduce_weak().0;
        Self([
            self.0[0] + SUB_BIAS_0 - b[0],
            self.0[1] + SUB_BIAS_N - b[1],
            self.0[2] + SUB_BIAS_N - b[2],
            self.0[3] + SUB_BIAS_N - b[3],
            self.0[4] + SUB_BIAS_N - b[4],
        ])
        .reduce_weak()
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let m = |x: u64, y: u64| -> u128 { u128::from(x) * u128::from(y) };
        let b1_19 = b[1] * 19;
        let b2_19 = b[2] * 19;
        let b3_19 = b[3] * 19;
        let b4_19 = b[4] * 19;

        let t0 = m(a[0], b[0]) + m(a[1], b4_19) + m(a[2], b3_19) + m(a[3], b2_19) + m(a[4], b1_19);
        let t1 = m(a[0], b[1]) + m(a[1], b[0]) + m(a[2], b4_19) + m(a[3], b3_19) + m(a[4], b2_19);
        let t2 = m(a[0], b[2]) + m(a[1], b[1]) + m(a[2], b[0]) + m(a[3], b4_19) + m(a[4], b3_19);
        let t3 = m(a[0], b[3]) + m(a[1], b[2]) + m(a[2], b[1]) + m(a[3], b[0]) + m(a[4], b4_19);
        let t4 = m(a[0], b[4]) + m(a[1], b[3]) + m(a[2], b[2]) + m(a[3], b[1]) + m(a[4], b[0]);

        let r0 = (t0 as u64) & MASK51;
        let t1 = t1 + (t0 >> 51);
        let r1 = (t1 as u64) & MASK51;
        let t2 = t2 + (t1 >> 51);
        let r2 = (t2 as u64) & MASK51;
        let t3 = t3 + (t2 >> 51);
        let r3 = (t3 as u64) & MASK51;
        let t4 = t4 + (t3 >> 51);
        let r4 = (t4 as u64) & MASK51;
        let c4 = (t4 >> 51) as u64;

        Self([r0 + c4 * 19, r1, r2, r3, r4]).reduce_weak()
    }

    fn sqr(self) -> Self {
        self.mul(self)
    }

    /// Computes $self^{2^{252} - 3}$ (so `pow_2_252_3().sqr().mul(self)` is $self^{p - 2}$
    /// and `pow_2_252_3().mul(self)` is $self^{(p + 3) / 8} = self^{2^{252} - 2}$).
    fn pow_2_252_minus_3(self) -> Self {
        // 2^252 - 3 = (2^250 - 1) * 4 + 1: 250 ones shifted left by 2, plus bit 0!
        let mut acc = self;
        for _ in 0..249 {
            acc = acc.sqr().mul(self);
        }
        // acc is now self^(2^250 - 1)
        acc = acc.sqr(); // self^(2^251 - 2)
        acc = acc.sqr(); // self^(2^252 - 4)
        acc.mul(self) // self^(2^252 - 3)
    }

    /// Multiplicative inverse $self^{p - 2} \bmod p$ ($p - 2 = 2^{255} - 21$).
    fn invert(self) -> Self {
        // (2^252 - 3) * 8 + 3 = 2^255 - 21 = p - 2
        let z = self.pow_2_252_minus_3();
        let z2 = z.sqr();
        let z4 = z2.sqr();
        let z8 = z4.sqr();
        let self3 = self.sqr().mul(self);
        z8.mul(self3)
    }

    fn pow_p_plus_3_div_8(self) -> Self {
        // (p + 3) / 8 = 2^252 - 2 = (2^252 - 3) + 1
        self.pow_2_252_minus_3().mul(self)
    }
}

fn ed25519_d() -> Fe {
    Fe::from_u64(121_665)
        .neg()
        .mul(Fe::from_u64(121_666).invert())
}

fn sqrt_minus_one() -> Fe {
    // 2^((p - 1) / 4) = 2^(2^253 - 5); note (2^252 - 3) * 2 + 1 = 2^253 - 5
    let two = Fe::from_u64(2);
    let z = two.pow_2_252_minus_3();
    let z_pos = z.sqr().mul(two);
    // Use canonical positive root with bit 0 == 0 (optional; either root squared is -1)
    z_pos
}

#[derive(Clone, Copy)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn decompress(encoded: &[u8; 32]) -> Option<Self> {
        let x_sign = (encoded[31] >> 7) & 1;
        let mut y_clean = *encoded;
        y_clean[31] &= 0x7F;

        let y = Fe::from_bytes_masked(&y_clean);
        if !ct_eq(&y.to_bytes(), &y_clean) {
            return None;
        }

        let d = ed25519_d();
        let y2 = y.sqr();
        let u = y2.sub(Fe::ONE);
        let v = d.mul(y2).add(Fe::ONE);
        if ct_eq(&v.to_bytes(), &[0u8; 32]) {
            return None;
        }

        let w = u.mul(v.invert());
        let mut x = w.pow_p_plus_3_div_8();
        let x2 = x.sqr();
        if !ct_eq(&x2.to_bytes(), &w.to_bytes()) {
            let neg_w = w.neg();
            if !ct_eq(&x2.to_bytes(), &neg_w.to_bytes()) {
                return None;
            }
            x = x.mul(sqrt_minus_one());
        }

        let x_bytes = x.to_bytes();
        if ct_eq(&x_bytes, &[0u8; 32]) && x_sign == 1 {
            return None;
        }
        if (x_bytes[0] & 1) != x_sign {
            x = x.neg();
        }

        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }

    fn encode(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv).to_bytes();
        let mut y = self.y.mul(z_inv).to_bytes();
        y[31] |= (x[0] & 1) << 7;
        y
    }

    fn add(self, rhs: Self, two_d: Fe) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(two_d).mul(rhs.t);
        let d = self.z.add(self.z).mul(rhs.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn double(self, two_d: Fe) -> Self {
        self.add(self, two_d)
    }

    fn mul_by_8(self, two_d: Fe) -> Self {
        self.double(two_d).double(two_d).double(two_d)
    }

    fn scalar_mul(self, scalar_le: &[u8; 32], two_d: Fe) -> Self {
        let mut acc = Self::IDENTITY;
        for &byte in scalar_le.iter().rev() {
            for bit in (0..8).rev() {
                acc = acc.double(two_d);
                if ((byte >> bit) & 1) == 1 {
                    acc = acc.add(self, two_d);
                }
            }
        }
        acc
    }

    fn eq_projective(self, rhs: Self) -> bool {
        let lhs_x = self.x.mul(rhs.z).to_bytes();
        let rhs_x = rhs.x.mul(self.z).to_bytes();
        let lhs_y = self.y.mul(rhs.z).to_bytes();
        let rhs_y = rhs.y.mul(self.z).to_bytes();
        ct_eq(&lhs_x, &rhs_x) && ct_eq(&lhs_y, &rhs_y)
    }
}

fn ed25519_basepoint() -> ExtPoint {
    let by = Fe::from_u64(4).mul(Fe::from_u64(5).invert());
    let encoded = by.to_bytes();
    ExtPoint::decompress(&encoded).unwrap_or(ExtPoint::IDENTITY)
}

fn scalar_le_lt_l(s_le: &[u8; 32]) -> bool {
    let limbs = [
        u64::from_le_bytes([
            s_le[0], s_le[1], s_le[2], s_le[3], s_le[4], s_le[5], s_le[6], s_le[7],
        ]),
        u64::from_le_bytes([
            s_le[8], s_le[9], s_le[10], s_le[11], s_le[12], s_le[13], s_le[14], s_le[15],
        ]),
        u64::from_le_bytes([
            s_le[16], s_le[17], s_le[18], s_le[19], s_le[20], s_le[21], s_le[22], s_le[23],
        ]),
        u64::from_le_bytes([
            s_le[24], s_le[25], s_le[26], s_le[27], s_le[28], s_le[29], s_le[30], s_le[31],
        ]),
    ];
    for i in (0..4).rev() {
        if limbs[i] < ED25519_L[i] {
            return true;
        }
        if limbs[i] > ED25519_L[i] {
            return false;
        }
    }
    false
}

fn cond_sub_l(acc: &mut [u64; 4], carry_top: u64) {
    let mut diff = [0u64; 4];
    let mut borrow: u128 = 0;
    for i in 0..4 {
        let lhs = u128::from(acc[i]);
        let rhs = u128::from(ED25519_L[i]) + borrow;
        if lhs >= rhs {
            diff[i] = (lhs - rhs) as u64;
            borrow = 0;
        } else {
            diff[i] = ((1u128 << 64) + lhs - rhs) as u64;
            borrow = 1;
        }
    }
    if carry_top != 0 || borrow == 0 {
        *acc = diff;
    }
}

fn reduce_512_mod_l(wide_le: &[u8; 64]) -> [u8; 32] {
    let mut acc = [0u64; 4];
    for &byte in wide_le.iter().rev() {
        for shift in (0..8).rev() {
            let bit = u64::from((byte >> shift) & 1);
            let c0 = acc[0] >> 63;
            let c1 = acc[1] >> 63;
            let c2 = acc[2] >> 63;
            let c3 = acc[3] >> 63;
            acc[0] = (acc[0] << 1) | bit;
            acc[1] = (acc[1] << 1) | c0;
            acc[2] = (acc[2] << 1) | c1;
            acc[3] = (acc[3] << 1) | c2;
            cond_sub_l(&mut acc, c3);
        }
    }
    let mut out = [0u8; 32];
    for (i, limb) in acc.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

fn mul_add_scalars_mod_l(r: &[u8; 32], k: &[u8; 32], a: &[u8; 32]) -> [u8; 32] {
    let mut prod = [0u8; 64];
    for i in 0..32 {
        let mut carry: u16 = 0;
        for j in 0..32 {
            let v = u16::from(prod[i + j]) + u16::from(k[i]) * u16::from(a[j]) + carry;
            prod[i + j] = (v & 0xFF) as u8;
            carry = v >> 8;
        }
        prod[i + 32] = (u16::from(prod[i + 32]) + carry) as u8;
    }
    let ka = reduce_512_mod_l(&prod);

    let mut sum = [0u8; 64];
    let mut carry: u16 = 0;
    for i in 0..32 {
        let v = u16::from(r[i]) + u16::from(ka[i]) + carry;
        sum[i] = (v & 0xFF) as u8;
        carry = v >> 8;
    }
    sum[32] = carry as u8;
    reduce_512_mod_l(&sum)
}

/// Derives the 32-byte RFC 8032 `Ed25519` public key from a 32-byte secret seed.
#[must_use]
pub fn ed25519_public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512_bytes(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;

    let d = ed25519_d();
    let two_d = d.add(d);
    ed25519_basepoint().scalar_mul(&a, two_d).encode()
}

/// Signs `message` with a 32-byte RFC 8032 `Ed25519` secret seed, returning the 64-byte `R || S`
/// signature.
#[must_use]
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let h = sha512_bytes(seed);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let prefix = &h[32..64];

    let d = ed25519_d();
    let two_d = d.add(d);
    let base = ed25519_basepoint();
    let pub_key = base.scalar_mul(&a, two_d).encode();

    let mut r_pre = Vec::with_capacity(32 + message.len());
    r_pre.extend_from_slice(prefix);
    r_pre.extend_from_slice(message);
    let r = reduce_512_mod_l(&sha512_bytes(&r_pre));
    let r_enc = base.scalar_mul(&r, two_d).encode();

    let mut k_pre = Vec::with_capacity(64 + message.len());
    k_pre.extend_from_slice(&r_enc);
    k_pre.extend_from_slice(&pub_key);
    k_pre.extend_from_slice(message);
    let k = reduce_512_mod_l(&sha512_bytes(&k_pre));

    let s = mul_add_scalars_mod_l(&r, &k, &a);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..].copy_from_slice(&s);
    sig
}

/// Verifies an RFC 8032 `Ed25519` 64-byte signature over `message` against `public_key`.
///
/// Enforces canonical field encodings for `A` and `R`, strict `S < L` scalar bounds, and
/// cofactor-multiplied verification `[8][S]B == [8]R + [8][k]A`.
#[must_use]
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..]);

    if !scalar_le_lt_l(&s_bytes) {
        return false;
    }
    let Some(a_pt) = ExtPoint::decompress(public_key) else {
        return false;
    };
    let Some(r_pt) = ExtPoint::decompress(&r_bytes) else {
        return false;
    };

    let mut k_pre = Vec::with_capacity(64 + message.len());
    k_pre.extend_from_slice(&r_bytes);
    k_pre.extend_from_slice(public_key);
    k_pre.extend_from_slice(message);
    let k_scalar = reduce_512_mod_l(&sha512_bytes(&k_pre));

    let d = ed25519_d();
    let two_d = d.add(d);
    let lhs = ed25519_basepoint()
        .scalar_mul(&s_bytes, two_d)
        .mul_by_8(two_d);
    let rhs = r_pt
        .add(a_pt.scalar_mul(&k_scalar, two_d), two_d)
        .mul_by_8(two_d);
    lhs.eq_projective(rhs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex_32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            let s = std::str::from_utf8(pair).unwrap();
            out[i] = u8::from_str_radix(s, 16).unwrap();
        }
        out
    }

    fn decode_hex_64(hex: &str) -> [u8; 64] {
        let mut out = [0u8; 64];
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            let s = std::str::from_utf8(pair).unwrap();
            out[i] = u8::from_str_radix(s, 16).unwrap();
        }
        out
    }

    #[test]
    fn sha512_matches_fips180_4_test_vectors() {
        assert_eq!(
            sha512_bytes(b""),
            decode_hex_64(concat!(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce",
                "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            ))
        );
        assert_eq!(
            sha512_bytes(b"abc"),
            decode_hex_64(concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            ))
        );
    }

    #[test]
    fn ed25519_matches_rfc8032_section_7_1_test_vectors_1_and_2() {
        // RFC 8032 §7.1 Test Vector 1 (empty message)
        let seed1 =
            decode_hex_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let expected_pk1 =
            decode_hex_32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let expected_sig1 = decode_hex_64(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ));
        assert_eq!(ed25519_public_key_from_seed(&seed1), expected_pk1);
        assert_eq!(ed25519_sign(&seed1, b""), expected_sig1);
        assert!(ed25519_verify(&expected_pk1, b"", &expected_sig1));

        // RFC 8032 §7.1 Test Vector 2 (1-byte message 0x72)
        let seed2 =
            decode_hex_32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let expected_pk2 =
            decode_hex_32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let expected_sig2 = decode_hex_64(concat!(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ));
        assert_eq!(ed25519_public_key_from_seed(&seed2), expected_pk2);
        assert_eq!(ed25519_sign(&seed2, &[0x72]), expected_sig2);
        assert!(ed25519_verify(&expected_pk2, &[0x72], &expected_sig2));

        // 1-bit tampering in signature or message fails
        let mut flipped_sig = expected_sig2;
        flipped_sig[17] ^= 0x01;
        assert!(!ed25519_verify(&expected_pk2, &[0x72], &flipped_sig));
        assert!(!ed25519_verify(&expected_pk2, &[0x73], &expected_sig2));
    }
}
