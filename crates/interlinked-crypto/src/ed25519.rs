//! Pure-Rust zero-dependency RFC 8032 Ed25519 digital signatures over `GF(2^255 - 19)`
//! extended twisted Edwards coordinates (`(X : Y : Z : T)` with `X * Y = Z * T`) and
//! shared RFC 7748 X25519 Montgomery ladder arithmetic.

use crate::aead::ct_eq;
use crate::kdf::zeroize_slice;
use crate::sha512::{sha512_bytes, sha512_parts};

const MASK51: u64 = (1u64 << 51) - 1;
const TWO_P: [u64; 5] = [
    0x000f_ffff_ffff_ffda,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
    0x000f_ffff_ffff_fffe,
];

const L_LOW: u128 = 27_742_317_777_372_353_535_851_937_790_883_648_493_u128;
const L_WORDS: [u64; 5] = [
    L_LOW as u64,
    (L_LOW >> 64) as u64,
    0,
    1u64 << 60, // 2^252
    0,
];

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);

#[inline]
const fn fe_from_u64(v: u64) -> Fe {
    Fe([v & MASK51, v >> 51, 0, 0, 0])
}

#[inline]
fn load_le64(s: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&s[..8]);
    u64::from_le_bytes(b)
}

fn fe_from_bytes(bytes: &[u8; 32]) -> Fe {
    Fe([
        load_le64(&bytes[0..8]) & MASK51,
        (load_le64(&bytes[6..14]) >> 3) & MASK51,
        (load_le64(&bytes[12..20]) >> 6) & MASK51,
        (load_le64(&bytes[19..27]) >> 1) & MASK51,
        (load_le64(&bytes[24..32]) >> 12) & MASK51,
    ])
}

fn fe_carry(mut l: [u64; 5]) -> Fe {
    for i in 0..4 {
        let c = l[i] >> 51;
        l[i] &= MASK51;
        l[i + 1] += c;
    }
    let c4 = l[4] >> 51;
    l[4] &= MASK51;
    l[0] += c4 * 19;
    let c0 = l[0] >> 51;
    l[0] &= MASK51;
    l[1] += c0;
    Fe(l)
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut l = fe_carry(a.0).0;
    for i in 0..4 {
        let c = l[i] >> 51;
        l[i] &= MASK51;
        l[i + 1] += c;
    }
    let c4 = l[4] >> 51;
    l[4] &= MASK51;
    l[0] += c4 * 19;

    let mut q = (l[0] + 19) >> 51;
    q = (l[1] + q) >> 51;
    q = (l[2] + q) >> 51;
    q = (l[3] + q) >> 51;
    q = (l[4] + q) >> 51;

    l[0] += 19 * q;
    for i in 0..4 {
        let c = l[i] >> 51;
        l[i] &= MASK51;
        l[i + 1] += c;
    }
    l[4] &= MASK51;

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

#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    fe_carry([
        a.0[0] + b.0[0],
        a.0[1] + b.0[1],
        a.0[2] + b.0[2],
        a.0[3] + b.0[3],
        a.0[4] + b.0[4],
    ])
}

#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    fe_carry([
        a.0[0] + TWO_P[0] - b.0[0],
        a.0[1] + TWO_P[1] - b.0[1],
        a.0[2] + TWO_P[2] - b.0[2],
        a.0[3] + TWO_P[3] - b.0[3],
        a.0[4] + TWO_P[4] - b.0[4],
    ])
}

#[inline]
fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&FE_ZERO, a)
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let [a0, a1, a2, a3, a4] = a.0.map(u128::from);
    let [b0, b1, b2, b3, b4] = b.0.map(u128::from);
    let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);

    let r0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut r1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let mut r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mask = u128::from(MASK51);
    r1 += r0 >> 51;
    let l0 = (r0 & mask) as u64;
    r2 += r1 >> 51;
    let l1 = (r1 & mask) as u64;
    r3 += r2 >> 51;
    let l2 = (r2 & mask) as u64;
    r4 += r3 >> 51;
    let l3 = (r3 & mask) as u64;
    let c4 = (r4 >> 51) as u64;
    let l4 = (r4 & mask) as u64;

    let n0 = l0 + c4 * 19;
    Fe([n0 & MASK51, l1 + (n0 >> 51), l2, l3, l4])
}

#[inline]
fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

#[inline]
fn fe_cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = std::hint::black_box(0u64.wrapping_sub(swap & 1));
    for i in 0..5 {
        let diff = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= diff;
        b.0[i] ^= diff;
    }
}

fn fe_pow_bytes_le(base: &Fe, exp_le: &[u8; 32], top_bit: usize) -> Fe {
    let mut acc = FE_ONE;
    for bit_idx in (0..=top_bit).rev() {
        acc = fe_sq(&acc);
        let bit = u64::from((exp_le[bit_idx / 8] >> (bit_idx % 8)) & 1);
        let mut prod = fe_mul(&acc, base);
        fe_cswap(bit, &mut acc, &mut prod);
    }
    acc
}

fn fe_inv(z: &Fe) -> Fe {
    let mut exp = [0xffu8; 32];
    exp[0] = 0xeb; // 2^255 - 21
    exp[31] = 0x7f;
    fe_pow_bytes_le(z, &exp, 254)
}

fn fe_pow_252_minus_2(z: &Fe) -> Fe {
    let mut exp = [0xffu8; 32];
    exp[0] = 0xfe; // 2^252 - 2
    exp[31] = 0x0f;
    fe_pow_bytes_le(z, &exp, 251)
}

fn fe_sqrt_m1() -> Fe {
    let mut exp = [0xffu8; 32];
    exp[0] = 0xfb; // 2^253 - 5
    exp[31] = 0x1f;
    fe_pow_bytes_le(&fe_from_u64(2), &exp, 252)
}

// ============================================================================
// RFC 7748 X25519 Montgomery Ladder (shared with Hybrid KEM)
// ============================================================================

/// Canonical low-order Curve25519 (and quadratic-twist) u-coordinates `< 2^255 - 19`.
pub const X25519_LOW_ORDER_POINTS: [[u8; 32]; 5] = [
    [0u8; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
];

/// Returns `true` iff `bytes` is a canonical (`< 2^255 - 19`, bit 255 clear) Curve25519
/// u-coordinate outside [`X25519_LOW_ORDER_POINTS`].
#[must_use]
pub fn is_canonical_high_order_x25519_point(bytes: &[u8; 32]) -> bool {
    if (bytes[31] & 0x80) != 0 {
        return false;
    }
    if bytes[31] == 0x7f && bytes[1..31].iter().all(|&b| b == 0xff) && bytes[0] >= 0xed {
        return false;
    }
    !X25519_LOW_ORDER_POINTS.contains(bytes)
}

/// Checked RFC 7748 X25519 scalar multiplication rejecting non-canonical encodings, low-order
/// torsion points, and all-zero shared secrets.
#[must_use]
pub fn x25519_checked(scalar: &[u8; 32], point: &[u8; 32]) -> Option<[u8; 32]> {
    if !is_canonical_high_order_x25519_point(point) {
        return None;
    }
    let out = x25519_scalarmult(scalar, point);
    if crate::aead::ct_eq(&out, &[0u8; 32]) {
        return None;
    }
    Some(out)
}

#[inline]
pub(crate) fn clamp_x25519_scalar(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

pub(crate) fn x25519_scalarmult(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = clamp_x25519_scalar(*scalar);
    let mut u_masked = *u_bytes;
    u_masked[31] &= 0x7f;
    let x_1 = fe_from_bytes(&u_masked);
    let mut x_2 = FE_ONE;
    let mut z_2 = FE_ZERO;
    let mut x_3 = x_1;
    let mut z_3 = FE_ONE;
    let mut swap = 0u64;
    let a24 = fe_from_u64(121_665);

    for t in (0..255usize).rev() {
        let k_t = u64::from((k[t / 8] >> (t % 8)) & 1);
        swap ^= k_t;
        fe_cswap(swap, &mut x_2, &mut x_3);
        fe_cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = fe_add(&x_2, &z_2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x_2, &z_2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x_3, &z_3);
        let d = fe_sub(&x_3, &z_3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);

        x_3 = fe_sq(&fe_add(&da, &cb));
        z_3 = fe_mul(&x_1, &fe_sq(&fe_sub(&da, &cb)));
        x_2 = fe_mul(&aa, &bb);
        z_2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
    }
    fe_cswap(swap, &mut x_2, &mut x_3);
    fe_cswap(swap, &mut z_2, &mut z_3);
    zeroize_slice(&mut k);

    fe_to_bytes(&fe_mul(&x_2, &fe_inv(&z_2)))
}

pub(crate) fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_scalarmult(scalar, &base)
}

// ============================================================================
// Extended Twisted Edwards Coordinates & Mod-`l` Scalar Arithmetic
// ============================================================================

#[derive(Clone, Copy)]
struct EdPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

const ED_IDENTITY: EdPoint = EdPoint {
    x: FE_ZERO,
    y: FE_ONE,
    z: FE_ONE,
    t: FE_ZERO,
};

fn ed_d() -> Fe {
    fe_neg(&fe_mul(
        &fe_from_u64(121_665),
        &fe_inv(&fe_from_u64(121_666)),
    ))
}

fn ed_add(p: &EdPoint, q: &EdPoint, two_d: &Fe) -> EdPoint {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&p.t, two_d), &q.t);
    let z2 = fe_add(&q.z, &q.z);
    let d = fe_mul(&p.z, &z2);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    EdPoint {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

fn ed_cswap_point(swap: u64, a: &mut EdPoint, b: &mut EdPoint) {
    fe_cswap(swap, &mut a.x, &mut b.x);
    fe_cswap(swap, &mut a.y, &mut b.y);
    fe_cswap(swap, &mut a.z, &mut b.z);
    fe_cswap(swap, &mut a.t, &mut b.t);
}

fn ed_scalarmult(base: &EdPoint, scalar_le: &[u8; 32]) -> EdPoint {
    let d = ed_d();
    let two_d = fe_add(&d, &d);
    let mut acc = ED_IDENTITY;
    for bit_idx in (0..256usize).rev() {
        acc = ed_add(&acc, &acc, &two_d);
        let mut added = ed_add(&acc, base, &two_d);
        let bit = u64::from((scalar_le[bit_idx / 8] >> (bit_idx % 8)) & 1);
        ed_cswap_point(bit, &mut acc, &mut added);
    }
    acc
}

fn ed_compress(p: &EdPoint) -> [u8; 32] {
    let z_inv = fe_inv(&p.z);
    let x_bytes = fe_to_bytes(&fe_mul(&p.x, &z_inv));
    let mut y_bytes = fe_to_bytes(&fe_mul(&p.y, &z_inv));
    y_bytes[31] |= (x_bytes[0] & 1) << 7;
    y_bytes
}

fn ed_decompress(bytes: &[u8; 32]) -> Option<EdPoint> {
    let x_sign = (bytes[31] >> 7) & 1;
    let mut y_canonical = *bytes;
    y_canonical[31] &= 0x7f;
    let y = fe_from_bytes(&y_canonical);
    if !ct_eq(&fe_to_bytes(&y), &y_canonical) {
        return None;
    }

    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &FE_ONE);
    let v = fe_add(&fe_mul(&ed_d(), &y2), &FE_ONE);
    let ratio = fe_mul(&u, &fe_inv(&v));
    let ratio_bytes = fe_to_bytes(&ratio);

    let mut x = fe_pow_252_minus_2(&ratio);
    if !ct_eq(&fe_to_bytes(&fe_sq(&x)), &ratio_bytes) {
        x = fe_mul(&x, &fe_sqrt_m1());
        if !ct_eq(&fe_to_bytes(&fe_sq(&x)), &ratio_bytes) {
            return None;
        }
    }

    let x_bytes = fe_to_bytes(&x);
    if ct_eq(&x_bytes, &[0u8; 32]) && x_sign == 1 {
        return None;
    }
    if (x_bytes[0] & 1) != x_sign {
        x = fe_neg(&x);
    }
    Some(EdPoint {
        x,
        y,
        z: FE_ONE,
        t: fe_mul(&x, &y),
    })
}

fn ed_basepoint() -> EdPoint {
    let by = fe_to_bytes(&fe_mul(&fe_from_u64(4), &fe_inv(&fe_from_u64(5))));
    ed_decompress(&by).unwrap_or(ED_IDENTITY)
}

fn ed_is_small_order(p: &EdPoint) -> bool {
    let d = ed_d();
    let two_d = fe_add(&d, &d);
    let p2 = ed_add(p, p, &two_d);
    let p4 = ed_add(&p2, &p2, &two_d);
    let p8 = ed_add(&p4, &p4, &two_d);
    ct_eq(&ed_compress(&p8), &ed_compress(&ED_IDENTITY))
}

fn sc_gte_l(w: &[u64; 5]) -> bool {
    for i in (0..5).rev() {
        if w[i] != L_WORDS[i] {
            return w[i] > L_WORDS[i];
        }
    }
    true
}

fn sc_sub_l_if_needed(w: &mut [u64; 5]) {
    let mut diff = [0u64; 5];
    let mut borrow = 0u64;
    for i in 0..5 {
        let (d1, b1) = w[i].overflowing_sub(L_WORDS[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u64::from(b1) + u64::from(b2);
    }
    let mask = borrow.wrapping_sub(1);
    for i in 0..5 {
        w[i] = (diff[i] & mask) | (w[i] & !mask);
    }
}

fn sc_reduce_le(bytes: &[u8]) -> [u8; 32] {
    let mut rem = [0u64; 5];
    for &byte in bytes.iter().rev() {
        for shift in (0..8).rev() {
            let bit = u64::from((byte >> shift) & 1);
            let mut carry = bit;
            for limb in &mut rem {
                let next = (*limb << 1) | carry;
                carry = *limb >> 63;
                *limb = next;
            }
            sc_sub_l_if_needed(&mut rem);
        }
    }
    let mut out = [0u8; 32];
    for (chunk, &limb) in out.as_chunks_mut::<8>().0.iter_mut().zip(rem[..4].iter()) {
        *chunk = limb.to_le_bytes();
    }
    rem.fill(std::hint::black_box(0));
    out
}

fn sc_is_canonical(s: &[u8; 32]) -> bool {
    let mut w = [0u64; 5];
    for (dst, chunk) in w[..4].iter_mut().zip(s.as_chunks::<8>().0) {
        *dst = u64::from_le_bytes(*chunk);
    }
    !sc_gte_l(&w)
}

fn sc_mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let mut aw = [0u64; 4];
    let mut bw = [0u64; 4];
    let mut prod = [0u64; 8];
    for i in 0..4 {
        aw[i] = load_le64(&a[i * 8..]);
        bw[i] = load_le64(&b[i * 8..]);
        prod[i] = load_le64(&c[i * 8..]);
    }
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let acc = u128::from(prod[i + j]) + u128::from(aw[i]) * u128::from(bw[j]) + carry;
            prod[i + j] = acc as u64;
            carry = acc >> 64;
        }
        prod[i + 4] = prod[i + 4].wrapping_add(carry as u64);
    }
    let mut wide = [0u8; 64];
    for (chunk, &limb) in wide.as_chunks_mut::<8>().0.iter_mut().zip(prod.iter()) {
        *chunk = limb.to_le_bytes();
    }
    let reduced = sc_reduce_le(&wide);
    aw.fill(std::hint::black_box(0));
    bw.fill(std::hint::black_box(0));
    prod.fill(std::hint::black_box(0));
    zeroize_slice(&mut wide);
    reduced
}

fn expand_ed25519_seed(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut h = sha512_bytes(seed);
    let mut s_clamped = [0u8; 32];
    s_clamped.copy_from_slice(&h[0..32]);
    s_clamped = clamp_x25519_scalar(s_clamped);
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&h[32..64]);
    zeroize_slice(&mut h);
    let pubkey = ed_compress(&ed_scalarmult(&ed_basepoint(), &s_clamped));
    (s_clamped, prefix, pubkey)
}

/// Derives the 32-byte RFC 8032 Ed25519 compressed public key from a 32-byte secret `seed`.
#[must_use]
pub fn ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let (mut s_clamped, mut prefix, pubkey) = expand_ed25519_seed(seed);
    zeroize_slice(&mut s_clamped);
    zeroize_slice(&mut prefix);
    pubkey
}

/// Signs `msg` deterministically under 32-byte RFC 8032 `seed`, returning a 64-byte `(R || S)`
/// Ed25519 signature.
#[must_use]
pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let (mut s_clamped, mut prefix, pubkey) = expand_ed25519_seed(seed);
    let mut r_wide = sha512_parts(&[&prefix, msg]);
    let mut r_scalar = sc_reduce_le(&r_wide);
    let r_bytes = ed_compress(&ed_scalarmult(&ed_basepoint(), &r_scalar));

    let k_wide = sha512_parts(&[&r_bytes, &pubkey, msg]);
    let k_scalar = sc_reduce_le(&k_wide);
    let mut s_mod_l = sc_reduce_le(&s_clamped);
    let s_bytes = sc_mul_add(&k_scalar, &s_mod_l, &r_scalar);

    zeroize_slice(&mut s_clamped);
    zeroize_slice(&mut prefix);
    zeroize_slice(&mut r_wide);
    zeroize_slice(&mut r_scalar);
    zeroize_slice(&mut s_mod_l);

    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    sig
}

/// Verifies a 64-byte RFC 8032 Ed25519 signature `sig` over `msg` against 32-byte `pubkey`,
/// enforcing canonical `S < l`, canonical point encodings, and rejecting small-order public keys.
#[must_use]
pub fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[0..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..64]);

    if !sc_is_canonical(&s_bytes) {
        return false;
    }
    let Some(a_point) = ed_decompress(pubkey) else {
        return false;
    };
    if ed_is_small_order(&a_point) {
        return false;
    }
    let Some(r_point) = ed_decompress(&r_bytes) else {
        return false;
    };

    let k_wide = sha512_parts(&[&r_bytes, pubkey, msg]);
    let k_scalar = sc_reduce_le(&k_wide);

    let lhs = ed_scalarmult(&ed_basepoint(), &s_bytes);
    let ka = ed_scalarmult(&a_point, &k_scalar);
    let d = ed_d();
    let two_d = fe_add(&d, &d);
    let rhs = ed_add(&r_point, &ka, &two_d);
    ct_eq(&ed_compress(&lhs), &ed_compress(&rhs))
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

    fn decode_hex_32(s: &str) -> [u8; 32] {
        decode_hex(s).try_into().unwrap()
    }

    fn decode_hex_64(s: &str) -> [u8; 64] {
        decode_hex(s).try_into().unwrap()
    }

    #[test]
    fn rfc8032_section_7_1_test_vector_1_and_2() {
        // RFC 8032 §7.1 TEST 1 (empty message "")
        let seed1 =
            decode_hex_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let expected_pk1 =
            decode_hex_32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let expected_sig1 = decode_hex_64(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );

        let pk1 = ed25519_public_key(&seed1);
        assert_eq!(pk1, expected_pk1);
        let sig1 = ed25519_sign(&seed1, b"");
        assert_eq!(sig1, expected_sig1);
        assert!(ed25519_verify(&pk1, b"", &sig1));

        // RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        let seed2 =
            decode_hex_32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let expected_pk2 =
            decode_hex_32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let expected_sig2 = decode_hex_64(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );

        let pk2 = ed25519_public_key(&seed2);
        assert_eq!(pk2, expected_pk2);
        let sig2 = ed25519_sign(&seed2, &[0x72]);
        assert_eq!(sig2, expected_sig2);
        assert!(ed25519_verify(&pk2, &[0x72], &sig2));
    }

    #[test]
    fn ed25519_rejects_bit_flips_wrong_message_non_canonical_s_and_small_order_pk() {
        let seed =
            decode_hex_32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let msg = [0xaf, 0x82];
        let pk = ed25519_public_key(&seed);
        let sig = ed25519_sign(&seed, &msg);
        assert!(ed25519_verify(&pk, &msg, &sig));
        assert!(!ed25519_verify(&pk, &[0xaf, 0x83], &sig));

        // Every single byte position in 64-byte signature rejects single-bit flips
        for idx in 0..64 {
            let mut tampered = sig;
            tampered[idx] ^= 0x01;
            assert!(
                !ed25519_verify(&pk, &msg, &tampered),
                "signature bit-flip at byte {idx} must fail verification"
            );
        }

        // Non-canonical S >= l (all 0xff in S) must fail
        let mut non_canonical = sig;
        non_canonical[32..64].fill(0xff);
        assert!(!ed25519_verify(&pk, &msg, &non_canonical));

        // Identity point [1, 0, ..., 0] is small-order and must be rejected as public key
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 1;
        assert!(!ed25519_verify(&identity_pk, &msg, &sig));
    }

    #[test]
    fn rfc7748_x25519_vector_holds() {
        let scalar =
            decode_hex_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = decode_hex_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let expected =
            decode_hex_32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519_scalarmult(&scalar, &u), expected);
        assert!(is_canonical_high_order_x25519_point(&u));
        assert_eq!(x25519_checked(&scalar, &u), Some(expected));

        for pt in &X25519_LOW_ORDER_POINTS {
            assert!(!is_canonical_high_order_x25519_point(pt));
            assert_eq!(x25519_checked(&scalar, pt), None);
        }
        let mut non_canon_p = [0xffu8; 32];
        non_canon_p[0] = 0xed;
        non_canon_p[31] = 0x7f;
        assert!(!is_canonical_high_order_x25519_point(&non_canon_p));
        let mut high_bit = u;
        high_bit[31] |= 0x80;
        assert!(!is_canonical_high_order_x25519_point(&high_bit));
    }
}
