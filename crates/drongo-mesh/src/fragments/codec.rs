//! Pure, zero-I/O `XQF2` (cookie-bearing) and `XQF3` (session-MAC authenticated) UDP packet
//! fragmentation codec, 4,096-ID sliding [`FragReplayWindow`], and address helpers.

use std::net::{SocketAddr, SocketAddrV6};

use interlinked_crypto::{blake3_keyed, ct_eq};
pub use interlinked_mesh_auth::{canonical_peer_addr, is_unicast_peer};

use crate::MeshError;

/// Largest UDP payload sent as a single datagram (`1,200 B`), fitting the IPv6 minimum MTU
/// (`1,280 B`) after IP/UDP headers and common VPN/tunnel overheads.
pub const MAX_DATAGRAM_BYTES: usize = 1_200;

/// `XQF2`: fragments carrying return-routability cookies for pre-auth handshakes.
pub const FRAG_MAGIC: [u8; 4] = *b"XQF2";

/// `XQF3`: fragments authenticated per-datagram with a 16-byte session BLAKE3 MAC.
pub const FRAG_AUTH_MAGIC: [u8; 4] = *b"XQF3";

/// Fixed 32-byte fragment header:
/// `[magic(4) | cookies_or_mac(16) | message_id(8) | index(2) | count(2)]`.
pub const FRAG_HEADER_LEN: usize = 32;

/// Payload bytes carried by every non-final fragment datagram (`1,168 B`).
pub const FRAG_CHUNK_BYTES: usize = MAX_DATAGRAM_BYTES - FRAG_HEADER_LEN;

/// Unified `4 MiB` maximum fragmented transport packet payload ceiling.
pub const MAX_FRAGMENTED_PACKET_BYTES: usize = 4 * 1024 * 1024;

/// Maximum fragments permitted for one [`MAX_FRAGMENTED_PACKET_BYTES`] packet (`3,592`).
pub const MAX_FRAGMENTS: usize = MAX_FRAGMENTED_PACKET_BYTES.div_ceil(FRAG_CHUNK_BYTES);

/// Maximum concurrent incomplete reassemblies kept per sending address (`8`).
pub const MAX_PENDING_PER_PEER: usize = 8;

/// Sliding replay window size in completed `XQF3` fragment `message_id`s (`4,096` IDs = `512 B`).
pub const FRAG_REPLAY_WINDOW_IDS: u64 = 4_096;

const _: () = assert!(FRAG_HEADER_LEN == 32);
const _: () = assert!(FRAG_CHUNK_BYTES == 1_168);
const _: () = assert!(MAX_FRAGMENTS * FRAG_CHUNK_BYTES >= MAX_FRAGMENTED_PACKET_BYTES);

const XQF3_KEY_I2R_DOMAIN: &[u8] = b"drongo.mesh.xqf3.key_derive.i2r.v1";
const XQF3_KEY_R2I_DOMAIN: &[u8] = b"drongo.mesh.xqf3.key_derive.r2i.v1";
const XQF3_FRAG_MAC_DOMAIN: &[u8] = b"drongo.mesh.xqf3.frag_mac.v1";

/// Derives directional `(initiator_to_responder_key, responder_to_initiator_key)` 32-byte `XQF3`
/// per-fragment MAC keys bound to both `session_secret` and `session_id`.
#[must_use]
pub fn derive_xqf3_directional_keys(
    session_secret: &[u8; 32],
    session_id: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let mut i2r_in = Vec::with_capacity(XQF3_KEY_I2R_DOMAIN.len() + 32);
    i2r_in.extend_from_slice(XQF3_KEY_I2R_DOMAIN);
    i2r_in.extend_from_slice(session_id);
    let i2r = blake3_keyed(session_secret, &i2r_in);

    let mut r2i_in = Vec::with_capacity(XQF3_KEY_R2I_DOMAIN.len() + 32);
    r2i_in.extend_from_slice(XQF3_KEY_R2I_DOMAIN);
    r2i_in.extend_from_slice(session_id);
    let r2i = blake3_keyed(session_secret, &r2i_in);

    (i2r, r2i)
}

/// Computes the 16-byte truncated BLAKE3 keyed MAC for one `XQF3` fragment datagram.
#[must_use]
pub fn compute_frag_mac(
    frag_key: &[u8; 32],
    message_id: u64,
    index: u16,
    count: u16,
    chunk: &[u8],
) -> [u8; 16] {
    let mut input = Vec::with_capacity(XQF3_FRAG_MAC_DOMAIN.len() + 12 + chunk.len());
    input.extend_from_slice(XQF3_FRAG_MAC_DOMAIN);
    input.extend_from_slice(&message_id.to_le_bytes());
    input.extend_from_slice(&index.to_le_bytes());
    input.extend_from_slice(&count.to_le_bytes());
    input.extend_from_slice(chunk);
    let digest = blake3_keyed(frag_key, &input);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

/// Verifies framing, chunk bounds, and the 16-byte MAC of an `XQF3` authenticated fragment.
#[must_use]
pub fn verify_authenticated_fragment(datagram: &[u8], frag_key: &[u8; 32]) -> bool {
    let Some(parsed) = parse_fragment(datagram) else {
        return false;
    };
    if !parsed.is_authenticated {
        return false;
    }
    let expected = compute_frag_mac(
        frag_key,
        parsed.message_id,
        parsed.index,
        parsed.count,
        parsed.chunk,
    );
    ct_eq(&parsed.mac, &expected)
}

/// Extracts the 64-bit `message_id` from a well-formed `XQF2`/`XQF3` fragment datagram.
#[must_use]
pub fn fragment_message_id(datagram: &[u8]) -> Option<u64> {
    parse_fragment(datagram).map(|f| f.message_id)
}

/// Sliding 4,096-bit (`[u64; 64]`, `512 B` per session) replay window for completed `XQF3`
/// fragment `message_id`s, defeating on-path replay of authenticated fragments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FragReplayWindow {
    initialized: bool,
    highest: u64,
    bitmap: [u64; 64],
}

impl Default for FragReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl FragReplayWindow {
    /// Creates an empty [`FragReplayWindow`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: [0u64; 64],
        }
    }

    /// Returns `true` if `message_id` was already completed or falls behind the 4,096-ID window.
    #[must_use]
    pub const fn is_replayed(&self, message_id: u64) -> bool {
        if !self.initialized {
            return false;
        }
        let delta = message_id.wrapping_sub(self.highest) as i64;
        if delta > 0 {
            return false;
        }
        let behind = self.highest.wrapping_sub(message_id);
        if behind >= FRAG_REPLAY_WINDOW_IDS {
            return true;
        }
        let word = (behind >> 6) as usize;
        let bit = behind & 63;
        (self.bitmap[word] & (1u64 << bit)) != 0
    }

    /// Records `message_id` as completed (or expired), advancing the sliding window if newer.
    pub fn mark_completed(&mut self, message_id: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = message_id;
            self.bitmap = [0u64; 64];
            self.bitmap[0] = 1;
            return;
        }
        let delta = message_id.wrapping_sub(self.highest) as i64;
        if delta > 0 {
            self.shift_bitmap(delta as u64);
            self.highest = message_id;
        } else {
            let behind = self.highest.wrapping_sub(message_id);
            if behind < FRAG_REPLAY_WINDOW_IDS {
                self.bitmap[(behind >> 6) as usize] |= 1u64 << (behind & 63);
            }
        }
    }

    fn shift_bitmap(&mut self, shift: u64) {
        if shift >= FRAG_REPLAY_WINDOW_IDS {
            self.bitmap = [0u64; 64];
            self.bitmap[0] = 1;
            return;
        }
        let word_shift = (shift >> 6) as usize;
        let bit_shift = (shift & 63) as u32;
        for i in (0..64).rev() {
            if i < word_shift {
                self.bitmap[i] = 0;
            } else {
                let mut v = self.bitmap[i - word_shift] << bit_shift;
                if bit_shift > 0 && i > word_shift {
                    v |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
                }
                self.bitmap[i] = v;
            }
        }
        self.bitmap[0] |= 1;
    }
}

/// Pair of 8-byte return-routability cookies carried in an `XQF2` fragment header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FragmentCookies {
    pub echo: [u8; 8],
    pub ret: [u8; 8],
}

/// Validated zero-allocation view of a single `XQF2` or `XQF3` fragment datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedFragment<'a> {
    /// `true` for `XQF3` MAC-authenticated fragments, `false` for `XQF2` cookie-bearing fragments.
    pub is_authenticated: bool,
    /// Cookie pair carried in `XQF2` bytes `4..20` (zeroed for `XQF3`).
    pub cookies: FragmentCookies,
    /// 16-byte MAC carried in `XQF3` bytes `4..20` (zeroed for `XQF2`).
    pub mac: [u8; 16],
    pub message_id: u64,
    pub index: u16,
    pub count: u16,
    pub chunk: &'a [u8],
}

impl ParsedFragment<'_> {
    /// Returns `true` iff this fragment is the final chunk of its message.
    #[inline]
    #[must_use]
    pub const fn is_last(&self) -> bool {
        (self.index as usize) + 1 == (self.count as usize)
    }
}

/// Parses and validates an `XQF2` or `XQF3` fragment datagram header and chunk bounds without
/// allocating.
#[must_use]
pub fn parse_fragment(datagram: &[u8]) -> Option<ParsedFragment<'_>> {
    if datagram.len() <= FRAG_HEADER_LEN || datagram.len() > MAX_DATAGRAM_BYTES {
        return None;
    }
    let is_authenticated = if datagram[0..4] == FRAG_AUTH_MAGIC {
        true
    } else if datagram[0..4] == FRAG_MAGIC {
        false
    } else {
        return None;
    };
    let message_id = u64::from_le_bytes(datagram[20..28].try_into().ok()?);
    let index = u16::from_le_bytes(datagram[28..30].try_into().ok()?);
    let count = u16::from_le_bytes(datagram[30..32].try_into().ok()?);
    let chunk = &datagram[FRAG_HEADER_LEN..];
    if !is_valid_fragment_bounds(index, count, chunk.len()) {
        return None;
    }
    let (cookies, mac) = if is_authenticated {
        (FragmentCookies::default(), datagram[4..20].try_into().ok()?)
    } else {
        let cookies = FragmentCookies {
            echo: datagram[4..12].try_into().ok()?,
            ret: datagram[12..20].try_into().ok()?,
        };
        (cookies, [0u8; 16])
    };
    Some(ParsedFragment {
        is_authenticated,
        cookies,
        mac,
        message_id,
        index,
        count,
        chunk,
    })
}

const fn is_valid_fragment_bounds(index: u16, count: u16, chunk_len: usize) -> bool {
    let count_us = count as usize;
    let index_us = index as usize;
    let is_last = index_us + 1 == count_us;
    count_us >= 2
        && count_us <= MAX_FRAGMENTS
        && index_us < count_us
        && chunk_len > 0
        && chunk_len <= FRAG_CHUNK_BYTES
        && (is_last || chunk_len == FRAG_CHUNK_BYTES)
}

/// Encodes one `XQF2` cookie-bearing fragment datagram, returning `None` on invalid bounds.
#[must_use]
pub fn encode_xqf2_fragment(
    cookies: FragmentCookies,
    message_id: u64,
    index: u16,
    count: u16,
    chunk: &[u8],
) -> Option<Vec<u8>> {
    if !is_valid_fragment_bounds(index, count, chunk.len()) {
        return None;
    }
    let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
    d.extend_from_slice(&FRAG_MAGIC);
    d.extend_from_slice(&cookies.echo);
    d.extend_from_slice(&cookies.ret);
    d.extend_from_slice(&message_id.to_le_bytes());
    d.extend_from_slice(&index.to_le_bytes());
    d.extend_from_slice(&count.to_le_bytes());
    d.extend_from_slice(chunk);
    Some(d)
}

/// Encodes one `XQF3` MAC-authenticated fragment datagram, returning `None` on invalid bounds.
#[must_use]
pub fn encode_xqf3_fragment(
    frag_key: &[u8; 32],
    message_id: u64,
    index: u16,
    count: u16,
    chunk: &[u8],
) -> Option<Vec<u8>> {
    if !is_valid_fragment_bounds(index, count, chunk.len()) {
        return None;
    }
    let mac = compute_frag_mac(frag_key, message_id, index, count, chunk);
    let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
    d.extend_from_slice(&FRAG_AUTH_MAGIC);
    d.extend_from_slice(&mac);
    d.extend_from_slice(&message_id.to_le_bytes());
    d.extend_from_slice(&index.to_le_bytes());
    d.extend_from_slice(&count.to_le_bytes());
    d.extend_from_slice(chunk);
    Some(d)
}

/// Splits an encoded packet into `XQF2` cookie-bearing fragment datagrams (returning `[packet]`
/// unchanged when it fits in a single [`MAX_DATAGRAM_BYTES`] datagram).
pub fn fragment_packet_xqf2(
    message_id: u64,
    cookies: FragmentCookies,
    packet: &[u8],
) -> Result<Vec<Vec<u8>>, MeshError> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        return Ok(vec![packet.to_vec()]);
    }
    if packet.len() > MAX_FRAGMENTED_PACKET_BYTES {
        return Err(MeshError::PacketTooLarge {
            len: packet.len(),
            max: MAX_FRAGMENTED_PACKET_BYTES,
        });
    }
    let count = packet.len().div_ceil(FRAG_CHUNK_BYTES) as u16;
    Ok(packet
        .chunks(FRAG_CHUNK_BYTES)
        .enumerate()
        .map(|(i, chunk)| {
            let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
            d.extend_from_slice(&FRAG_MAGIC);
            d.extend_from_slice(&cookies.echo);
            d.extend_from_slice(&cookies.ret);
            d.extend_from_slice(&message_id.to_le_bytes());
            d.extend_from_slice(&(i as u16).to_le_bytes());
            d.extend_from_slice(&count.to_le_bytes());
            d.extend_from_slice(chunk);
            d
        })
        .collect())
}

/// Splits an encoded packet into `XQF3` session-authenticated fragment datagrams (returning
/// `[packet]` unchanged when it fits in a single [`MAX_DATAGRAM_BYTES`] datagram).
pub fn fragment_packet_xqf3(
    message_id: u64,
    frag_key: &[u8; 32],
    packet: &[u8],
) -> Result<Vec<Vec<u8>>, MeshError> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        return Ok(vec![packet.to_vec()]);
    }
    if packet.len() > MAX_FRAGMENTED_PACKET_BYTES {
        return Err(MeshError::PacketTooLarge {
            len: packet.len(),
            max: MAX_FRAGMENTED_PACKET_BYTES,
        });
    }
    let count = packet.len().div_ceil(FRAG_CHUNK_BYTES) as u16;
    Ok(packet
        .chunks(FRAG_CHUNK_BYTES)
        .enumerate()
        .map(|(i, chunk)| {
            let idx = i as u16;
            let mac = compute_frag_mac(frag_key, message_id, idx, count, chunk);
            let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
            d.extend_from_slice(&FRAG_AUTH_MAGIC);
            d.extend_from_slice(&mac);
            d.extend_from_slice(&message_id.to_le_bytes());
            d.extend_from_slice(&idx.to_le_bytes());
            d.extend_from_slice(&count.to_le_bytes());
            d.extend_from_slice(chunk);
            d
        })
        .collect())
}

/// Formats `peer` for a dual-stack IPv6 socket (mapping IPv4 to `::ffff:a.b.c.d`) or IPv4 socket.
#[must_use]
pub fn wire_peer_addr(socket_is_ipv6: bool, peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(v4) if socket_is_ipv6 => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        other => other,
    }
}
