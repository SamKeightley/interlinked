//! Tier-1 & Tier-2 P2P discovery primitives:
//! - LAN authenticated UDP multicast beacon codec (`239.255.73.76:7376`)
//! - RFC 5389 STUN Binding Request (`magic cookie 0x2112A442`) & `XOR-MAPPED-ADDRESS` (`0x0020`)
//!   response parser (`stun.cloudflare.com:3478`)
//! - Kademlia 256-bit XOR DHT routing table (`alpha = 3`, `K = 20`) enforcing `/24` IPv4 and
//!   `/56` IPv6 [`SubnetBucket`] **Eclipse Guards** (`DRG-05`)

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use interlinked_crypto::{AgilePeerKeypair, blake3_hash, ct_eq, verify_ed25519_discovery};
use interlinked_identity::IdentityNode;

use crate::MeshError;

/// Tier-1 LAN discovery IPv4 link-scoped multicast group (`239.255.73.76`).
pub const LAN_MULTICAST_IPV4: Ipv4Addr = Ipv4Addr::new(239, 255, 73, 76);

/// Default UDP port for Drongo LAN multicast rendezvous beacons.
pub const LAN_MULTICAST_PORT: u16 = 7376;

/// Default public Tier-2 STUN reflexive endpoint (`stun.cloudflare.com:3478`).
pub const DEFAULT_STUN_ENDPOINT: &str = "stun.cloudflare.com:3478";

/// RFC 5389 fixed 32-bit STUN magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

/// RFC 5389 STUN Binding Request message type (`0x0001`).
pub const STUN_BINDING_REQUEST: u16 = 0x0001;

/// RFC 5389 STUN Binding Success Response message type (`0x0101`).
pub const STUN_BINDING_SUCCESS_RESPONSE: u16 = 0x0101;

/// RFC 5389 fallback `MAPPED-ADDRESS` attribute type (`0x0001`).
pub const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;

/// RFC 5389 `XOR-MAPPED-ADDRESS` attribute type (`0x0020`).
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Kademlia parallel lookup concurrency parameter (`alpha = 3`).
pub const KADEMLIA_ALPHA: usize = 3;

/// Kademlia per-bucket maximum contact capacity (`K = 20`).
pub const KADEMLIA_K: usize = 20;

/// Maximum contacts sharing the same `/24` IPv4 or `/56` IPv6 [`SubnetBucket`] inside one k-bucket.
pub const MAX_BUCKET_CONTACTS_PER_SUBNET: usize = 2;

/// Maximum contacts sharing the same `/24` IPv4 or `/56` IPv6 [`SubnetBucket`] across the entire
/// 256-bucket routing table (`DRG-05` global Sybil/Eclipse cap).
pub const MAX_GLOBAL_CONTACTS_PER_SUBNET: usize = 8;

/// Consecutive failed probes after which an incumbent k-bucket contact becomes evictable.
pub const K_BUCKET_EVICT_FAILURES: u32 = 3;

const LAN_BEACON_MAGIC: [u8; 4] = *b"DMLB";
const LAN_BEACON_DOMAIN: &[u8] = b"drongo.mesh.lan_beacon.v2";
const LAN_BEACON_UNSIGNED_LEN: usize = 4 + 32 + 32 + 32 + 32 + 2 + 8 + 8 + 8; // 158 bytes
const LAN_BEACON_WIRE_LEN: usize = LAN_BEACON_UNSIGNED_LEN + 64; // 222 bytes (single UDP datagram)

/// Signed single-datagram link-local UDP multicast discovery beacon for `< 1 ms` LAN peer
/// rendezvous. Carries `ed25519_pk` + `pq_pk_commitment` (`BLAKE3` commitment to the full
/// `1,952 B` `ML-DSA-65` key) signed via domain-separated Ed25519 discovery auth; full hybrid
/// `ML-DSA-65 + ML-KEM-768` mutual authentication occurs in `HandshakePacketV4`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanBeacon {
    pub repo_id: [u8; 32],
    pub peer_key_id: [u8; 32],
    pub ed25519_pk: [u8; 32],
    pub pq_pk_commitment: [u8; 32],
    pub listen_port: u16,
    pub timestamp_ms: u64,
    pub checkpoints_fp: u64,
    pub ops_fp: u64,
    pub signature: [u8; 64],
}

impl LanBeacon {
    fn unsigned_bytes(&self) -> [u8; LAN_BEACON_UNSIGNED_LEN] {
        let mut buf = [0u8; LAN_BEACON_UNSIGNED_LEN];
        buf[0..4].copy_from_slice(&LAN_BEACON_MAGIC);
        buf[4..36].copy_from_slice(&self.repo_id);
        buf[36..68].copy_from_slice(&self.peer_key_id);
        buf[68..100].copy_from_slice(&self.ed25519_pk);
        buf[100..132].copy_from_slice(&self.pq_pk_commitment);
        buf[132..134].copy_from_slice(&self.listen_port.to_le_bytes());
        buf[134..142].copy_from_slice(&self.timestamp_ms.to_le_bytes());
        buf[142..150].copy_from_slice(&self.checkpoints_fp.to_le_bytes());
        buf[150..158].copy_from_slice(&self.ops_fp.to_le_bytes());
        buf
    }

    /// Creates and signs a single-datagram LAN multicast beacon for `repo_id`.
    #[must_use]
    pub fn sign(
        repo_id: [u8; 32],
        listen_port: u16,
        timestamp_ms: u64,
        fingerprints: (u64, u64),
        kp: &AgilePeerKeypair,
    ) -> Self {
        let id = kp.identity();
        let mut beacon = Self {
            repo_id,
            peer_key_id: id.key_id,
            ed25519_pk: id.sign_pub.ed25519_bytes(),
            pq_pk_commitment: id.sign_pub.ml_dsa65_commitment(),
            listen_port,
            timestamp_ms,
            checkpoints_fp: fingerprints.0,
            ops_fp: fingerprints.1,
            signature: [0u8; 64],
        };
        let unsigned = beacon.unsigned_bytes();
        beacon.signature = kp
            .sign_secret_key()
            .sign_ed25519_discovery(LAN_BEACON_DOMAIN, &unsigned);
        beacon
    }

    /// Serializes this signed beacon into a fixed `222`-byte single-datagram payload.
    #[must_use]
    pub fn encode(&self) -> [u8; LAN_BEACON_WIRE_LEN] {
        let mut out = [0u8; LAN_BEACON_WIRE_LEN];
        out[..LAN_BEACON_UNSIGNED_LEN].copy_from_slice(&self.unsigned_bytes());
        out[LAN_BEACON_UNSIGNED_LEN..].copy_from_slice(&self.signature);
        out
    }

    /// Decodes a `222`-byte LAN multicast datagram, verifying timestamp freshness (`max_skew_ms`),
    /// non-zero port, and discovery signature bound to `pq_pk_commitment`.
    pub fn decode_and_verify(
        datagram: &[u8],
        now_ms: u64,
        max_skew_ms: u64,
    ) -> Result<Self, MeshError> {
        if datagram.len() != LAN_BEACON_WIRE_LEN || datagram[0..4] != LAN_BEACON_MAGIC {
            return Err(MeshError::MalformedBeacon);
        }
        let mut repo_id = [0u8; 32];
        repo_id.copy_from_slice(&datagram[4..36]);
        let mut peer_key_id = [0u8; 32];
        peer_key_id.copy_from_slice(&datagram[36..68]);
        let mut ed25519_pk = [0u8; 32];
        ed25519_pk.copy_from_slice(&datagram[68..100]);
        let mut pq_pk_commitment = [0u8; 32];
        pq_pk_commitment.copy_from_slice(&datagram[100..132]);
        let listen_port = u16::from_le_bytes([datagram[132], datagram[133]]);
        if listen_port == 0 {
            return Err(MeshError::MalformedBeacon);
        }

        let mut ts_b = [0u8; 8];
        ts_b.copy_from_slice(&datagram[134..142]);
        let timestamp_ms = u64::from_le_bytes(ts_b);
        if now_ms.abs_diff(timestamp_ms) > max_skew_ms {
            return Err(MeshError::BeaconTimestampSkew);
        }

        let mut cfp_b = [0u8; 8];
        cfp_b.copy_from_slice(&datagram[142..150]);
        let mut ofp_b = [0u8; 8];
        ofp_b.copy_from_slice(&datagram[150..158]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&datagram[LAN_BEACON_UNSIGNED_LEN..LAN_BEACON_WIRE_LEN]);

        if !verify_ed25519_discovery(
            &ed25519_pk,
            &pq_pk_commitment,
            LAN_BEACON_DOMAIN,
            &datagram[..LAN_BEACON_UNSIGNED_LEN],
            &signature,
        ) {
            return Err(MeshError::InvalidSignature("LAN multicast beacon"));
        }

        Ok(Self {
            repo_id,
            peer_key_id,
            ed25519_pk,
            pq_pk_commitment,
            listen_port,
            timestamp_ms,
            checkpoints_fp: u64::from_le_bytes(cfp_b),
            ops_fp: u64::from_le_bytes(ofp_b),
            signature,
        })
    }

    /// Checks whether both the beacon's `ed25519_pk` and `pq_pk_commitment` match an authorized
    /// signer in `identity` at `now_ms`.
    pub fn verify_authorized(&self, identity: &IdentityNode, now_ms: u64) -> Result<(), MeshError> {
        let Some(expected_pk) = identity.resolve_authorized_signer(&self.peer_key_id, now_ms)
        else {
            return Err(MeshError::UnauthorizedPeer);
        };
        if !ct_eq(&expected_pk.ed25519_bytes(), &self.ed25519_pk)
            || !ct_eq(&expected_pk.ml_dsa65_commitment(), &self.pq_pk_commitment)
        {
            return Err(MeshError::UnauthorizedPeer);
        }
        Ok(())
    }
}

/// Encodes a 20-byte RFC 5389 STUN Binding Request header carrying magic cookie `0x2112A442`
/// and 96-bit transaction identifier `tx_id`.
#[must_use]
pub fn build_stun_binding_request(tx_id: &[u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(tx_id);
    pkt
}

/// Parses an RFC 5389 STUN Binding Success Response (`0x0101`), validating the `0x2112A442`
/// magic cookie and `expected_tx_id` before extracting `XOR-MAPPED-ADDRESS` (`0x0020`, preferred)
/// or fallback `MAPPED-ADDRESS` (`0x0001`).
pub fn parse_stun_binding_response(
    packet: &[u8],
    expected_tx_id: &[u8; 12],
) -> Result<SocketAddr, MeshError> {
    if packet.len() < 20 || (packet[0] & 0xc0) != 0 {
        return Err(MeshError::MalformedStunPacket(
            "invalid 20-byte STUN header",
        ));
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != STUN_BINDING_SUCCESS_RESPONSE {
        return Err(MeshError::MalformedStunPacket(
            "unexpected STUN message type",
        ));
    }
    let msg_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if !msg_len.is_multiple_of(4) || 20 + msg_len > packet.len() {
        return Err(MeshError::MalformedStunPacket(
            "invalid STUN message length",
        ));
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(MeshError::MalformedStunPacket("STUN magic cookie mismatch"));
    }
    if !ct_eq(&packet[8..20], expected_tx_id) {
        return Err(MeshError::StunTransactionMismatch);
    }

    scan_stun_attributes(&packet[20..20 + msg_len], expected_tx_id)
}

fn scan_stun_attributes(
    mut attrs: &[u8],
    expected_tx_id: &[u8; 12],
) -> Result<SocketAddr, MeshError> {
    let mut xor_mapped: Option<SocketAddr> = None;
    let mut plain_mapped: Option<SocketAddr> = None;

    while !attrs.is_empty() {
        if attrs.len() < 4 {
            return Err(MeshError::MalformedStunPacket("truncated STUN attribute"));
        }
        let attr_type = u16::from_be_bytes([attrs[0], attrs[1]]);
        let attr_len = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        let padded_len = attr_len.div_ceil(4) * 4;
        if 4 + attr_len > attrs.len() {
            return Err(MeshError::MalformedStunPacket(
                "STUN attribute exceeds message",
            ));
        }
        let val = &attrs[4..4 + attr_len];
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS {
            xor_mapped = Some(decode_stun_address_attr(val, expected_tx_id, true)?);
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && plain_mapped.is_none() {
            plain_mapped = Some(decode_stun_address_attr(val, expected_tx_id, false)?);
        }
        attrs = attrs.get(4 + padded_len..).unwrap_or(&[]);
    }

    xor_mapped
        .or(plain_mapped)
        .ok_or(MeshError::MissingStunMappedAddress)
}

fn decode_stun_address_attr(
    val: &[u8],
    tx_id: &[u8; 12],
    xor_mode: bool,
) -> Result<SocketAddr, MeshError> {
    if val.len() < 4 {
        return Err(MeshError::MalformedStunPacket("short address attribute"));
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor_mode {
        raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
    } else {
        raw_port
    };

    match family {
        0x01 => {
            if val.len() != 8 {
                return Err(MeshError::MalformedStunPacket("IPv4 attr must be 8 bytes"));
            }
            let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip_u32 = if xor_mode {
                raw_ip ^ STUN_MAGIC_COOKIE
            } else {
                raw_ip
            };
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_u32)), port))
        }
        0x02 => {
            if val.len() != 20 {
                return Err(MeshError::MalformedStunPacket("IPv6 attr must be 20 bytes"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            if xor_mode {
                let cookie_be = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    octets[i] ^= cookie_be[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= tx_id[i];
                }
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => Err(MeshError::MalformedStunPacket("unsupported STUN family")),
    }
}

/// Canonical aligned subnet bucket (`DRG-05` Eclipse Guard): `/24` for IPv4 (including
/// IPv4-mapped IPv6 `::ffff:a.b.c.d`) and `/56` for IPv6, exempting loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubnetBucket {
    Loopback,
    V4Slash24([u8; 3]),
    V6Slash56([u8; 7]),
}

impl SubnetBucket {
    /// Classifies `ip` into its `/24` IPv4 or `/56` IPv6 [`SubnetBucket`].
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        let canonical = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        if canonical.is_loopback() || canonical.is_unspecified() {
            return Self::Loopback;
        }
        match canonical {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4Slash24([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                Self::V6Slash56([o[0], o[1], o[2], o[3], o[4], o[5], o[6]])
            }
        }
    }
}

/// Computes the 256-bit Kademlia XOR metric `a ^ b`.
#[must_use]
pub fn xor_distance(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// Computes the Kademlia bucket index (`0..256`), or `None` when `a == b`.
#[must_use]
pub fn kademlia_bucket_index(local: &[u8; 32], remote: &[u8; 32]) -> Option<usize> {
    for (byte_idx, (&lhs, &rhs)) in local.iter().zip(remote.iter()).enumerate() {
        let diff = lhs ^ rhs;
        if diff != 0 {
            let leading = byte_idx * 8 + (diff.leading_zeros() as usize);
            return Some(255 - leading);
        }
    }
    None
}

/// Derives a deterministic 256-bit Mainline/Kademlia DHT rendezvous key from `repo_id`.
#[must_use]
pub fn repo_dht_target(repo_id: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 56];
    buf[..24].copy_from_slice(b"drongo.mesh.dht.target01");
    buf[24..].copy_from_slice(repo_id);
    blake3_hash(&buf)
}

/// Peer descriptor stored inside [`KademliaRoutingTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhtContact {
    pub peer_id: [u8; 32],
    pub addr: SocketAddr,
    pub last_seen_ms: u64,
    pub failed_probes: u32,
}

/// Kademlia 256-bucket XOR routing table (`alpha = 3`, `K = 20`) enforcing `/24` IPv4 and
/// `/56` IPv6 [`SubnetBucket`] Eclipse diversity caps (`DRG-05`).
#[derive(Debug, Clone)]
pub struct KademliaRoutingTable {
    local_id: [u8; 32],
    buckets: Vec<Vec<DhtContact>>,
}

impl KademliaRoutingTable {
    /// Initializes an empty 256-bucket Kademlia routing table for `local_id`.
    #[must_use]
    pub fn new(local_id: [u8; 32]) -> Self {
        Self {
            local_id,
            buckets: vec![Vec::new(); 256],
        }
    }

    /// Total number of admitted contacts across all 256 k-buckets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }

    /// Returns `true` when zero contacts are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buckets.iter().all(Vec::is_empty)
    }

    fn global_subnet_count(&self, target_subnet: SubnetBucket, ignore_peer: &[u8; 32]) -> usize {
        self.buckets
            .iter()
            .flat_map(|b| b.iter())
            .filter(|c| {
                &c.peer_id != ignore_peer && SubnetBucket::from_ip(c.addr.ip()) == target_subnet
            })
            .count()
    }

    /// Inserts or refreshes `contact`, enforcing `K = 20`, `/24` IPv4 & `/56` IPv6 Eclipse caps
    /// (`<= 2` per bucket, `<= 8` globally), and Kademlia least-recently-seen unresponsive eviction.
    pub fn upsert(&mut self, mut contact: DhtContact) -> bool {
        if contact.addr.port() == 0 {
            return false;
        }
        let Some(b_idx) = kademlia_bucket_index(&self.local_id, &contact.peer_id) else {
            return false;
        };

        let subnet = SubnetBucket::from_ip(contact.addr.ip());
        let cap_enforced = subnet != SubnetBucket::Loopback;
        if cap_enforced
            && self.global_subnet_count(subnet, &contact.peer_id) >= MAX_GLOBAL_CONTACTS_PER_SUBNET
        {
            return false;
        }

        let bucket = &mut self.buckets[b_idx];
        if let Some(pos) = bucket.iter().position(|c| c.peer_id == contact.peer_id) {
            if cap_enforced
                && count_bucket_subnet(bucket, subnet, Some(pos)) >= MAX_BUCKET_CONTACTS_PER_SUBNET
            {
                return false;
            }
            bucket.remove(pos);
            contact.failed_probes = 0;
            bucket.push(contact);
            return true;
        }

        let bucket_same_subnet = if cap_enforced {
            count_bucket_subnet(bucket, subnet, None)
        } else {
            0
        };

        if bucket.len() < KADEMLIA_K {
            if cap_enforced && bucket_same_subnet >= MAX_BUCKET_CONTACTS_PER_SUBNET {
                return false;
            }
            contact.failed_probes = 0;
            bucket.push(contact);
            return true;
        }

        try_evict_and_insert(bucket, contact, subnet, cap_enforced, bucket_same_subnet)
    }

    /// Increments `failed_probes` for `peer_id` when an RPC probe times out.
    pub fn record_probe_failure(&mut self, peer_id: &[u8; 32]) {
        if let Some(b_idx) = kademlia_bucket_index(&self.local_id, peer_id)
            && let Some(entry) = self.buckets[b_idx]
                .iter_mut()
                .find(|c| &c.peer_id == peer_id)
        {
            entry.failed_probes = entry.failed_probes.saturating_add(1);
        }
    }

    /// Returns up to `limit` contacts sorted by ascending 256-bit XOR distance to `target`.
    #[must_use]
    pub fn closest_contacts(&self, target: &[u8; 32], limit: usize) -> Vec<DhtContact> {
        let mut all: Vec<DhtContact> = self
            .buckets
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect();
        all.sort_by_key(|c| xor_distance(&c.peer_id, target));
        all.truncate(limit);
        all
    }

    /// Selects up to [`KADEMLIA_ALPHA`] (`3`) XOR-closest unqueried contacts from distinct
    /// non-loopback [`SubnetBucket`]s for iterative parallel lookup.
    #[must_use]
    pub fn next_alpha_wave(
        &self,
        target: &[u8; 32],
        already_queried: &BTreeSet<[u8; 32]>,
    ) -> Vec<DhtContact> {
        let candidates = self.closest_contacts(target, self.len());
        let mut wave = Vec::with_capacity(KADEMLIA_ALPHA);
        let mut used_subnets = BTreeSet::new();

        for contact in candidates {
            if already_queried.contains(&contact.peer_id) {
                continue;
            }
            let sb = SubnetBucket::from_ip(contact.addr.ip());
            if sb != SubnetBucket::Loopback && !used_subnets.insert(sb) {
                continue;
            }
            wave.push(contact);
            if wave.len() == KADEMLIA_ALPHA {
                break;
            }
        }
        wave
    }
}

fn count_bucket_subnet(
    bucket: &[DhtContact],
    subnet: SubnetBucket,
    skip_idx: Option<usize>,
) -> usize {
    bucket
        .iter()
        .enumerate()
        .filter(|(idx, c)| Some(*idx) != skip_idx && SubnetBucket::from_ip(c.addr.ip()) == subnet)
        .count()
}

fn try_evict_and_insert(
    bucket: &mut Vec<DhtContact>,
    mut incoming: DhtContact,
    subnet: SubnetBucket,
    cap_enforced: bool,
    bucket_same_subnet: usize,
) -> bool {
    let evict_pos = bucket.iter().position(|c| {
        if c.failed_probes < K_BUCKET_EVICT_FAILURES {
            return false;
        }
        if !cap_enforced || bucket_same_subnet < MAX_BUCKET_CONTACTS_PER_SUBNET {
            return true;
        }
        SubnetBucket::from_ip(c.addr.ip()) == subnet
    });

    if let Some(pos) = evict_pos {
        bucket.remove(pos);
        incoming.failed_probes = 0;
        bucket.push(incoming);
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_multicast_beacon_roundtrip_and_tamper_rejection() {
        assert_eq!(LAN_MULTICAST_IPV4, Ipv4Addr::new(239, 255, 73, 76));
        let kp = AgilePeerKeypair::from_seed(&[0x21u8; 32]);
        let beacon = LanBeacon::sign([0xaau8; 32], LAN_MULTICAST_PORT, 50_000, (111, 222), &kp);
        let wire = beacon.encode();

        let decoded = LanBeacon::decode_and_verify(&wire, 51_000, 5_000).unwrap();
        assert_eq!(decoded, beacon);

        let node = IdentityNode::new(kp.identity().clone());
        assert_eq!(decoded.verify_authorized(&node, 51_000), Ok(()));

        // Skew & tamper rejection
        assert_eq!(
            LanBeacon::decode_and_verify(&wire, 60_000, 5_000),
            Err(MeshError::BeaconTimestampSkew)
        );
        let mut tampered = wire;
        tampered[142] ^= 1;
        assert!(matches!(
            LanBeacon::decode_and_verify(&tampered, 51_000, 5_000),
            Err(MeshError::InvalidSignature(_))
        ));
    }

    #[test]
    fn rfc5389_and_rfc5769_stun_binding_request_and_xor_mapped_address_vectors() {
        let tx_id: [u8; 12] = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let req = build_stun_binding_request(&tx_id);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[4..8], &0x2112_A442u32.to_be_bytes());
        assert_eq!(&req[8..20], &tx_id);

        // RFC 5769 §2.1 IPv4 XOR-MAPPED-ADDRESS response: 192.0.2.1:32853
        let mut resp_v4 = Vec::new();
        resp_v4.extend_from_slice(&0x0101u16.to_be_bytes());
        resp_v4.extend_from_slice(&12u16.to_be_bytes());
        resp_v4.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp_v4.extend_from_slice(&tx_id);
        resp_v4.extend_from_slice(&0x0020u16.to_be_bytes());
        resp_v4.extend_from_slice(&8u16.to_be_bytes());
        resp_v4.extend_from_slice(&[0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]);

        let mapped_v4 = parse_stun_binding_response(&resp_v4, &tx_id).unwrap();
        assert_eq!(mapped_v4, "192.0.2.1:32853".parse().unwrap());

        // RFC 5769 §2.1 IPv6 XOR-MAPPED-ADDRESS response: [2001:db8:1234:5678:11:2233:4455:6677]:32853
        let mut resp_v6 = Vec::new();
        resp_v6.extend_from_slice(&0x0101u16.to_be_bytes());
        resp_v6.extend_from_slice(&24u16.to_be_bytes());
        resp_v6.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp_v6.extend_from_slice(&tx_id);
        resp_v6.extend_from_slice(&0x0020u16.to_be_bytes());
        resp_v6.extend_from_slice(&20u16.to_be_bytes());
        resp_v6.extend_from_slice(&[
            0x00, 0x02, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79, 0xbc, 0x25,
            0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
        ]);

        let mapped_v6 = parse_stun_binding_response(&resp_v6, &tx_id).unwrap();
        assert_eq!(
            mapped_v6,
            "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
                .parse()
                .unwrap()
        );
    }

    #[test]
    fn kademlia_dht_enforces_ipv4_slash24_and_ipv6_slash56_eclipse_guards_drg05() {
        let local_id = [0x00u8; 32];
        let mut dht = KademliaRoutingTable::new(local_id);

        // Same k-bucket (bit 255 differs -> bucket 255: peer_id[0] >= 0x80)
        // Flood 5 Sybil nodes from the same IPv4 /24 (203.0.113.0/24, including IPv4-mapped IPv6!)
        for host in 1..=5u8 {
            let mut id = [0u8; 32];
            id[0] = 0x80 | host;
            let addr: SocketAddr = if host == 3 {
                format!("[::ffff:203.0.113.{host}]:7376").parse().unwrap()
            } else {
                format!("203.0.113.{host}:7376").parse().unwrap()
            };
            let accepted = dht.upsert(DhtContact {
                peer_id: id,
                addr,
                last_seen_ms: 1_000,
                failed_probes: 0,
            });
            if host <= 2 {
                assert!(accepted, "host {host} within /24 cap should be admitted");
            } else {
                assert!(
                    !accepted,
                    "host {host} exceeding /24 Eclipse cap (including ::ffff: mapped) must be rejected"
                );
            }
        }
        assert_eq!(dht.len(), 2);

        // Same for IPv6 /56 (`2001:db8:abcd:ef00::/56`)
        for sub in 1..=4u8 {
            let mut id = [0u8; 32];
            id[0] = 0x90 | sub;
            let addr: SocketAddr = format!("[2001:db8:abcd:ef00::{sub}]:7376").parse().unwrap();
            let accepted = dht.upsert(DhtContact {
                peer_id: id,
                addr,
                last_seen_ms: 1_000,
                failed_probes: 0,
            });
            assert_eq!(accepted, sub <= 2);
        }
        assert_eq!(dht.len(), 4);

        // Diverse /24 subnets fill cleanly up to K = 20 and yield alpha = 3 subnet-diverse wave
        for net in 10..30u8 {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = net;
            let addr: SocketAddr = format!("198.51.{net}.1:7376").parse().unwrap();
            let _ = dht.upsert(DhtContact {
                peer_id: id,
                addr,
                last_seen_ms: 2_000,
                failed_probes: 0,
            });
        }
        assert_eq!(dht.closest_contacts(&[0x80u8; 32], 50).len(), KADEMLIA_K);
        let wave = dht.next_alpha_wave(&[0x80u8; 32], &BTreeSet::new());
        assert_eq!(wave.len(), KADEMLIA_ALPHA);
    }
}
