//! 3-tier zero-fee P2P mesh:
//! - Tier 1: LAN authenticated UDP multicast (`239.255.73.76`)
//! - Tier 2: RFC 5389 STUN (`stun.cloudflare.com:3478`) + `/24` IPv4 & `/56` IPv6 Eclipse-guarded
//!   Kademlia DHT (`alpha = 3, K = 20`)
//! - Tier 3: `dtn://` store-and-forward signed partition bundles
//! - Multiplexed `WireFrame` `P0..P2` priority scheduler & `GossipSketchTracker` set reconciliation

#![forbid(unsafe_code)]

pub mod dtn;
pub mod fragments;
pub mod gossip;
pub mod stun_dht;
pub mod transport;
pub mod wire;

use std::fmt;

pub use dtn::{DtnBundle, DtnLocator, DtnObjectEntry};
pub use fragments::{
    FRAG_AUTH_MAGIC, FRAG_CHUNK_BYTES, FRAG_HEADER_LEN, FRAG_MAGIC, FRAG_REPLAY_WINDOW_IDS,
    FragReplayWindow, FragmentCookies, MAX_DATAGRAM_BYTES, MAX_FRAGMENTED_PACKET_BYTES,
    MAX_FRAGMENTS, MAX_PENDING_PER_PEER, ParsedFragment, REASSEMBLY_TIMEOUT, Reassembler,
    ReassemblyTier, canonical_peer_addr, compute_frag_mac, derive_xqf3_directional_keys,
    fragment_packet_xqf2, fragment_packet_xqf3, is_unicast_peer, parse_fragment,
    verify_authenticated_fragment,
};
pub use gossip::{
    EAGER_GOSSIP_FANOUT, GossipHeartbeat, GossipSketchTracker, PagedSketch, SKETCH_PAGE_IDS,
    compute_homomorphic_fp, derive_link_siphash_keys,
};
pub use stun_dht::{
    DEFAULT_STUN_ENDPOINT, DhtContact, KADEMLIA_ALPHA, KADEMLIA_K, KademliaRoutingTable,
    LAN_MULTICAST_IPV4, LAN_MULTICAST_PORT, LanBeacon, MAX_BUCKET_CONTACTS_PER_SUBNET,
    MAX_GLOBAL_CONTACTS_PER_SUBNET, STUN_ATTR_MAPPED_ADDRESS, STUN_ATTR_XOR_MAPPED_ADDRESS,
    STUN_BINDING_REQUEST, STUN_BINDING_SUCCESS_RESPONSE, STUN_MAGIC_COOKIE, SubnetBucket,
    build_stun_binding_request, kademlia_bucket_index, parse_stun_binding_response,
    repo_dht_target, xor_distance,
};
pub use transport::{MeshUdpSocket, loopback_mesh_roundtrip, probe_default_stun};
pub use wire::{
    ChannelTag, DEFAULT_INTENT_LEASE_TTL_SECS, DEFAULT_MAX_P2_QUEUE_BYTES,
    MAX_INTENT_LEASE_TTL_SECS, PriorityFrameQueue, ReceivePriority, SemanticIntentLease, WireFrame,
};

/// Returns the canonical crate identifier.
#[must_use]
pub const fn crate_id() -> &'static str {
    "drongo-mesh"
}

/// Errors produced across Drongo Mesh discovery, STUN, priority wire framing, gossip sketches,
/// and `dtn://` partition bundles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshError {
    MalformedBeacon,
    BeaconTimestampSkew,
    UnauthorizedPeer,
    InvalidSignature(&'static str),
    MalformedStunPacket(&'static str),
    StunTransactionMismatch,
    MissingStunMappedAddress,
    InvalidChannelTag(u8),
    MalformedFrame(&'static str),
    PacketTooLarge {
        len: usize,
        max: usize,
    },
    SessionDecryptionFailed,
    SessionGuard(String),
    BackgroundQueueFull {
        buffered_bytes: usize,
        max_bytes: usize,
    },
    InvalidDtnUri,
    MalformedDtnBundle(&'static str),
    DtnBundleExpired {
        now_ms: u64,
        expires_at_ms: u64,
    },
    DtnObjectHashMismatch,
    Io(String),
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedBeacon => f.write_str("Malformed LAN multicast discovery beacon"),
            Self::BeaconTimestampSkew => {
                f.write_str("LAN multicast beacon timestamp outside permitted skew window")
            }
            Self::UnauthorizedPeer => {
                f.write_str("Peer key is not authorized by sovereign IdentityNode")
            }
            Self::InvalidSignature(ctx) => {
                write!(f, "Invalid post-quantum HybridSignature on {ctx}")
            }
            Self::MalformedStunPacket(msg) => write!(f, "Malformed RFC 5389 STUN packet: {msg}"),
            Self::StunTransactionMismatch => {
                f.write_str("STUN 96-bit transaction ID does not match request")
            }
            Self::MissingStunMappedAddress => f.write_str(
                "STUN Binding Response contained no XOR-MAPPED-ADDRESS or MAPPED-ADDRESS",
            ),
            Self::InvalidChannelTag(tag) => write!(f, "Unknown WireFrame ChannelTag: 0x{tag:02x}"),
            Self::MalformedFrame(msg) => write!(f, "Malformed mesh frame: {msg}"),
            Self::PacketTooLarge { len, max } => {
                write!(f, "Packet of {len} B exceeds {max} B transport limit")
            }
            Self::SessionDecryptionFailed => {
                f.write_str("ChaCha20-Poly1305 session WireFrame authentication failed")
            }
            Self::SessionGuard(msg) => write!(f, "Session guard rejected packet: {msg}"),
            Self::BackgroundQueueFull {
                buffered_bytes,
                max_bytes,
            } => write!(
                f,
                "P2 BulkCas background queue full ({buffered_bytes} B / {max_bytes} B cap)"
            ),
            Self::InvalidDtnUri => f.write_str("Invalid dtn://<repo-hex>/<bundle-hex> locator URI"),
            Self::MalformedDtnBundle(msg) => write!(f, "Malformed dtn:// partition bundle: {msg}"),
            Self::DtnBundleExpired {
                now_ms,
                expires_at_ms,
            } => write!(
                f,
                "dtn:// partition bundle expired at {now_ms} ms (expires_at={expires_at_ms} ms)"
            ),
            Self::DtnObjectHashMismatch => {
                f.write_str("dtn:// bundle embedded CAS object failed BLAKE3 ObjectId verification")
            }
            Self::Io(msg) => write!(f, "mesh UDP I/O failed: {msg}"),
        }
    }
}

impl std::error::Error for MeshError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_id_and_error_display() {
        assert_eq!(crate_id(), "drongo-mesh");
        assert!(MeshError::InvalidDtnUri.to_string().contains("dtn://"));
    }
}
