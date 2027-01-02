//! `XQF2`/`XQF3` UDP packet fragmentation codec and 3-tier priority-isolated [`Reassembler`].

pub mod codec;
pub mod reassembler;
#[cfg(test)]
mod tests;

pub use codec::{
    FRAG_AUTH_MAGIC, FRAG_CHUNK_BYTES, FRAG_HEADER_LEN, FRAG_MAGIC, FRAG_REPLAY_WINDOW_IDS,
    FragReplayWindow, FragmentCookies, MAX_DATAGRAM_BYTES, MAX_FRAGMENTED_PACKET_BYTES,
    MAX_FRAGMENTS, MAX_PENDING_PER_PEER, ParsedFragment, canonical_peer_addr, compute_frag_mac,
    derive_xqf3_directional_keys, encode_xqf2_fragment, encode_xqf3_fragment, fragment_message_id,
    fragment_packet_xqf2, fragment_packet_xqf3, is_unicast_peer, parse_fragment,
    verify_authenticated_fragment, wire_peer_addr,
};
pub use reassembler::{
    MAX_ESTABLISHED_REASSEMBLIES, MAX_ESTABLISHED_REASSEMBLY_BYTES, MAX_PRIORITY_REASSEMBLIES,
    MAX_PRIORITY_REASSEMBLY_BYTES, MAX_UNAUTHENTICATED_REASSEMBLIES,
    MAX_UNAUTHENTICATED_REASSEMBLIES_PER_IP, MAX_UNAUTHENTICATED_REASSEMBLIES_PER_SUBNET,
    MAX_UNAUTHENTICATED_REASSEMBLY_BYTES, REASSEMBLY_TIMEOUT, Reassembler, ReassemblyTier,
};
