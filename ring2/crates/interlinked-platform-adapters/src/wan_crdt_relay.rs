//! WAN relay ticket encoding/validation and LWW-Element-Map CRDT model-twin convergence.
//!
//! Guarantees strict ticket hygiene (`https://` relay URLs, 64-hex node IDs, zero control
//! characters or whitespace) and commutative, associative, idempotent state convergence
//! across partitioned WAN peers under arbitrary packet reordering and duplication.

use std::collections::BTreeMap;

use interlinked_helper_host::{decode_hex_32, encode_hex_32};

use crate::AdapterError;

const TICKET_VERSION: &str = "il-wan-v1";
const MAX_TICKET_BYTES: usize = 2048;

/// Signed/addressed WAN relay rendezvous ticket identifying a remote peer and HTTPS relay.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WanRelayTicket {
    pub node_id: [u8; 32],
    pub relay_url: String,
    pub alpn: String,
}

impl WanRelayTicket {
    /// Constructs a validated [`WanRelayTicket`].
    pub fn new(
        node_id: [u8; 32],
        relay_url: impl Into<String>,
        alpn: impl Into<String>,
    ) -> Result<Self, AdapterError> {
        let relay_url = relay_url.into();
        let alpn = alpn.into();
        validate_relay_url(&relay_url)?;
        validate_alpn(&alpn)?;
        Ok(Self {
            node_id,
            relay_url,
            alpn,
        })
    }

    /// Encodes this ticket into its canonical single-line wire representation.
    #[must_use]
    pub fn encode_ticket(&self) -> String {
        format!(
            "{TICKET_VERSION}|node={}|relay={}|alpn={}",
            encode_hex_32(&self.node_id),
            self.relay_url,
            self.alpn
        )
    }

    /// Parses and validates a wire-encoded [`WanRelayTicket`].
    ///
    /// Enforces `https://` relay URLs, 64-hex `node_id` encoding, non-empty ALPN tokens,
    /// and rejects any control characters or whitespace anywhere in the ticket.
    pub fn parse_ticket(raw: &str) -> Result<Self, AdapterError> {
        if raw.is_empty() || raw.len() > MAX_TICKET_BYTES {
            return Err(AdapterError::InvalidRelayTicket(
                "ticket length out of bounds".to_string(),
            ));
        }
        if has_forbidden_chars(raw) {
            return Err(AdapterError::InvalidRelayTicket(
                "ticket contains whitespace or control characters".to_string(),
            ));
        }

        let mut parts = raw.split('|');
        let version = parts.next().unwrap_or_default();
        let node_part = parts.next().unwrap_or_default();
        let relay_part = parts.next().unwrap_or_default();
        let alpn_part = parts.next().unwrap_or_default();
        if version != TICKET_VERSION || parts.next().is_some() {
            return Err(AdapterError::InvalidRelayTicket(
                "invalid ticket version or field count".to_string(),
            ));
        }

        let node_hex = node_part.strip_prefix("node=").ok_or_else(|| {
            AdapterError::InvalidRelayTicket("missing 'node=' prefix".to_string())
        })?;
        let node_id = decode_hex_32(node_hex)
            .map_err(|err| AdapterError::InvalidRelayTicket(err.to_string()))?;

        let relay_url = relay_part.strip_prefix("relay=").ok_or_else(|| {
            AdapterError::InvalidRelayTicket("missing 'relay=' prefix".to_string())
        })?;
        validate_relay_url(relay_url)?;

        let alpn = alpn_part.strip_prefix("alpn=").ok_or_else(|| {
            AdapterError::InvalidRelayTicket("missing 'alpn=' prefix".to_string())
        })?;
        validate_alpn(alpn)?;

        Ok(Self {
            node_id,
            relay_url: relay_url.to_string(),
            alpn: alpn.to_string(),
        })
    }
}

fn has_forbidden_chars(value: &str) -> bool {
    value.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn validate_relay_url(url: &str) -> Result<(), AdapterError> {
    if has_forbidden_chars(url) || url.contains('|') {
        return Err(AdapterError::InvalidRelayTicket(
            "relay_url contains forbidden characters".to_string(),
        ));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(AdapterError::InvalidRelayTicket(
            "relay_url must use https:// scheme".to_string(),
        ));
    };
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..host_end];
    if authority.is_empty() || authority.starts_with(':') || authority.starts_with('.') {
        return Err(AdapterError::InvalidRelayTicket(
            "relay_url must include a valid host".to_string(),
        ));
    }
    Ok(())
}

fn validate_alpn(alpn: &str) -> Result<(), AdapterError> {
    if alpn.is_empty() || has_forbidden_chars(alpn) || alpn.contains('|') {
        return Err(AdapterError::InvalidRelayTicket(
            "alpn must be non-empty and free of whitespace, control chars, or '|'".to_string(),
        ));
    }
    Ok(())
}

/// Deterministic Last-Write-Wins causal stamp ordering edits by `(lamport_ts, peer_key_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LwwStamp {
    pub lamport_ts: u64,
    pub peer_key_id: [u8; 32],
}

/// Convergent LWW-register map synchronizing named text buffers across partitioned WAN peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrdtModelTwinReplica {
    peer_key_id: [u8; 32],
    lamport_clock: u64,
    buffers: BTreeMap<String, (LwwStamp, String)>,
}

impl CrdtModelTwinReplica {
    /// Creates an empty CRDT model-twin replica owned by `peer_key_id`.
    #[must_use]
    pub fn new(peer_key_id: [u8; 32]) -> Self {
        Self {
            peer_key_id,
            lamport_clock: 0,
            buffers: BTreeMap::new(),
        }
    }

    /// Returns this replica's 32-byte peer key identifier.
    #[must_use]
    pub const fn peer_key_id(&self) -> [u8; 32] {
        self.peer_key_id
    }

    /// Returns this replica's current Lamport logical clock.
    #[must_use]
    pub const fn lamport_clock(&self) -> u64 {
        self.lamport_clock
    }

    /// Applies a local edit to `buffer_id`, advancing the Lamport clock and returning its stamp.
    pub fn local_edit(
        &mut self,
        buffer_id: impl Into<String>,
        text: impl Into<String>,
    ) -> LwwStamp {
        self.lamport_clock = self.lamport_clock.saturating_add(1);
        let stamp = LwwStamp {
            lamport_ts: self.lamport_clock,
            peer_key_id: self.peer_key_id,
        };
        self.buffers.insert(buffer_id.into(), (stamp, text.into()));
        stamp
    }

    /// Merges a single remote delta into `buffer_id`.
    ///
    /// Returns `true` if `stamp` strictly supersedes the current stamp (or initializes the
    /// buffer), and `false` if the delta is stale or an idempotent duplicate.
    pub fn merge_delta(
        &mut self,
        buffer_id: impl Into<String>,
        stamp: LwwStamp,
        text: impl Into<String>,
    ) -> bool {
        self.lamport_clock = self.lamport_clock.max(stamp.lamport_ts);
        let key = buffer_id.into();
        let should_apply = match self.buffers.get(&key) {
            Some((existing, _)) => stamp > *existing,
            None => true,
        };
        if should_apply {
            self.buffers.insert(key, (stamp, text.into()));
        }
        should_apply
    }

    /// Merges every buffer entry from `other` into `self` as a join-semilattice operation.
    pub fn merge_replica(&mut self, other: &Self) {
        self.lamport_clock = self.lamport_clock.max(other.lamport_clock);
        for (buffer_id, (stamp, text)) in &other.buffers {
            let _ = self.merge_delta(buffer_id.as_str(), *stamp, text.as_str());
        }
    }

    /// Looks up the winning `(LwwStamp, &str)` currently stored for `buffer_id`.
    #[must_use]
    pub fn get(&self, buffer_id: &str) -> Option<(LwwStamp, &str)> {
        self.buffers
            .get(buffer_id)
            .map(|(stamp, text)| (*stamp, text.as_str()))
    }

    /// Returns the full deterministic map of converged buffers.
    #[must_use]
    pub const fn buffers(&self) -> &BTreeMap<String, (LwwStamp, String)> {
        &self.buffers
    }
}
