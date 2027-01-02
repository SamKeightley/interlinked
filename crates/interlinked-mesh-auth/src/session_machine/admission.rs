//! Pure, zero-I/O peer admission, IPv4 `/24` & IPv6 `/48` subnet bucketing, CGNAT-safe
//! identity-keyed bans, and pre-authentication anti-amplification accounting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};

/// Hard cap on concurrent established peer sessions.
pub const MAX_ESTABLISHED_SESSIONS: usize = 2_048;
/// Dedicated outbound session reserve (`25%` of [`MAX_ESTABLISHED_SESSIONS`]) preventing inbound
/// floods from exhausting outbound peer connectivity.
pub const OUTBOUND_SESSION_RESERVE: usize = MAX_ESTABLISHED_SESSIONS / 4;
/// Maximum concurrent inbound sessions admitted without consuming [`OUTBOUND_SESSION_RESERVE`].
pub const MAX_INBOUND_SESSIONS: usize = MAX_ESTABLISHED_SESSIONS - OUTBOUND_SESSION_RESERVE;
/// Maximum concurrent sessions admitted from any single canonical IP address.
pub const MAX_SESSIONS_PER_IP: usize = 4;
/// Maximum concurrent outbound sessions admitted per IPv4 `/24` or IPv6 `/48` subnet.
pub const MAX_OUTBOUND_SESSIONS_PER_SUBNET: usize = 4;
/// Maximum concurrent inbound sessions admitted per IPv4 `/24` or IPv6 `/48` subnet so CGNAT /
/// campus subscribers are not starved while outbound eclipse resistance stays strict.
pub const MAX_INBOUND_SESSIONS_PER_SUBNET: usize = 16;
/// Default outbound per-subnet cap alias matching [`MAX_OUTBOUND_SESSIONS_PER_SUBNET`].
pub const MAX_PEER_SESSIONS_PER_SUBNET: usize = MAX_OUTBOUND_SESSIONS_PER_SUBNET;
/// Default accumulated misbehavior score at which a peer is banned.
pub const DEFAULT_BAN_SCORE_THRESHOLD: u32 = 100;
/// Default peer ban duration in milliseconds (`120` seconds).
pub const DEFAULT_BAN_DURATION_MS: u64 = 120_000;
/// Default cap on tracked peer penalty/ban entries.
pub const DEFAULT_MAX_PENALTY_ENTRIES: usize = 4_096;
/// Default cap on tracked pre-authentication amplification accounting entries.
pub const DEFAULT_MAX_PREAUTH_ENTRIES: usize = 4_096;

/// QUIC-style pre-authentication anti-amplification factor (`3x`).
pub const PREAUTH_AMPLIFICATION: u64 = 3;
/// Strict upper bound (exclusive) on a single zero-receive stateless retry-cookie reply.
pub const PREAUTH_ZERO_RECEIVE_COOKIE_MAX: usize = 64;

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into canonical `SocketAddr::V4`.
#[must_use]
pub fn canonical_peer_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
    }
}

/// Returns `true` when `addr` has a non-zero port and a unicast IP address (rejecting
/// unspecified, multicast, and IPv4 broadcast addresses).
#[must_use]
pub fn is_unicast_peer(addr: &SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    let ip = canonical_peer_addr(*addr).ip();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_broadcast(),
        IpAddr::V6(_) => true,
    }
}

/// Kind of pre-authentication outbound packet checked against [`PreauthByteCount`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreauthSend {
    RetryCookie,
    Handshake,
}

/// Per-source pre-authentication anti-amplification byte budget (`bytes_sent <= 3 * bytes_received`,
/// plus a single small `< 64 B` stateless retry-cookie challenge when zero bytes were recorded).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PreauthByteCount {
    received: u64,
    sent: u64,
}

impl PreauthByteCount {
    /// Credits `nbytes` received from the unauthenticated peer.
    pub fn note_received(&mut self, nbytes: u64) {
        self.received = self.received.saturating_add(nbytes);
    }

    /// Total pre-authentication bytes received.
    #[must_use]
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// Total pre-authentication bytes sent.
    #[must_use]
    pub const fn sent(&self) -> u64 {
        self.sent
    }

    /// Checks and accounts for sending `outgoing` pre-authentication bytes of `kind`.
    pub fn allow(&mut self, outgoing: u64, kind: PreauthSend) -> bool {
        if self.received == 0 {
            if kind == PreauthSend::RetryCookie
                && self.sent == 0
                && outgoing > 0
                && outgoing < PREAUTH_ZERO_RECEIVE_COOKIE_MAX as u64
            {
                self.sent = outgoing;
                return true;
            }
            return false;
        }
        let Some(limit) = self.received.checked_mul(PREAUTH_AMPLIFICATION) else {
            return false;
        };
        let Some(next_sent) = self.sent.checked_add(outgoing) else {
            return false;
        };
        if next_sent > limit {
            return false;
        }
        self.sent = next_sent;
        true
    }
}

/// Routing-prefix bucket for peer eclipse defence: IPv4 `/24` (including IPv4-mapped IPv6
/// `::ffff:a.b.c.d`) and IPv6 `/48` (avoiding `/32` consumer-ISP collateral DoS), with dedicated
/// `Unspecified` bucket and `Loopback` exemption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IpSubnetBucket {
    Loopback,
    Unspecified,
    V4Slash24([u8; 3]),
    V6Slash48([u8; 6]),
}

impl IpSubnetBucket {
    /// Classifies `ip` into its canonical subnet bucket (`Loopback`, `Unspecified`, `V4Slash24`,
    /// or `V6Slash48`).
    #[must_use]
    pub fn of_ip(ip: IpAddr) -> Self {
        let canonical = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        if canonical.is_loopback() {
            return Self::Loopback;
        }
        if canonical.is_unspecified() {
            return Self::Unspecified;
        }
        match canonical {
            IpAddr::V4(v4) => {
                let [a, b, c, _] = v4.octets();
                Self::V4Slash24([a, b, c])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                Self::V6Slash48([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }

    /// Classifies a socket address after unwrapping IPv4-mapped IPv6.
    #[must_use]
    pub fn of_socket(addr: SocketAddr) -> Self {
        Self::of_ip(canonical_peer_addr(addr).ip())
    }
}

/// Direction of a peer session admission request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerDirection {
    Inbound = 0,
    Outbound = 1,
}

const _: () = assert!(std::mem::size_of::<PeerDirection>() == 1);

/// Configuration caps and thresholds enforced by [`PeerAdmissionTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAdmissionConfig {
    pub max_total_peers: usize,
    pub max_inbound_peers: usize,
    pub max_peers_per_ip: usize,
    /// Per-subnet cap enforced on outbound sessions (default [`MAX_OUTBOUND_SESSIONS_PER_SUBNET`] = `4`).
    pub max_peers_per_subnet: usize,
    /// Per-subnet cap enforced on inbound sessions (default [`MAX_INBOUND_SESSIONS_PER_SUBNET`] = `16`,
    /// CGNAT fairness).
    pub max_inbound_peers_per_subnet: usize,
    pub ban_threshold: u32,
    pub ban_duration_ms: u64,
    pub max_penalty_entries: usize,
    pub max_preauth_entries: usize,
}

impl Default for PeerAdmissionConfig {
    fn default() -> Self {
        Self {
            max_total_peers: MAX_ESTABLISHED_SESSIONS,
            max_inbound_peers: MAX_INBOUND_SESSIONS,
            max_peers_per_ip: MAX_SESSIONS_PER_IP,
            max_peers_per_subnet: MAX_OUTBOUND_SESSIONS_PER_SUBNET,
            max_inbound_peers_per_subnet: MAX_INBOUND_SESSIONS_PER_SUBNET,
            ban_threshold: DEFAULT_BAN_SCORE_THRESHOLD,
            ban_duration_ms: DEFAULT_BAN_DURATION_MS,
            max_penalty_entries: DEFAULT_MAX_PENALTY_ENTRIES,
            max_preauth_entries: DEFAULT_MAX_PREAUTH_ENTRIES,
        }
    }
}

/// Result of a successful [`PeerAdmissionTable::try_admit`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAdmitOutcome {
    Admitted,
    AlreadyAdmitted,
}

/// Why [`PeerAdmissionTable::try_admit`] refused a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAdmitError {
    InvalidAddress,
    Banned { until_ms: u64 },
    TotalCapacityFull,
    InboundCapacityFull,
    PerIpCapExceeded,
    SubnetCapExceeded(IpSubnetBucket),
}

impl fmt::Display for PeerAdmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => f.write_str("peer socket address is not a routable unicast"),
            Self::Banned { until_ms } => write!(f, "peer is banned until {until_ms} ms"),
            Self::TotalCapacityFull => f.write_str("peer table reached total peer capacity"),
            Self::InboundCapacityFull => f.write_str("peer table reached inbound session capacity"),
            Self::PerIpCapExceeded => f.write_str("peer IP reached per-IP session cap"),
            Self::SubnetCapExceeded(b) => write!(f, "peer subnet {b:?} reached per-subnet cap"),
        }
    }
}

impl std::error::Error for PeerAdmitError {}

/// Outcome of recording peer misbehavior points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MisbehaviorVerdict {
    Warned { score: u32, remaining: u32 },
    Banned { score: u32, until_ms: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AdmittedPeerEntry {
    direction: PeerDirection,
    subnet: IpSubnetBucket,
    admitted_at_ms: u64,
    last_seen_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerPenaltyEntry {
    score: u32,
    banned_until_ms: Option<u64>,
    updated_at_ms: u64,
}

impl PeerPenaltyEntry {
    fn next_entry(existing: Option<Self>, points: u32, now_ms: u64) -> Self {
        let mut entry = match existing {
            Some(e) if e.banned_until_ms.is_some_and(|u| now_ms >= u) => Self {
                score: 0,
                banned_until_ms: None,
                updated_at_ms: now_ms,
            },
            Some(e) => e,
            None => Self {
                score: 0,
                banned_until_ms: None,
                updated_at_ms: now_ms,
            },
        };
        entry.score = entry.score.saturating_add(points);
        entry.updated_at_ms = now_ms;
        entry
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PreauthEntry {
    counts: PreauthByteCount,
    last_activity_ms: u64,
}

/// Pure Sans-I/O peer admission, subnet-bucket, misbehavior/ban, and pre-auth amplification table.
#[derive(Clone, Debug)]
pub struct PeerAdmissionTable {
    config: PeerAdmissionConfig,
    seeds: BTreeSet<SocketAddr>,
    active: BTreeMap<SocketAddr, AdmittedPeerEntry>,
    peer_identities: BTreeMap<SocketAddr, [u8; 32]>,
    ip_counts: BTreeMap<IpAddr, usize>,
    outbound_subnet_counts: BTreeMap<IpSubnetBucket, usize>,
    inbound_subnet_counts: BTreeMap<IpSubnetBucket, usize>,
    inbound_count: usize,
    /// Pre-handshake penalties keyed by canonical [`IpAddr`] (IPv4-mapped IPv6 unwrapped to IPv4)
    /// so UDP source-port rotation cannot evade bans or evict legitimate bans.
    penalties: BTreeMap<IpAddr, PeerPenaltyEntry>,
    /// Post-handshake authenticated-peer penalties keyed by cryptographic `peer_id`, isolating
    /// CGNAT subscribers sharing one public IP from collateral IP-level blackholing.
    identity_penalties: BTreeMap<[u8; 32], PeerPenaltyEntry>,
    /// Keyed by canonical [`IpAddr`] so UDP source-port rotation shares one pre-auth
    /// amplification budget.
    preauth: BTreeMap<IpAddr, PreauthEntry>,
}

impl Default for PeerAdmissionTable {
    fn default() -> Self {
        Self::new(PeerAdmissionConfig::default())
    }
}

impl PeerAdmissionTable {
    /// Creates an empty admission table with the given caps and ban thresholds.
    #[must_use]
    pub fn new(config: PeerAdmissionConfig) -> Self {
        Self {
            config,
            seeds: BTreeSet::new(),
            active: BTreeMap::new(),
            peer_identities: BTreeMap::new(),
            ip_counts: BTreeMap::new(),
            outbound_subnet_counts: BTreeMap::new(),
            inbound_subnet_counts: BTreeMap::new(),
            inbound_count: 0,
            penalties: BTreeMap::new(),
            identity_penalties: BTreeMap::new(),
            preauth: BTreeMap::new(),
        }
    }

    /// Registers an operator seed peer exempt from per-IP and per-subnet admission caps.
    pub fn add_seed_peer(&mut self, addr: SocketAddr) {
        self.seeds.insert(canonical_peer_addr(addr));
    }

    /// Returns whether `addr`'s canonical IP is currently under an active pre-handshake ban at `now_ms`.
    #[must_use]
    pub fn is_banned(&self, addr: SocketAddr, now_ms: u64) -> bool {
        let ip = canonical_peer_addr(addr).ip();
        self.penalties
            .get(&ip)
            .and_then(|p| p.banned_until_ms)
            .is_some_and(|until| now_ms < until)
    }

    /// Returns whether authenticated identity `peer_id` is currently banned at `now_ms`.
    #[must_use]
    pub fn is_identity_banned(&self, peer_id: &[u8; 32], now_ms: u64) -> bool {
        self.identity_penalties
            .get(peer_id)
            .and_then(|p| p.banned_until_ms)
            .is_some_and(|until| now_ms < until)
    }

    /// Returns the authenticated identity `peer_id`'s current misbehavior score at `now_ms`
    /// (`0` after a ban has expired).
    #[must_use]
    pub fn identity_misbehavior_score(&self, peer_id: &[u8; 32], now_ms: u64) -> u32 {
        let Some(entry) = self.identity_penalties.get(peer_id) else {
            return 0;
        };
        if entry.banned_until_ms.is_some_and(|until| now_ms >= until) {
            return 0;
        }
        entry.score
    }

    /// Binds an established socket `addr` to its authenticated cryptographic `peer_id` after the
    /// handshake completes. Rejects and evicts `addr` if `peer_id` is currently banned.
    pub fn bind_peer_identity(
        &mut self,
        addr: SocketAddr,
        peer_id: [u8; 32],
        now_ms: u64,
    ) -> Result<(), PeerAdmitError> {
        let canonical = canonical_peer_addr(addr);
        if let Some(until_ms) = self
            .identity_penalties
            .get(&peer_id)
            .and_then(|e| e.banned_until_ms)
        {
            if now_ms < until_ms {
                self.remove_peer(canonical);
                return Err(PeerAdmitError::Banned { until_ms });
            }
            self.identity_penalties.remove(&peer_id);
        }
        if self.active.contains_key(&canonical) {
            self.peer_identities.insert(canonical, peer_id);
        }
        Ok(())
    }

    /// Returns the peer IP's current misbehavior score at `now_ms` (`0` after a ban has expired).
    #[must_use]
    pub fn misbehavior_score(&self, addr: SocketAddr, now_ms: u64) -> u32 {
        let ip = canonical_peer_addr(addr).ip();
        let Some(entry) = self.penalties.get(&ip) else {
            return 0;
        };
        if entry.banned_until_ms.is_some_and(|until| now_ms >= until) {
            return 0;
        }
        entry.score
    }

    fn check_ip_ban(&mut self, ip: IpAddr, now_ms: u64) -> Result<(), PeerAdmitError> {
        if let Some(until_ms) = self.penalties.get(&ip).and_then(|e| e.banned_until_ms) {
            if now_ms < until_ms {
                return Err(PeerAdmitError::Banned { until_ms });
            }
            self.penalties.remove(&ip);
        }
        Ok(())
    }

    fn check_caps(
        &self,
        canonical: SocketAddr,
        direction: PeerDirection,
        subnet: IpSubnetBucket,
    ) -> Result<(), PeerAdmitError> {
        if self.active.len() >= self.config.max_total_peers {
            return Err(PeerAdmitError::TotalCapacityFull);
        }
        if direction == PeerDirection::Inbound
            && self.inbound_count >= self.config.max_inbound_peers
        {
            return Err(PeerAdmitError::InboundCapacityFull);
        }
        let is_exempt = subnet == IpSubnetBucket::Loopback || self.seeds.contains(&canonical);
        if is_exempt {
            return Ok(());
        }
        let ip_used = self.ip_counts.get(&canonical.ip()).copied().unwrap_or(0);
        if ip_used >= self.config.max_peers_per_ip {
            return Err(PeerAdmitError::PerIpCapExceeded);
        }
        let (subnet_used, subnet_cap) = match direction {
            PeerDirection::Outbound => (
                self.outbound_subnet_count(subnet),
                self.config.max_peers_per_subnet,
            ),
            PeerDirection::Inbound => (
                self.inbound_subnet_count(subnet),
                self.config.max_inbound_peers_per_subnet,
            ),
        };
        if subnet_used >= subnet_cap {
            return Err(PeerAdmitError::SubnetCapExceeded(subnet));
        }
        Ok(())
    }

    /// Attempts to admit `addr` in `direction` at `now_ms`, enforcing unicast validation,
    /// active IP-level bans, total/inbound capacity, per-IP caps, and separate outbound/inbound
    /// IPv4 `/24` + IPv6 `/48` subnet caps.
    pub fn try_admit(
        &mut self,
        addr: SocketAddr,
        direction: PeerDirection,
        now_ms: u64,
    ) -> Result<PeerAdmitOutcome, PeerAdmitError> {
        let canonical = canonical_peer_addr(addr);
        if !is_unicast_peer(&canonical) {
            return Err(PeerAdmitError::InvalidAddress);
        }
        self.check_ip_ban(canonical.ip(), now_ms)?;
        if let Some(existing) = self.active.get_mut(&canonical) {
            existing.last_seen_ms = existing.last_seen_ms.max(now_ms);
            return Ok(PeerAdmitOutcome::AlreadyAdmitted);
        }
        let subnet = IpSubnetBucket::of_ip(canonical.ip());
        self.check_caps(canonical, direction, subnet)?;

        self.active.insert(
            canonical,
            AdmittedPeerEntry {
                direction,
                subnet,
                admitted_at_ms: now_ms,
                last_seen_ms: now_ms,
            },
        );
        match direction {
            PeerDirection::Inbound => {
                self.inbound_count = self.inbound_count.saturating_add(1);
                *self.inbound_subnet_counts.entry(subnet).or_insert(0) += 1;
            }
            PeerDirection::Outbound => {
                *self.outbound_subnet_counts.entry(subnet).or_insert(0) += 1;
            }
        }
        *self.ip_counts.entry(canonical.ip()).or_insert(0) += 1;
        Ok(PeerAdmitOutcome::Admitted)
    }

    fn decrement_count<K: Ord>(map: &mut BTreeMap<K, usize>, key: &K) {
        if let Some(c) = map.get_mut(key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(key);
            }
        }
    }

    /// Removes `addr` from the active peer table, freeing its IP and directional subnet slots.
    pub fn remove_peer(&mut self, addr: SocketAddr) -> bool {
        let canonical = canonical_peer_addr(addr);
        let Some(entry) = self.active.remove(&canonical) else {
            return false;
        };
        self.peer_identities.remove(&canonical);
        match entry.direction {
            PeerDirection::Inbound => {
                self.inbound_count = self.inbound_count.saturating_sub(1);
                Self::decrement_count(&mut self.inbound_subnet_counts, &entry.subnet);
            }
            PeerDirection::Outbound => {
                Self::decrement_count(&mut self.outbound_subnet_counts, &entry.subnet);
            }
        }
        Self::decrement_count(&mut self.ip_counts, &canonical.ip());
        true
    }

    fn ensure_penalty_capacity<K: Ord + Copy>(
        map: &mut BTreeMap<K, PeerPenaltyEntry>,
        incoming: &K,
        max_entries: usize,
        now_ms: u64,
    ) {
        if map.contains_key(incoming) || max_entries == 0 || map.len() < max_entries {
            return;
        }
        map.retain(|_, p| !p.banned_until_ms.is_some_and(|until| now_ms >= until));
        if map.len() >= max_entries
            && let Some(evict_key) = map
                .iter()
                .min_by_key(|(k, v)| (v.banned_until_ms.is_some(), v.score, v.updated_at_ms, *k))
                .map(|(k, _)| *k)
        {
            map.remove(&evict_key);
        }
    }

    /// Records post-handshake misbehavior against authenticated `peer_id` at `addr`.
    ///
    /// Unlike [`Self::record_misbehavior`], this NEVER installs an IP-level ban and NEVER evicts
    /// unrelated sessions sharing `addr`'s public IP (preventing CGNAT collateral blackholing).
    /// When `ban_threshold` is reached, `peer_id` is banned for `ban_duration_ms` and only `addr`
    /// (plus any other sockets explicitly bound to `peer_id`) is evicted.
    pub fn record_identity_misbehavior(
        &mut self,
        peer_id: &[u8; 32],
        addr: SocketAddr,
        points: u32,
        now_ms: u64,
    ) -> MisbehaviorVerdict {
        let mut entry = PeerPenaltyEntry::next_entry(
            self.identity_penalties.get(peer_id).copied(),
            points,
            now_ms,
        );
        Self::ensure_penalty_capacity(
            &mut self.identity_penalties,
            peer_id,
            self.config.max_penalty_entries,
            now_ms,
        );

        let threshold = self.config.ban_threshold.max(1);
        if entry.score >= threshold {
            let until_ms = now_ms.saturating_add(self.config.ban_duration_ms);
            let final_until = entry
                .banned_until_ms
                .map_or(until_ms, |prev| prev.max(until_ms));
            entry.banned_until_ms = Some(final_until);
            self.identity_penalties.insert(*peer_id, entry);
            self.remove_peer(canonical_peer_addr(addr));
            let bound_to_peer: Vec<SocketAddr> = self
                .peer_identities
                .iter()
                .filter_map(|(&sa, id)| (id == peer_id).then_some(sa))
                .collect();
            for sa in bound_to_peer {
                self.remove_peer(sa);
            }
            return MisbehaviorVerdict::Banned {
                score: entry.score,
                until_ms: final_until,
            };
        }
        self.identity_penalties.insert(*peer_id, entry);
        MisbehaviorVerdict::Warned {
            score: entry.score,
            remaining: threshold.saturating_sub(entry.score),
        }
    }

    /// Adds `points` to `addr`'s canonical IP misbehavior score at `now_ms`. Once the score
    /// reaches `ban_threshold`, all active sockets from that IP are evicted and the IP is banned
    /// for `ban_duration_ms`.
    pub fn record_misbehavior(
        &mut self,
        addr: SocketAddr,
        points: u32,
        now_ms: u64,
    ) -> MisbehaviorVerdict {
        let ip = canonical_peer_addr(addr).ip();
        let mut entry =
            PeerPenaltyEntry::next_entry(self.penalties.get(&ip).copied(), points, now_ms);
        Self::ensure_penalty_capacity(
            &mut self.penalties,
            &ip,
            self.config.max_penalty_entries,
            now_ms,
        );

        let threshold = self.config.ban_threshold.max(1);
        if entry.score >= threshold {
            let until_ms = now_ms.saturating_add(self.config.ban_duration_ms);
            let final_until = entry
                .banned_until_ms
                .map_or(until_ms, |prev| prev.max(until_ms));
            entry.banned_until_ms = Some(final_until);
            self.penalties.insert(ip, entry);
            let to_evict: Vec<SocketAddr> = self
                .active
                .keys()
                .copied()
                .filter(|sa| sa.ip() == ip)
                .collect();
            for sa in to_evict {
                self.remove_peer(sa);
            }
            return MisbehaviorVerdict::Banned {
                score: entry.score,
                until_ms: final_until,
            };
        }
        self.penalties.insert(ip, entry);
        MisbehaviorVerdict::Warned {
            score: entry.score,
            remaining: threshold.saturating_sub(entry.score),
        }
    }

    /// Removes all IP and identity bans that have expired by `now_ms`, returning how many entries
    /// were cleared.
    pub fn prune_expired_bans(&mut self, now_ms: u64) -> usize {
        let before = self.penalties.len() + self.identity_penalties.len();
        self.penalties
            .retain(|_, p| !p.banned_until_ms.is_some_and(|until| now_ms >= until));
        self.identity_penalties
            .retain(|_, p| !p.banned_until_ms.is_some_and(|until| now_ms >= until));
        before.saturating_sub(self.penalties.len() + self.identity_penalties.len())
    }

    /// Notes `nbytes` received from an unauthenticated source `addr`'s canonical IP at `now_ms`.
    pub fn note_preauth_received(&mut self, addr: SocketAddr, nbytes: u64, now_ms: u64) {
        let ip = canonical_peer_addr(addr).ip();
        self.ensure_preauth_capacity(&ip);
        let entry = self.preauth.entry(ip).or_insert(PreauthEntry {
            counts: PreauthByteCount::default(),
            last_activity_ms: now_ms,
        });
        entry.counts.note_received(nbytes);
        entry.last_activity_ms = entry.last_activity_ms.max(now_ms);
    }

    /// Checks and accounts for an outbound pre-authentication datagram of `outgoing` bytes to
    /// `addr`'s canonical IP under [`PreauthByteCount`]'s amplification bounds.
    pub fn allow_preauth_send(
        &mut self,
        addr: SocketAddr,
        outgoing: u64,
        kind: PreauthSend,
        now_ms: u64,
    ) -> bool {
        let canonical = canonical_peer_addr(addr);
        if self.is_banned(canonical, now_ms) {
            return false;
        }
        let ip = canonical.ip();
        self.ensure_preauth_capacity(&ip);
        let entry = self.preauth.entry(ip).or_insert(PreauthEntry {
            counts: PreauthByteCount::default(),
            last_activity_ms: now_ms,
        });
        entry.last_activity_ms = entry.last_activity_ms.max(now_ms);
        entry.counts.allow(outgoing, kind)
    }

    /// Clears pre-authentication amplification state for `addr`'s canonical IP once a session is
    /// established.
    pub fn clear_preauth(&mut self, addr: SocketAddr) -> bool {
        self.preauth
            .remove(&canonical_peer_addr(addr).ip())
            .is_some()
    }

    /// Returns the tracked pre-authentication byte counters for `addr`'s canonical IP, if any.
    #[must_use]
    pub fn preauth_counts(&self, addr: SocketAddr) -> Option<PreauthByteCount> {
        self.preauth
            .get(&canonical_peer_addr(addr).ip())
            .map(|e| e.counts)
    }

    fn ensure_preauth_capacity(&mut self, incoming: &IpAddr) {
        if self.preauth.contains_key(incoming) || self.config.max_preauth_entries == 0 {
            return;
        }
        while self.preauth.len() >= self.config.max_preauth_entries {
            let Some(oldest) = self
                .preauth
                .iter()
                .min_by_key(|(k, v)| (v.last_activity_ms, *k))
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.preauth.remove(&oldest);
        }
    }

    /// Total number of currently admitted peers.
    #[must_use]
    pub fn active_len(&self) -> usize {
        self.active.len()
    }

    /// Number of currently admitted inbound peers.
    #[must_use]
    pub const fn inbound_len(&self) -> usize {
        self.inbound_count
    }

    /// Number of currently admitted outbound peers.
    #[must_use]
    pub fn outbound_len(&self) -> usize {
        self.active.len().saturating_sub(self.inbound_count)
    }

    /// Returns `true` if `addr` is currently admitted.
    #[must_use]
    pub fn contains(&self, addr: SocketAddr) -> bool {
        self.active.contains_key(&canonical_peer_addr(addr))
    }

    /// Total number of currently admitted peers (outbound + inbound) in `bucket`.
    #[must_use]
    pub fn subnet_count(&self, bucket: IpSubnetBucket) -> usize {
        self.outbound_subnet_count(bucket)
            .saturating_add(self.inbound_subnet_count(bucket))
    }

    /// Number of currently admitted outbound peers in `bucket`.
    #[must_use]
    pub fn outbound_subnet_count(&self, bucket: IpSubnetBucket) -> usize {
        self.outbound_subnet_counts
            .get(&bucket)
            .copied()
            .unwrap_or(0)
    }

    /// Number of currently admitted inbound peers in `bucket`.
    #[must_use]
    pub fn inbound_subnet_count(&self, bucket: IpSubnetBucket) -> usize {
        self.inbound_subnet_counts
            .get(&bucket)
            .copied()
            .unwrap_or(0)
    }

    /// Timestamp when `addr` was admitted, if currently active.
    #[must_use]
    pub fn admitted_at_ms(&self, addr: SocketAddr) -> Option<u64> {
        self.active
            .get(&canonical_peer_addr(addr))
            .map(|e| e.admitted_at_ms)
    }
}
