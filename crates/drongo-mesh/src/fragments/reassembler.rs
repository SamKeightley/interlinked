//! Bounded, 3-tier priority-isolated `XQF2`/`XQF3` fragment [`Reassembler`] with sparse
//! `BTreeMap` chunk storage, 5-second timeout expiry, per-peer (`8`), per-IP (`2`), and
//! per-subnet (`4`) quotas, deterministic BLAKE3/SplitMix64 eviction, and epoch-tagged `XQF3`
//! isolation across the 5-second rekey grace window.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use interlinked_crypto::blake3_hash;

use super::codec::{MAX_PENDING_PER_PEER, ParsedFragment, canonical_peer_addr, parse_fragment};
use crate::stun_dht::SubnetBucket;

/// Dedicated reserved reassembly slot cap for priority traffic (`1,024` assemblies).
pub const MAX_PRIORITY_REASSEMBLIES: usize = 1_024;
/// Dedicated reserved buffered chunk byte budget (`16 MiB`) for priority traffic.
pub const MAX_PRIORITY_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;

/// In-flight reassembly slot cap for established authenticated peers (`2,048` assemblies).
pub const MAX_ESTABLISHED_REASSEMBLIES: usize = 2_048;
/// Buffered chunk byte budget (`16 MiB`) across established peer in-flight assemblies.
pub const MAX_ESTABLISHED_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;

/// In-flight reassembly slot cap for unauthenticated cookie-verified handshakes (`1,024`).
pub const MAX_UNAUTHENTICATED_REASSEMBLIES: usize = 1_024;
/// Buffered chunk byte budget (`4 MiB`) across unauthenticated cookie-verified assemblies.
pub const MAX_UNAUTHENTICATED_REASSEMBLY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum concurrent unauthenticated in-flight assemblies per non-loopback canonical IP (`2`).
pub const MAX_UNAUTHENTICATED_REASSEMBLIES_PER_IP: usize = 2;
/// Maximum concurrent unauthenticated in-flight assemblies per non-loopback `/24` IPv4 or `/56`
/// IPv6 subnet (`4`).
pub const MAX_UNAUTHENTICATED_REASSEMBLIES_PER_SUBNET: usize = 4;

/// Reassembly entry expiry timeout (`5` seconds).
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

const REASSEMBLY_ENTRY_OVERHEAD_BYTES: usize = 128;
const REASSEMBLY_CHUNK_OVERHEAD_BYTES: usize = 64;
const REASSEMBLY_SWEEP_INTERVAL: Duration = Duration::from_millis(250);
const EVICT_SEED_DOMAIN: &[u8] = b"drongo.mesh.reassembler.evict_seed.v1";

/// Isolation tier selecting which dedicated memory/slot pool a fragment reassembly occupies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReassemblyTier {
    /// Highest-priority isolated pool (`16 MiB` / `1,024` reserved slots).
    Priority,
    /// Authenticated peer session pool (`16 MiB` / `2,048` slots).
    Established,
    /// Unauthenticated pre-auth handshake pool (`4 MiB` / `1,024` slots, `<= 2`/IP, `<= 4`/subnet).
    Unauthenticated,
}

#[derive(Clone, Copy)]
struct PoolLimits {
    pool_cap: usize,
    byte_budget: usize,
    ip_cap: Option<usize>,
    subnet_cap: Option<usize>,
}

impl ReassemblyTier {
    const fn limits(self) -> PoolLimits {
        match self {
            Self::Priority => PoolLimits {
                pool_cap: MAX_PRIORITY_REASSEMBLIES,
                byte_budget: MAX_PRIORITY_REASSEMBLY_BYTES,
                ip_cap: None,
                subnet_cap: None,
            },
            Self::Established => PoolLimits {
                pool_cap: MAX_ESTABLISHED_REASSEMBLIES,
                byte_budget: MAX_ESTABLISHED_REASSEMBLY_BYTES,
                ip_cap: None,
                subnet_cap: None,
            },
            Self::Unauthenticated => PoolLimits {
                pool_cap: MAX_UNAUTHENTICATED_REASSEMBLIES,
                byte_budget: MAX_UNAUTHENTICATED_REASSEMBLY_BYTES,
                ip_cap: Some(MAX_UNAUTHENTICATED_REASSEMBLIES_PER_IP),
                subnet_cap: Some(MAX_UNAUTHENTICATED_REASSEMBLIES_PER_SUBNET),
            },
        }
    }
}

struct Reassembly {
    parts: BTreeMap<u16, Vec<u8>>,
    expected_count: u16,
    is_authenticated: bool,
    auth_key_epoch: u64,
    payload_bytes: usize,
    stored_bytes: usize,
    started: Instant,
}

#[derive(Default)]
struct PoolState {
    entries: HashMap<(SocketAddr, u64), Reassembly>,
    per_peer: HashMap<SocketAddr, VecDeque<u64>>,
    per_ip: HashMap<IpAddr, VecDeque<(SocketAddr, u64)>>,
    per_subnet: HashMap<SubnetBucket, VecDeque<(SocketAddr, u64)>>,
    expiry_queue: VecDeque<(Instant, SocketAddr, u64)>,
    total_bytes: usize,
    last_sweep: Option<Instant>,
    evict_state: u64,
}

impl PoolState {
    fn next_evict_u64(&mut self) -> u64 {
        if self.evict_state == 0 {
            let digest = blake3_hash(EVICT_SEED_DOMAIN);
            let mut seed_bytes = [0u8; 8];
            seed_bytes.copy_from_slice(&digest[..8]);
            self.evict_state = u64::from_le_bytes(seed_bytes) | 1;
        }
        // Deterministic SplitMix64 step (zero external RNG dependency).
        self.evict_state = self.evict_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.evict_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn remove_entry(&mut self, key: (SocketAddr, u64)) -> Option<Reassembly> {
        let removed = self.entries.remove(&key)?;
        self.total_bytes = self.total_bytes.saturating_sub(removed.stored_bytes);
        remove_from_deque_map(&mut self.per_peer, &key.0, &key.1);
        let sb = SubnetBucket::from_ip(key.0.ip());
        if sb != SubnetBucket::Loopback {
            remove_from_deque_map(&mut self.per_ip, &key.0.ip(), &key);
            remove_from_deque_map(&mut self.per_subnet, &sb, &key);
        }
        Some(removed)
    }

    fn remove_peer(&mut self, peer: SocketAddr) {
        let Some(ids) = self.per_peer.remove(&peer) else {
            return;
        };
        let sb = SubnetBucket::from_ip(peer.ip());
        for msg_id in ids {
            let key = (peer, msg_id);
            if let Some(removed) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.stored_bytes);
            }
            if sb != SubnetBucket::Loopback {
                remove_from_deque_map(&mut self.per_ip, &peer.ip(), &key);
                remove_from_deque_map(&mut self.per_subnet, &sb, &key);
            }
        }
    }

    fn expire_stale(
        &mut self,
        now: Instant,
        mut expired_auth: Option<&mut Vec<(SocketAddr, u64, u64)>>,
    ) {
        while let Some(&(started, src, msg_id)) = self.expiry_queue.front() {
            if now.saturating_duration_since(started) < REASSEMBLY_TIMEOUT {
                break;
            }
            self.expiry_queue.pop_front();
            let is_live = self
                .entries
                .get(&(src, msg_id))
                .is_some_and(|r| r.started == started);
            if is_live
                && let Some(removed) = self.remove_entry((src, msg_id))
                && removed.is_authenticated
                && let Some(out) = expired_auth.as_deref_mut()
            {
                out.push((src, msg_id, removed.auth_key_epoch));
            }
        }
        self.maybe_compact_expiry_queue(now);
    }

    fn maybe_compact_expiry_queue(&mut self, now: Instant) {
        let overgrown = self.expiry_queue.len() > self.entries.len().saturating_mul(4) + 128;
        let periodic = self
            .last_sweep
            .is_some_and(|t| now.saturating_duration_since(t) >= REASSEMBLY_SWEEP_INTERVAL)
            && self.expiry_queue.len() > self.entries.len().saturating_mul(2) + 32;
        if overgrown || periodic {
            let entries = &self.entries;
            self.expiry_queue.retain(|&(started, src, msg_id)| {
                entries
                    .get(&(src, msg_id))
                    .is_some_and(|r| r.started == started)
            });
            self.last_sweep = Some(now);
        } else if self.last_sweep.is_none() {
            self.last_sweep = Some(now);
        }
    }

    fn enforce_peer_quota(&mut self, src: SocketAddr) {
        while self
            .per_peer
            .get(&src)
            .is_some_and(|q| q.len() >= MAX_PENDING_PER_PEER)
        {
            let Some(oldest_id) = self.per_peer.get(&src).and_then(|q| q.front().copied()) else {
                break;
            };
            if self.remove_entry((src, oldest_id)).is_none()
                && let Some(q) = self.per_peer.get_mut(&src)
            {
                q.pop_front();
            }
        }
    }

    fn enforce_ip_and_subnet_quotas(&mut self, src: SocketAddr, limits: PoolLimits) {
        let sb = SubnetBucket::from_ip(src.ip());
        if sb == SubnetBucket::Loopback {
            return;
        }
        if let Some(ip_cap) = limits.ip_cap {
            let ip = src.ip();
            while self.per_ip.get(&ip).is_some_and(|q| q.len() >= ip_cap) {
                let Some(oldest) = self.per_ip.get(&ip).and_then(|q| q.front().copied()) else {
                    break;
                };
                if self.remove_entry(oldest).is_none()
                    && let Some(q) = self.per_ip.get_mut(&ip)
                {
                    q.pop_front();
                }
            }
        }
        if let Some(subnet_cap) = limits.subnet_cap {
            while self
                .per_subnet
                .get(&sb)
                .is_some_and(|q| q.len() >= subnet_cap)
            {
                let Some(oldest) = self.per_subnet.get(&sb).and_then(|q| q.front().copied()) else {
                    break;
                };
                if self.remove_entry(oldest).is_none()
                    && let Some(q) = self.per_subnet.get_mut(&sb)
                {
                    q.pop_front();
                }
            }
        }
    }

    fn make_room_for_new(&mut self, src: SocketAddr, incoming_bytes: usize, limits: PoolLimits) {
        self.enforce_peer_quota(src);
        self.enforce_ip_and_subnet_quotas(src, limits);
        let subnet_fair = limits.subnet_cap.is_some();
        while !self.entries.is_empty()
            && (self.entries.len() >= limits.pool_cap
                || self.total_bytes.saturating_add(incoming_bytes) > limits.byte_budget)
        {
            if !self.evict_one_fair(None, subnet_fair) {
                break;
            }
        }
    }

    fn free_bytes_excluding(
        &mut self,
        keep: (SocketAddr, u64),
        incoming_bytes: usize,
        limits: PoolLimits,
    ) {
        let subnet_fair = limits.subnet_cap.is_some();
        while self.total_bytes.saturating_add(incoming_bytes) > limits.byte_budget {
            if !self.evict_one_fair(Some(keep), subnet_fair) {
                break;
            }
        }
    }

    fn evict_one_fair(&mut self, exclude: Option<(SocketAddr, u64)>, subnet_fair: bool) -> bool {
        if let Some(victim) = self.heaviest_peer_victim(exclude) {
            return self.remove_entry(victim).is_some();
        }
        if subnet_fair && self.evict_subnet_fair(exclude) {
            return true;
        }
        if self.evict_oldest_fifo(exclude) {
            return true;
        }
        if let Some(key) = self.entries.keys().copied().find(|&k| exclude != Some(k)) {
            return self.remove_entry(key).is_some();
        }
        false
    }

    fn heaviest_peer_victim(
        &self,
        exclude: Option<(SocketAddr, u64)>,
    ) -> Option<(SocketAddr, u64)> {
        self.per_peer
            .iter()
            .filter_map(|(&peer, ids)| {
                if ids.len() <= 1 {
                    return None;
                }
                let victim_id = ids
                    .iter()
                    .copied()
                    .find(|&id| exclude != Some((peer, id)))?;
                let started = self.entries.get(&(peer, victim_id))?.started;
                Some((ids.len(), Reverse(started), (peer, victim_id)))
            })
            .max_by_key(|&(cnt, rev_started, _)| (cnt, rev_started))
            .map(|(_, _, key)| key)
    }

    fn evict_subnet_fair(&mut self, exclude: Option<(SocketAddr, u64)>) -> bool {
        if let Some(victim) = heaviest_bucket_victim(&self.per_ip, &self.entries, exclude) {
            return self.remove_entry(victim).is_some();
        }
        if let Some(victim) = heaviest_bucket_victim(&self.per_subnet, &self.entries, exclude) {
            return self.remove_entry(victim).is_some();
        }
        let mut candidates: Vec<(SocketAddr, u64)> = Vec::with_capacity(16);
        for &(started, src, msg_id) in &self.expiry_queue {
            let key = (src, msg_id);
            if exclude != Some(key) && self.entries.get(&key).is_some_and(|r| r.started == started)
            {
                candidates.push(key);
                if candidates.len() >= 16 {
                    break;
                }
            }
        }
        if !candidates.is_empty() {
            let pick = (self.next_evict_u64() as usize) % candidates.len();
            return self.remove_entry(candidates[pick]).is_some();
        }
        false
    }

    fn evict_oldest_fifo(&mut self, exclude: Option<(SocketAddr, u64)>) -> bool {
        let mut skipped: Vec<(Instant, SocketAddr, u64)> = Vec::new();
        let mut evicted = false;
        while let Some((started, src, msg_id)) = self.expiry_queue.pop_front() {
            let key = (src, msg_id);
            if !self.entries.get(&key).is_some_and(|r| r.started == started) {
                continue;
            }
            if exclude == Some(key) {
                skipped.push((started, src, msg_id));
                continue;
            }
            if self.remove_entry(key).is_some() {
                evicted = true;
                break;
            }
        }
        for item in skipped.into_iter().rev() {
            self.expiry_queue.push_front(item);
        }
        evicted
    }

    fn insert_new_entry(
        &mut self,
        src: SocketAddr,
        parsed: ParsedFragment<'_>,
        auth_key_epoch: u64,
        chunk_cost: usize,
        limits: PoolLimits,
        now: Instant,
    ) -> bool {
        let new_entry_cost = REASSEMBLY_ENTRY_OVERHEAD_BYTES.saturating_add(chunk_cost);
        self.make_room_for_new(src, new_entry_cost, limits);
        if self.entries.len() >= limits.pool_cap
            || self.total_bytes.saturating_add(new_entry_cost) > limits.byte_budget
        {
            return false;
        }
        let key = (src, parsed.message_id);
        self.entries.insert(
            key,
            Reassembly {
                parts: BTreeMap::new(),
                expected_count: parsed.count,
                is_authenticated: parsed.is_authenticated,
                auth_key_epoch,
                payload_bytes: 0,
                stored_bytes: REASSEMBLY_ENTRY_OVERHEAD_BYTES,
                started: now,
            },
        );
        self.total_bytes = self
            .total_bytes
            .saturating_add(REASSEMBLY_ENTRY_OVERHEAD_BYTES);
        self.per_peer
            .entry(src)
            .or_default()
            .push_back(parsed.message_id);
        let sb = SubnetBucket::from_ip(src.ip());
        if sb != SubnetBucket::Loopback {
            self.per_ip.entry(src.ip()).or_default().push_back(key);
            self.per_subnet.entry(sb).or_default().push_back(key);
        }
        self.expiry_queue.push_back((now, src, parsed.message_id));
        true
    }

    fn absorb_parsed(
        &mut self,
        src: SocketAddr,
        parsed: ParsedFragment<'_>,
        auth_key_epoch: u64,
        limits: PoolLimits,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let key = (src, parsed.message_id);
        let chunk_cost = REASSEMBLY_CHUNK_OVERHEAD_BYTES.saturating_add(parsed.chunk.len());
        if !self.entries.contains_key(&key)
            && !self.insert_new_entry(src, parsed, auth_key_epoch, chunk_cost, limits, now)
        {
            return None;
        }

        let need_insert = {
            let entry = self.entries.get(&key)?;
            if entry.expected_count != parsed.count
                || entry.is_authenticated != parsed.is_authenticated
                || entry.auth_key_epoch != auth_key_epoch
            {
                return None;
            }
            !entry.parts.contains_key(&parsed.index)
        };

        if need_insert {
            if self.total_bytes.saturating_add(chunk_cost) > limits.byte_budget {
                self.free_bytes_excluding(key, chunk_cost, limits);
                if self.total_bytes.saturating_add(chunk_cost) > limits.byte_budget {
                    return None;
                }
            }
            let entry = self.entries.get_mut(&key)?;
            entry.parts.insert(parsed.index, parsed.chunk.to_vec());
            entry.payload_bytes = entry.payload_bytes.saturating_add(parsed.chunk.len());
            entry.stored_bytes = entry.stored_bytes.saturating_add(chunk_cost);
            self.total_bytes = self.total_bytes.saturating_add(chunk_cost);
        }

        if self.entries.get(&key)?.parts.len() < usize::from(parsed.count) {
            return None;
        }
        let done = self.remove_entry(key)?;
        let mut packet = Vec::with_capacity(done.payload_bytes);
        for (_, part) in done.parts {
            packet.extend_from_slice(&part);
        }
        Some(packet)
    }
}

fn remove_from_deque_map<K, V>(map: &mut HashMap<K, VecDeque<V>>, key: &K, value: &V)
where
    K: Eq + std::hash::Hash,
    V: PartialEq,
{
    if let Some(queue) = map.get_mut(key) {
        if let Some(pos) = queue.iter().position(|item| item == value) {
            queue.remove(pos);
        }
        if queue.is_empty() {
            map.remove(key);
        }
    }
}

fn heaviest_bucket_victim<K>(
    buckets: &HashMap<K, VecDeque<(SocketAddr, u64)>>,
    entries: &HashMap<(SocketAddr, u64), Reassembly>,
    exclude: Option<(SocketAddr, u64)>,
) -> Option<(SocketAddr, u64)> {
    buckets
        .values()
        .filter_map(|keys| {
            if keys.len() <= 1 {
                return None;
            }
            let victim_key = keys.iter().copied().find(|&k| exclude != Some(k))?;
            let started = entries.get(&victim_key)?.started;
            Some((keys.len(), Reverse(started), victim_key))
        })
        .max_by_key(|&(cnt, rev_started, _)| (cnt, rev_started))
        .map(|(_, _, key)| key)
}

/// Bounded, priority-isolated 3-pool reassembler of `XQF2`/`XQF3` fragments keyed by
/// `(canonical_peer_addr, message_id)`:
/// 1. **`Priority` pool:** `1,024` slots / `16 MiB` (never evicted by lower tiers).
/// 2. **`Established` pool:** `2,048` slots / `16 MiB` for authenticated peer sessions.
/// 3. **`Unauthenticated` pool:** `1,024` slots / `4 MiB` with `<= 2` per IP and `<= 4` per
///    `/24` IPv4 or `/56` IPv6 subnet quotas (loopback exempt).
#[derive(Default)]
pub struct Reassembler {
    priority: PoolState,
    established: PoolState,
    unauthenticated: PoolState,
    pending_expired_auth: Vec<(SocketAddr, u64, u64)>,
}

impl Reassembler {
    /// Creates an empty [`Reassembler`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Absorbs one fragment datagram into its strictly isolated [`ReassemblyTier`] pool at
    /// `auth_key_epoch = 0`; returns the complete packet once the final chunk arrives.
    pub fn absorb_tiered(
        &mut self,
        src: SocketAddr,
        tier: ReassemblyTier,
        datagram: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        self.absorb_tiered_with_epoch(src, tier, datagram, 0, now)
    }

    /// Absorbs one fragment datagram bound to `auth_key_epoch` (`0` for unauthenticated `XQF2`)
    /// into its strictly isolated [`ReassemblyTier`] pool, recording any expired authenticated
    /// `XQF3` entries into `pending_expired_auth` even when triggered by an `XQF2` arrival.
    pub fn absorb_tiered_with_epoch(
        &mut self,
        src: SocketAddr,
        tier: ReassemblyTier,
        datagram: &[u8],
        auth_key_epoch: u64,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let parsed = parse_fragment(datagram)?;
        if parsed.is_authenticated && tier == ReassemblyTier::Unauthenticated {
            return None;
        }
        let src = canonical_peer_addr(src);

        self.priority
            .expire_stale(now, Some(&mut self.pending_expired_auth));
        self.established
            .expire_stale(now, Some(&mut self.pending_expired_auth));
        self.unauthenticated.expire_stale(now, None);

        let limits = tier.limits();
        let pool = match tier {
            ReassemblyTier::Priority => &mut self.priority,
            ReassemblyTier::Established => &mut self.established,
            ReassemblyTier::Unauthenticated => &mut self.unauthenticated,
        };
        pool.absorb_parsed(src, parsed, auth_key_epoch, limits, now)
    }

    /// Returns `true` iff `(src, message_id)` is currently an active, unexpired authenticated
    /// `XQF3` reassembly entry for `auth_key_epoch` in `tier`.
    #[must_use]
    pub fn has_active_authenticated_for_epoch(
        &self,
        src: SocketAddr,
        tier: ReassemblyTier,
        message_id: u64,
        auth_key_epoch: u64,
        now: Instant,
    ) -> bool {
        let key = (canonical_peer_addr(src), message_id);
        let pool = match tier {
            ReassemblyTier::Priority => &self.priority,
            ReassemblyTier::Established => &self.established,
            ReassemblyTier::Unauthenticated => return false,
        };
        pool.entries.get(&key).is_some_and(|entry| {
            entry.is_authenticated
                && entry.auth_key_epoch == auth_key_epoch
                && now.saturating_duration_since(entry.started) < REASSEMBLY_TIMEOUT
        })
    }

    /// Expires timed-out entries across authenticated (`Priority` and `Established`) pools and
    /// drains any buffered expirations collected during prior calls, returning
    /// `(peer, message_id, auth_key_epoch)` tuples for [`super::codec::FragReplayWindow`].
    pub fn expire_stale_authenticated(&mut self, now: Instant) -> Vec<(SocketAddr, u64, u64)> {
        let mut expired = std::mem::take(&mut self.pending_expired_auth);
        self.priority.expire_stale(now, Some(&mut expired));
        self.established.expire_stale(now, Some(&mut expired));
        expired
    }

    /// Removes all in-flight assemblies for `peer` across all three tiers.
    pub fn remove_peer(&mut self, peer: SocketAddr) {
        let peer = canonical_peer_addr(peer);
        self.pending_expired_auth.retain(|&(p, _, _)| p != peer);
        self.priority.remove_peer(peer);
        self.established.remove_peer(peer);
        self.unauthenticated.remove_peer(peer);
    }

    /// Total in-flight reassemblies across all three pools.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.priority.entries.len()
            + self.established.entries.len()
            + self.unauthenticated.entries.len()
    }

    /// In-flight reassemblies in the `Priority` pool.
    #[must_use]
    pub fn pending_priority_count(&self) -> usize {
        self.priority.entries.len()
    }

    /// In-flight reassemblies in the `Unauthenticated` pool.
    #[must_use]
    pub fn pending_unauthenticated_count(&self) -> usize {
        self.unauthenticated.entries.len()
    }

    /// Accounted bytes buffered in the `Priority` pool.
    #[must_use]
    pub const fn total_priority_bytes(&self) -> usize {
        self.priority.total_bytes
    }

    /// Accounted bytes buffered in the `Established` pool.
    #[must_use]
    pub const fn total_established_bytes(&self) -> usize {
        self.established.total_bytes
    }

    /// Accounted bytes buffered in the `Unauthenticated` pool.
    #[must_use]
    pub const fn total_unauthenticated_bytes(&self) -> usize {
        self.unauthenticated.total_bytes
    }
}
