//! Post-quantum signed causal Merkle CRDT DAG (`CollabNode` & `CollabDag`) for zero-server
//! discussions, issues, `DecisionPin`s, ADRs, `WorkSpec`s, and `ReviewVerdict`s (`OPS-02`, `OPS-03`).

use std::collections::{BTreeMap, BTreeSet};

use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HybridSignPublicKey, HybridSignature, blake3_hash, ct_eq,
};

use crate::IdentityError;
use crate::grant::IdentityNode;

const COLLAB_NODE_DOMAIN: &[u8] = b"interlinked.collab.node.v1";
const HLC_WALL_MASK: u64 = 0x0000_ffff_ffff_ffff;

/// 64-bit Hybrid Logical Clock timestamp (`48`-bit physical milliseconds + `16`-bit logical counter).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct HlcTimestamp {
    pub wall_ms: u64,
    pub logical: u16,
}

impl HlcTimestamp {
    /// Creates an [`HlcTimestamp`] clamping `wall_ms` to the 48-bit HLC physical clock envelope.
    #[must_use]
    pub const fn new(wall_ms: u64, logical: u16) -> Self {
        Self {
            wall_ms: wall_ms & HLC_WALL_MASK,
            logical,
        }
    }

    /// Packs this timestamp into a monotonic big-sortable `u64` (`(wall_ms << 16) | logical`).
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        ((self.wall_ms & HLC_WALL_MASK) << 16) | (self.logical as u64)
    }

    /// Unpacks a `u64` representation back into [`HlcTimestamp`].
    #[must_use]
    pub const fn from_u64(packed: u64) -> Self {
        Self {
            wall_ms: (packed >> 16) & HLC_WALL_MASK,
            logical: (packed & 0xffff) as u16,
        }
    }

    /// Advances the local HLC for a newly authored local event at `physical_now_ms`.
    #[must_use]
    pub fn tick_local(self, physical_now_ms: u64) -> Self {
        let now_clamped = physical_now_ms & HLC_WALL_MASK;
        if now_clamped > self.wall_ms {
            Self {
                wall_ms: now_clamped,
                logical: 0,
            }
        } else {
            Self {
                wall_ms: self.wall_ms,
                logical: self.logical.saturating_add(1),
            }
        }
    }

    /// Advances the local HLC upon observing a remote causal timestamp `remote` at `physical_now_ms`.
    #[must_use]
    pub fn observe_remote(self, remote: Self, physical_now_ms: u64) -> Self {
        let now_clamped = physical_now_ms & HLC_WALL_MASK;
        let max_wall = self.wall_ms.max(remote.wall_ms).max(now_clamped);
        let logical = if max_wall == self.wall_ms && max_wall == remote.wall_ms {
            self.logical.max(remote.logical).saturating_add(1)
        } else if max_wall == self.wall_ms {
            self.logical.saturating_add(1)
        } else if max_wall == remote.wall_ms {
            remote.logical.saturating_add(1)
        } else {
            0
        };
        Self {
            wall_ms: max_wall,
            logical,
        }
    }
}

/// Artifact classification within the decentralized collaboration CRDT DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CollabKind {
    Discussion = 1,
    Issue = 2,
    DecisionPin = 3,
    Adr = 4,
    WorkSpec = 5,
    ReviewVerdict = 6,
}

/// Content-addressed, post-quantum signed causal Merkle CRDT node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollabNode {
    pub node_id: [u8; 32],
    pub parents: Vec<[u8; 32]>,
    pub hlc: HlcTimestamp,
    pub author_key_id: [u8; 32],
    pub author_did: String,
    pub kind: CollabKind,
    pub bound_symbols: Vec<(u128, [u8; 32])>,
    pub body: Vec<u8>,
    pub signature: HybridSignature,
}

impl CollabNode {
    /// Canonical BLAKE3 content digest over normalized causal parents, HLC, author, kind,
    /// `@symbol` contract bindings, and payload body.
    #[must_use]
    pub fn compute_expected_id(&self) -> [u8; 32] {
        let mut sorted_parents = self.parents.clone();
        sorted_parents.sort_unstable();
        sorted_parents.dedup();

        let mut preimage = Vec::with_capacity(
            128 + sorted_parents.len() * 32 + self.bound_symbols.len() * 48 + self.body.len(),
        );
        preimage.extend_from_slice(b"interlinked.collab.merkle.v1");
        preimage.extend_from_slice(&(sorted_parents.len() as u32).to_le_bytes());
        for parent in &sorted_parents {
            preimage.extend_from_slice(parent);
        }
        preimage.extend_from_slice(&self.hlc.to_u64().to_le_bytes());
        preimage.extend_from_slice(&self.author_key_id);
        preimage.extend_from_slice(&(self.author_did.len() as u32).to_le_bytes());
        preimage.extend_from_slice(self.author_did.as_bytes());
        preimage.push(self.kind as u8);
        preimage.extend_from_slice(&(self.bound_symbols.len() as u32).to_le_bytes());
        for &(sym_id, contract_hash) in &self.bound_symbols {
            preimage.extend_from_slice(&sym_id.to_le_bytes());
            preimage.extend_from_slice(&contract_hash);
        }
        preimage.extend_from_slice(&(self.body.len() as u64).to_le_bytes());
        preimage.extend_from_slice(&self.body);
        blake3_hash(&preimage)
    }

    /// Creates and signs a canonical [`CollabNode`] (deduplicating & sorting `parents`).
    #[must_use]
    pub fn create_signed(
        mut parents: Vec<[u8; 32]>,
        hlc: HlcTimestamp,
        kind: CollabKind,
        bound_symbols: Vec<(u128, [u8; 32])>,
        body: Vec<u8>,
        author_kp: &AgilePeerKeypair,
    ) -> Self {
        parents.sort_unstable();
        parents.dedup();
        let author = author_kp.identity();
        let mut node = Self {
            node_id: [0u8; 32],
            parents,
            hlc,
            author_key_id: author.key_id,
            author_did: author.did.clone(),
            kind,
            bound_symbols,
            body,
            signature: HybridSignature::zeroed(),
        };
        node.node_id = node.compute_expected_id();
        node.signature = author_kp.sign(COLLAB_NODE_DOMAIN, &node.node_id);
        node
    }

    /// Verifies content-addressed `node_id`, acyclicity against direct self-parenting, and
    /// offline post-quantum `HybridSignature` (`OPS-03`).
    pub fn verify_offline(
        &self,
        author_sign_pub: &HybridSignPublicKey,
    ) -> Result<(), IdentityError> {
        let expected_id = self.compute_expected_id();
        if !ct_eq(&self.node_id, &expected_id) {
            return Err(IdentityError::CollabNodeIdMismatch);
        }
        if self.parents.iter().any(|p| ct_eq(p, &self.node_id)) {
            return Err(IdentityError::SelfParentCycle);
        }
        if !AgilePeerIdentity::verify_sig(
            author_sign_pub,
            COLLAB_NODE_DOMAIN,
            &self.node_id,
            &self.signature,
        ) {
            return Err(IdentityError::InvalidCollabSignature);
        }
        Ok(())
    }
}

/// `I`-confluent causal Merkle CRDT DAG enforcing offline PQ signature admission (`OPS-03`)
/// and deterministic topological + `(hlc, node_id)` ordering.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollabDag {
    authorized_signers: BTreeMap<[u8; 32], HybridSignPublicKey>,
    nodes: BTreeMap<[u8; 32], CollabNode>,
}

impl CollabDag {
    /// Creates an empty [`CollabDag`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds authorized signers from an [`IdentityNode`] (root + active non-expired devices).
    #[must_use]
    pub fn from_identity_node(identity: &IdentityNode, now_ms: u64) -> Self {
        let mut dag = Self::new();
        dag.authorize_signer(
            identity.root_identity.key_id,
            identity.root_identity.sign_pub.clone(),
        );
        for (dev_id, del) in &identity.delegations {
            if !identity.revoked_device_keys.contains(dev_id)
                && del.verify(&identity.root_identity.sign_pub, now_ms).is_ok()
            {
                dag.authorize_signer(*dev_id, del.device_sign_pub.clone());
            }
        }
        dag
    }

    /// Registers an authorized contributor signing key.
    pub fn authorize_signer(&mut self, key_id: [u8; 32], sign_pub: HybridSignPublicKey) {
        self.authorized_signers.insert(key_id, sign_pub);
    }

    /// Removes a contributor signing key from future admission.
    pub fn revoke_signer(&mut self, key_id: &[u8; 32]) {
        self.authorized_signers.remove(key_id);
    }

    /// Number of verified [`CollabNode`]s in the DAG.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when the DAG holds zero nodes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Looks up a verified [`CollabNode`] by its 32-byte `node_id`.
    #[must_use]
    pub fn get(&self, node_id: &[u8; 32]) -> Option<&CollabNode> {
        self.nodes.get(node_id)
    }

    /// Verifies `node` offline against authorized contributor keys (`OPS-03`) and inserts it into
    /// the CRDT semilattice. Returns `Ok(true)` if newly inserted, `Ok(false)` if already present.
    pub fn insert_verified(&mut self, node: CollabNode) -> Result<bool, IdentityError> {
        if self.nodes.contains_key(&node.node_id) {
            return Ok(false);
        }
        let Some(sign_pub) = self.authorized_signers.get(&node.author_key_id) else {
            return Err(IdentityError::UnauthorizedCollabAuthor);
        };
        node.verify_offline(sign_pub)?;
        self.nodes.insert(node.node_id, node);
        Ok(true)
    }

    /// Commutative, associative, idempotent (`I`-confluent) CRDT join with `other`, re-verifying
    /// every incoming node against local `authorized_signers` (`OPS-03`).
    pub fn merge(&mut self, other: &Self) -> Result<usize, IdentityError> {
        let mut added = 0usize;
        for node in other.nodes.values() {
            if self.insert_verified(node.clone())? {
                added += 1;
            }
        }
        Ok(added)
    }

    /// Produces a deterministic causal linearization of all nodes in the DAG: every present parent
    /// precedes its children, and concurrent frontier nodes break ties deterministically by
    /// `(hlc, node_id)`.
    #[must_use]
    pub fn causal_order(&self) -> Vec<&CollabNode> {
        let mut in_degree: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        let mut children: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();

        for (id, node) in &self.nodes {
            let mut deg = 0usize;
            for parent in &node.parents {
                if self.nodes.contains_key(parent) {
                    deg += 1;
                    children.entry(*parent).or_default().push(*id);
                }
            }
            in_degree.insert(*id, deg);
        }

        let mut ready: BTreeSet<(HlcTimestamp, [u8; 32])> = BTreeSet::new();
        for (id, &deg) in &in_degree {
            if deg == 0
                && let Some(node) = self.nodes.get(id)
            {
                ready.insert((node.hlc, *id));
            }
        }

        let mut ordered = Vec::with_capacity(self.nodes.len());
        while let Some((_, next_id)) = ready.pop_first() {
            if let Some(node) = self.nodes.get(&next_id) {
                ordered.push(node);
            }
            if let Some(kids) = children.get(&next_id) {
                release_ready_children(kids, &self.nodes, &mut in_degree, &mut ready);
            }
        }
        ordered
    }

    /// Scans `@symbol` contract bindings across all [`CollabNode`]s against `live_contracts`,
    /// returning `(node_id, symbol_id)` pairs exhibiting `CONTRACT_DRIFT` (`OPS-02`).
    #[must_use]
    pub fn detect_contract_drift(
        &self,
        live_contracts: &BTreeMap<u128, [u8; 32]>,
    ) -> Vec<([u8; 32], u128)> {
        let mut drifted = Vec::new();
        for node in self.causal_order() {
            for &(sym_id, expected_hash) in &node.bound_symbols {
                match live_contracts.get(&sym_id) {
                    Some(live_hash) if ct_eq(live_hash, &expected_hash) => {}
                    _ => drifted.push((node.node_id, sym_id)),
                }
            }
        }
        drifted
    }
}

fn release_ready_children(
    kids: &[[u8; 32]],
    nodes: &BTreeMap<[u8; 32], CollabNode>,
    in_degree: &mut BTreeMap<[u8; 32], usize>,
    ready: &mut BTreeSet<(HlcTimestamp, [u8; 32])>,
) {
    for kid in kids {
        if let Some(deg) = in_degree.get_mut(kid) {
            *deg = deg.saturating_sub(1);
            if *deg == 0
                && let Some(kid_node) = nodes.get(kid)
            {
                ready.insert((kid_node.hlc, *kid));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hlc_monotonic_local_and_remote_causality() {
        let t0 = HlcTimestamp::new(1_000, 0);
        let t1 = t0.tick_local(1_000);
        assert_eq!(t1, HlcTimestamp::new(1_000, 1));

        let t2 = t1.tick_local(1_005);
        assert_eq!(t2, HlcTimestamp::new(1_005, 0));

        let remote_future = HlcTimestamp::new(2_000, 4);
        let t3 = t2.observe_remote(remote_future, 1_010);
        assert_eq!(t3, HlcTimestamp::new(2_000, 5));
        assert!(t0 < t1 && t1 < t2 && t2 < t3);
        assert_eq!(HlcTimestamp::from_u64(t3.to_u64()), t3);
    }

    #[test]
    fn collab_dag_rejects_forged_signatures_and_converges_commutatively() {
        let alice_kp = AgilePeerKeypair::from_seed(&[0xa1u8; 32]);
        let bob_kp = AgilePeerKeypair::from_seed(&[0xb2u8; 32]);
        let mallory_kp = AgilePeerKeypair::from_seed(&[0xc3u8; 32]);

        let root_node = CollabNode::create_signed(
            Vec::new(),
            HlcTimestamp::new(100, 0),
            CollabKind::Adr,
            vec![(42, [0x99u8; 32])],
            b"ADR-0001: Zero-dependency PQC baseline".to_vec(),
            &alice_kp,
        );
        let branch_a = CollabNode::create_signed(
            vec![root_node.node_id],
            HlcTimestamp::new(110, 0),
            CollabKind::DecisionPin,
            Vec::new(),
            b"Pin ML-KEM implicit rejection".to_vec(),
            &alice_kp,
        );
        let branch_b = CollabNode::create_signed(
            vec![root_node.node_id],
            HlcTimestamp::new(105, 2),
            CollabKind::ReviewVerdict,
            Vec::new(),
            b"Approved by Bob".to_vec(),
            &bob_kp,
        );
        let merge_reply = CollabNode::create_signed(
            vec![branch_a.node_id, branch_b.node_id],
            HlcTimestamp::new(120, 0),
            CollabKind::Discussion,
            Vec::new(),
            b"Converged decision".to_vec(),
            &bob_kp,
        );

        let mut replica1 = CollabDag::new();
        replica1.authorize_signer(
            alice_kp.identity().key_id,
            alice_kp.identity().sign_pub.clone(),
        );
        replica1.authorize_signer(bob_kp.identity().key_id, bob_kp.identity().sign_pub.clone());
        let mut replica2 = replica1.clone();

        // OPS-03: unauthorized author & tampered body both fail offline check before CRDT admission
        let unauthorized = CollabNode::create_signed(
            Vec::new(),
            HlcTimestamp::new(130, 0),
            CollabKind::Issue,
            Vec::new(),
            b"spam".to_vec(),
            &mallory_kp,
        );
        assert_eq!(
            replica1.insert_verified(unauthorized),
            Err(IdentityError::UnauthorizedCollabAuthor)
        );

        let mut tampered = branch_a.clone();
        tampered.body.push(b'!');
        assert_eq!(
            replica1.insert_verified(tampered),
            Err(IdentityError::CollabNodeIdMismatch)
        );

        let root_id = root_node.node_id;
        let a_id = branch_a.node_id;
        let b_id = branch_b.node_id;
        let merge_id = merge_reply.node_id;

        // Insert in opposite out-of-order sequences across replica1 and replica2
        replica1.insert_verified(root_node.clone()).unwrap();
        replica1.insert_verified(branch_a.clone()).unwrap();
        replica1.insert_verified(merge_reply.clone()).unwrap();

        replica2.insert_verified(merge_reply).unwrap();
        replica2.insert_verified(branch_b).unwrap();
        replica2.insert_verified(root_node).unwrap();

        replica1.merge(&replica2).unwrap();
        replica2.insert_verified(branch_a).unwrap();

        assert_eq!(replica1.len(), 4);
        assert_eq!(replica1, replica2);

        let order1: Vec<[u8; 32]> = replica1
            .causal_order()
            .into_iter()
            .map(|n| n.node_id)
            .collect();
        let order2: Vec<[u8; 32]> = replica2
            .causal_order()
            .into_iter()
            .map(|n| n.node_id)
            .collect();
        assert_eq!(order1, vec![root_id, b_id, a_id, merge_id]);
        assert_eq!(order1, order2);

        // OPS-02 contract drift check
        let mut live = BTreeMap::new();
        live.insert(42u128, [0x99u8; 32]);
        assert!(replica1.detect_contract_drift(&live).is_empty());
        live.insert(42u128, [0x88u8; 32]);
        assert_eq!(
            replica1.detect_contract_drift(&live),
            vec![(root_id, 42u128)]
        );
    }
}
