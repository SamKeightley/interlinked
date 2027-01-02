//! Genesis [`IdentityNode`], rotated [`DeviceDelegation`] envelopes, `<= 30m` [`AgentGrant`]s,
//! and [`PatchAttestation`] verification (`DRG-02`, `AGT-01`).

use std::collections::{BTreeMap, BTreeSet};

use interlinked_crypto::{
    AgilePeerIdentity, AgilePeerKeypair, HybridKemPublicKey, HybridSignPublicKey, HybridSignature,
    ct_eq,
};

use crate::IdentityError;

/// Hard maximum lifetime of any [`AgentGrant`]: 30 minutes (`1,800,000` milliseconds).
pub const MAX_AGENT_GRANT_TTL_MS: u64 = 1_800_000;

const DEVICE_DELEGATION_DOMAIN: &[u8] = b"interlinked.identity.device_delegation.v1";
const DEVICE_ROTATION_DOMAIN: &[u8] = b"interlinked.identity.device_rotation.v1";
const AGENT_GRANT_DOMAIN: &[u8] = b"interlinked.identity.agent_grant.v1";
const PATCH_ATTESTATION_DOMAIN: &[u8] = b"interlinked.identity.patch_attestation.v1";

/// Root-signed delegation binding an OS hardware-sealed device keypair to a genesis [`IdentityNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDelegation {
    pub delegation_id: [u8; 16],
    pub root_key_id: [u8; 32],
    pub device_key_id: [u8; 32],
    pub device_sign_pub: HybridSignPublicKey,
    pub device_kem_pub: HybridKemPublicKey,
    pub device_label: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub epoch: u64,
    pub root_sig: HybridSignature,
}

impl DeviceDelegation {
    /// Canonical signing bytes covering all fields except `root_sig`.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(240 + self.device_label.len());
        buf.extend_from_slice(&self.delegation_id);
        buf.extend_from_slice(&self.root_key_id);
        buf.extend_from_slice(&self.device_key_id);
        buf.extend_from_slice(self.device_sign_pub.as_bytes());
        buf.extend_from_slice(self.device_kem_pub.as_bytes());
        buf.extend_from_slice(&(self.device_label.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.device_label.as_bytes());
        buf.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_le_bytes());
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        buf
    }

    /// Issues a new root-signed [`DeviceDelegation`] for `device_identity`.
    pub fn issue(
        root_kp: &AgilePeerKeypair,
        device_identity: &AgilePeerIdentity,
        delegation_id: [u8; 16],
        device_label: impl Into<String>,
        window_ms: (u64, u64),
        epoch: u64,
    ) -> Result<Self, IdentityError> {
        let (issued_at_ms, expires_at_ms) = window_ms;
        if expires_at_ms < issued_at_ms {
            return Err(IdentityError::DelegationInvalidWindow {
                issued_at_ms,
                expires_at_ms,
            });
        }
        let mut delegation = Self {
            delegation_id,
            root_key_id: root_kp.identity().key_id,
            device_key_id: device_identity.key_id,
            device_sign_pub: device_identity.sign_pub.clone(),
            device_kem_pub: device_identity.kem_pub.clone(),
            device_label: device_label.into(),
            issued_at_ms,
            expires_at_ms,
            epoch,
            root_sig: HybridSignature::zeroed(),
        };
        let payload = delegation.signing_bytes();
        delegation.root_sig = root_kp.sign(DEVICE_DELEGATION_DOMAIN, &payload);
        Ok(delegation)
    }

    /// Verifies the root post-quantum signature and active validity window at `now_ms`.
    pub fn verify(
        &self,
        root_sign_pub: &HybridSignPublicKey,
        now_ms: u64,
    ) -> Result<(), IdentityError> {
        if self.expires_at_ms < self.issued_at_ms {
            return Err(IdentityError::DelegationInvalidWindow {
                issued_at_ms: self.issued_at_ms,
                expires_at_ms: self.expires_at_ms,
            });
        }
        if now_ms < self.issued_at_ms || now_ms > self.expires_at_ms {
            return Err(IdentityError::DelegationExpired {
                now_ms,
                expires_at_ms: self.expires_at_ms,
            });
        }
        let payload = self.signing_bytes();
        if !AgilePeerIdentity::verify_sig(
            root_sign_pub,
            DEVICE_DELEGATION_DOMAIN,
            &payload,
            &self.root_sig,
        ) {
            return Err(IdentityError::InvalidDeviceDelegationSignature);
        }
        Ok(())
    }
}

/// Sovereign genesis identity node tracking the root [`AgilePeerIdentity`] and active/revoked
/// per-machine [`DeviceDelegation`] envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityNode {
    pub root_identity: AgilePeerIdentity,
    pub delegations: BTreeMap<[u8; 32], DeviceDelegation>,
    pub revoked_device_keys: BTreeSet<[u8; 32]>,
}

impl IdentityNode {
    /// Initializes a sovereign [`IdentityNode`] anchored at `root_identity`.
    #[must_use]
    pub fn new(root_identity: AgilePeerIdentity) -> Self {
        Self {
            root_identity,
            delegations: BTreeMap::new(),
            revoked_device_keys: BTreeSet::new(),
        }
    }

    /// Verifies and registers a [`DeviceDelegation`] signed by this node's genesis root key.
    pub fn register_delegation(
        &mut self,
        delegation: DeviceDelegation,
        now_ms: u64,
    ) -> Result<(), IdentityError> {
        if !ct_eq(&delegation.root_key_id, &self.root_identity.key_id) {
            return Err(IdentityError::RootKeyMismatch);
        }
        if self.revoked_device_keys.contains(&delegation.device_key_id) {
            return Err(IdentityError::DelegationRevoked);
        }
        if let Some(existing) = self.delegations.get(&delegation.device_key_id)
            && delegation.epoch <= existing.epoch
        {
            return Err(IdentityError::StaleDelegationEpoch {
                provided: delegation.epoch,
                current: existing.epoch,
            });
        }
        delegation.verify(&self.root_identity.sign_pub, now_ms)?;
        self.delegations
            .insert(delegation.device_key_id, delegation);
        Ok(())
    }

    /// Atomically revokes `old_device_key_id`, registers `new_delegation` (requiring strictly
    /// higher `epoch`), and returns a root-signed rotation receipt.
    pub fn rotate_delegation(
        &mut self,
        old_device_key_id: &[u8; 32],
        new_delegation: DeviceDelegation,
        root_kp: &AgilePeerKeypair,
        now_ms: u64,
    ) -> Result<HybridSignature, IdentityError> {
        if !ct_eq(&root_kp.identity().key_id, &self.root_identity.key_id) {
            return Err(IdentityError::RootKeyMismatch);
        }
        if let Some(old) = self.delegations.get(old_device_key_id)
            && new_delegation.epoch <= old.epoch
        {
            return Err(IdentityError::StaleDelegationEpoch {
                provided: new_delegation.epoch,
                current: old.epoch,
            });
        }
        let new_key_id = new_delegation.device_key_id;
        let new_epoch = new_delegation.epoch;
        self.register_delegation(new_delegation, now_ms)?;
        self.revoke_device(*old_device_key_id);

        let mut receipt = [0u8; 104];
        receipt[0..32].copy_from_slice(&self.root_identity.key_id);
        receipt[32..64].copy_from_slice(old_device_key_id);
        receipt[64..96].copy_from_slice(&new_key_id);
        receipt[96..104].copy_from_slice(&new_epoch.to_le_bytes());
        Ok(root_kp.sign(DEVICE_ROTATION_DOMAIN, &receipt))
    }

    /// Permanently revokes `device_key_id`.
    pub fn revoke_device(&mut self, device_key_id: [u8; 32]) {
        self.delegations.remove(&device_key_id);
        self.revoked_device_keys.insert(device_key_id);
    }

    /// Returns the active [`HybridSignPublicKey`] of `device_key_id` at `now_ms`.
    pub fn active_device_sign_key(
        &self,
        device_key_id: &[u8; 32],
        now_ms: u64,
    ) -> Result<&HybridSignPublicKey, IdentityError> {
        if self.revoked_device_keys.contains(device_key_id) {
            return Err(IdentityError::DelegationRevoked);
        }
        let Some(del) = self.delegations.get(device_key_id) else {
            return Err(IdentityError::UnknownDeviceKey);
        };
        del.verify(&self.root_identity.sign_pub, now_ms)?;
        Ok(&del.device_sign_pub)
    }

    /// Resolves `key_id` as either the genesis root key or an active non-expired device key.
    #[must_use]
    pub fn resolve_authorized_signer(
        &self,
        key_id: &[u8; 32],
        now_ms: u64,
    ) -> Option<HybridSignPublicKey> {
        if ct_eq(key_id, &self.root_identity.key_id) {
            return Some(self.root_identity.sign_pub.clone());
        }
        self.active_device_sign_key(key_id, now_ms).ok().cloned()
    }
}

/// Parameters used to issue a short-lived (`<= 30m`) [`AgentGrant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentGrantSpec {
    pub grant_id: [u8; 16],
    pub issuer_device_key: [u8; 32],
    pub agent_pk: HybridSignPublicKey,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub base_green: [u8; 32],
    pub allowed_layer: [u8; 32],
    pub write_set: Vec<u128>,
    pub forbid_frozen_wire: bool,
}

/// Short-TTL (`<= 1,800,000` ms = 30 min) capability envelope authorizing an ephemeral AI worker
/// keypair to mutate a bounded `write_set` of `SymbolId`s on `allowed_layer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentGrant {
    pub grant_id: [u8; 16],
    pub issuer_device_key: [u8; 32],
    pub agent_pk: HybridSignPublicKey,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub base_green: [u8; 32],
    pub allowed_layer: [u8; 32],
    pub write_set: Vec<u128>,
    pub forbid_frozen_wire: bool,
    pub device_sig: HybridSignature,
}

impl AgentGrant {
    /// Canonical length-prefixed signing payload covering all grant constraints.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(200 + self.write_set.len() * 16);
        buf.extend_from_slice(&self.grant_id);
        buf.extend_from_slice(&self.issuer_device_key);
        buf.extend_from_slice(self.agent_pk.as_bytes());
        buf.extend_from_slice(&self.issued_at_ms.to_le_bytes());
        buf.extend_from_slice(&self.expires_at_ms.to_le_bytes());
        buf.extend_from_slice(&self.base_green);
        buf.extend_from_slice(&self.allowed_layer);
        buf.extend_from_slice(&(self.write_set.len() as u32).to_le_bytes());
        for &sym_id in &self.write_set {
            buf.extend_from_slice(&sym_id.to_le_bytes());
        }
        buf.push(u8::from(self.forbid_frozen_wire));
        buf
    }

    /// Validates the `<= 30m` TTL ceiling on `spec` and signs an [`AgentGrant`] with `device_kp`.
    pub fn issue(
        spec: AgentGrantSpec,
        device_kp: &AgilePeerKeypair,
    ) -> Result<Self, IdentityError> {
        validate_grant_window(spec.issued_at_ms, spec.expires_at_ms)?;
        let mut grant = Self {
            grant_id: spec.grant_id,
            issuer_device_key: spec.issuer_device_key,
            agent_pk: spec.agent_pk,
            issued_at_ms: spec.issued_at_ms,
            expires_at_ms: spec.expires_at_ms,
            base_green: spec.base_green,
            allowed_layer: spec.allowed_layer,
            write_set: spec.write_set,
            forbid_frozen_wire: spec.forbid_frozen_wire,
            device_sig: HybridSignature::zeroed(),
        };
        let payload = grant.signing_bytes();
        grant.device_sig = device_kp.sign(AGENT_GRANT_DOMAIN, &payload);
        Ok(grant)
    }

    /// Verifies grant TTL bounds (`<= 30m`), non-expiry at `now_ms`, and `device_sig`.
    pub fn verify(
        &self,
        trusted_device_pk: &HybridSignPublicKey,
        now_ms: u64,
    ) -> Result<(), IdentityError> {
        validate_grant_window(self.issued_at_ms, self.expires_at_ms)?;
        if now_ms < self.issued_at_ms {
            return Err(IdentityError::GrantNotYetValid {
                now_ms,
                issued_at_ms: self.issued_at_ms,
            });
        }
        if now_ms > self.expires_at_ms {
            return Err(IdentityError::GrantExpired {
                now_ms,
                expires_at_ms: self.expires_at_ms,
            });
        }
        let payload = self.signing_bytes();
        if !AgilePeerIdentity::verify_sig(
            trusted_device_pk,
            AGENT_GRANT_DOMAIN,
            &payload,
            &self.device_sig,
        ) {
            return Err(IdentityError::InvalidGrantDeviceSignature);
        }
        Ok(())
    }
}

fn validate_grant_window(issued_at_ms: u64, expires_at_ms: u64) -> Result<(), IdentityError> {
    if expires_at_ms < issued_at_ms {
        return Err(IdentityError::GrantInvalidWindow {
            issued_at_ms,
            expires_at_ms,
        });
    }
    let ttl_ms = expires_at_ms - issued_at_ms;
    if ttl_ms > MAX_AGENT_GRANT_TTL_MS {
        return Err(IdentityError::GrantTtlExceeded {
            ttl_ms,
            max_ttl_ms: MAX_AGENT_GRANT_TTL_MS,
        });
    }
    Ok(())
}

/// Cryptographically attested CST patch linking an [`AgentGrant`], mutated `(symbol_id, is_frozen_wire)`
/// pairs, Curry-Howard `Red`/`Green` test witness digests, and the resulting `new_green` root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchAttestation {
    pub grant: AgentGrant,
    pub mutated_symbols: Vec<(u128, bool)>,
    pub red_witness_hash: Option<[u8; 32]>,
    pub green_witness_hash: [u8; 32],
    pub new_green: [u8; 32],
    pub agent_sig: HybridSignature,
}

impl PatchAttestation {
    /// Canonical signing bytes binding the embedded grant, device signature, mutated symbols,
    /// witness hashes, and `new_green` Merkle root.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let grant_bytes = self.grant.signing_bytes();
        let mut buf = Vec::with_capacity(grant_bytes.len() + 200 + self.mutated_symbols.len() * 17);
        buf.extend_from_slice(&grant_bytes);
        buf.extend_from_slice(self.grant.device_sig.as_bytes());
        buf.extend_from_slice(&(self.mutated_symbols.len() as u32).to_le_bytes());
        for &(sym_id, is_frozen) in &self.mutated_symbols {
            buf.extend_from_slice(&sym_id.to_le_bytes());
            buf.push(u8::from(is_frozen));
        }
        match &self.red_witness_hash {
            Some(red) => {
                buf.push(1);
                buf.extend_from_slice(red);
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.green_witness_hash);
        buf.extend_from_slice(&self.new_green);
        buf
    }

    /// Constructs and signs a [`PatchAttestation`] using the worker's `agent_kp`.
    #[must_use]
    pub fn sign(
        grant: AgentGrant,
        mutated_symbols: Vec<(u128, bool)>,
        red_witness_hash: Option<[u8; 32]>,
        green_witness_hash: [u8; 32],
        new_green: [u8; 32],
        agent_kp: &AgilePeerKeypair,
    ) -> Self {
        let mut att = Self {
            grant,
            mutated_symbols,
            red_witness_hash,
            green_witness_hash,
            new_green,
            agent_sig: HybridSignature::zeroed(),
        };
        let payload = att.signing_bytes();
        att.agent_sig = agent_kp.sign(PATCH_ATTESTATION_DOMAIN, &payload);
        att
    }
}

/// Verifies a [`PatchAttestation`] at `now_ms` against `trusted_device_pk`:
/// 1. Enforces `grant` TTL `<= 1,800,000` ms (30 min) and active `issued_at_ms <= now_ms <= expires_at_ms`.
/// 2. Verifies the device PQ signature (`grant.device_sig`) against `trusted_device_pk`.
/// 3. Enforces `FROZEN_WIRE` rejection (`DRG-02`) and verifies every mutated `SymbolId` is in
///    `grant.write_set`.
/// 4. Verifies the worker agent PQ signature (`attestation.agent_sig`) against `grant.agent_pk`.
pub fn verify_patch_attestation(
    trusted_device_pk: &HybridSignPublicKey,
    attestation: &PatchAttestation,
    now_ms: u64,
) -> Result<(), IdentityError> {
    attestation.grant.verify(trusted_device_pk, now_ms)?;

    for &(symbol_id, is_frozen_wire) in &attestation.mutated_symbols {
        if is_frozen_wire && attestation.grant.forbid_frozen_wire {
            return Err(IdentityError::FrozenWireMutationForbidden(symbol_id));
        }
        if !attestation.grant.write_set.contains(&symbol_id) {
            return Err(IdentityError::UnauthorizedSymbolMutation(symbol_id));
        }
    }

    let payload = attestation.signing_bytes();
    if !AgilePeerIdentity::verify_sig(
        &attestation.grant.agent_pk,
        PATCH_ATTESTATION_DOMAIN,
        &payload,
        &attestation.agent_sig,
    ) {
        return Err(IdentityError::InvalidPatchAgentSignature);
    }
    Ok(())
}

/// Verifies a [`PatchAttestation`] via [`verify_patch_attestation`] and additionally enforces
/// `DRG-02` `FORBID_UNSAFE` capability invariants across `mutated_caps_and_unsafe`, where each
/// `(symbol_id, has_forbid_unsafe_cap, introduces_unsafe_token)` tuple rejects
/// `has_forbid_unsafe_cap && introduces_unsafe_token` with
/// [`IdentityError::UnsafeInForbidUnsafeForbidden`].
pub fn verify_patch_attestation_with_caps(
    trusted_device_pk: &HybridSignPublicKey,
    attestation: &PatchAttestation,
    mutated_caps_and_unsafe: &[(u128, bool, bool)],
    now_ms: u64,
) -> Result<(), IdentityError> {
    verify_patch_attestation(trusted_device_pk, attestation, now_ms)?;
    for &(symbol_id, has_forbid_unsafe_cap, introduces_unsafe_token) in mutated_caps_and_unsafe {
        if has_forbid_unsafe_cap && introduces_unsafe_token {
            return Err(IdentityError::UnsafeInForbidUnsafeForbidden(symbol_id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_node_delegation_rotation_and_revocation() {
        let root_kp = AgilePeerKeypair::from_seed(&[0x10u8; 32]);
        let dev1_kp = AgilePeerKeypair::from_seed(&[0x20u8; 32]);
        let dev2_kp = AgilePeerKeypair::from_seed(&[0x30u8; 32]);

        let mut node = IdentityNode::new(root_kp.identity().clone());
        let del1 = DeviceDelegation::issue(
            &root_kp,
            dev1_kp.identity(),
            [1u8; 16],
            "workstation-win11",
            (1_000, 100_000),
            1,
        )
        .unwrap();
        node.register_delegation(del1, 5_000).unwrap();
        assert_eq!(
            node.active_device_sign_key(&dev1_kp.identity().key_id, 5_000)
                .unwrap(),
            &dev1_kp.identity().sign_pub
        );

        // Rotate dev1 -> dev2 at epoch 2
        let del2 = DeviceDelegation::issue(
            &root_kp,
            dev2_kp.identity(),
            [2u8; 16],
            "workstation-rotated",
            (6_000, 200_000),
            2,
        )
        .unwrap();
        let receipt = node
            .rotate_delegation(&dev1_kp.identity().key_id, del2, &root_kp, 6_000)
            .unwrap();
        assert_ne!(receipt, HybridSignature::zeroed());

        assert_eq!(
            node.active_device_sign_key(&dev1_kp.identity().key_id, 6_500),
            Err(IdentityError::DelegationRevoked)
        );
        assert_eq!(
            node.active_device_sign_key(&dev2_kp.identity().key_id, 6_500)
                .unwrap(),
            &dev2_kp.identity().sign_pub
        );
    }

    #[test]
    fn agent_grant_30m_cap_write_set_frozen_wire_and_dual_pq_signatures() {
        let device_kp = AgilePeerKeypair::from_seed(&[0x44u8; 32]);
        let agent_kp = AgilePeerKeypair::from_seed(&[0x55u8; 32]);
        let rogue_kp = AgilePeerKeypair::from_seed(&[0x66u8; 32]);

        // Exceeding 30m (1,800,000 ms) hard cap fails closed
        let over_ttl_spec = AgentGrantSpec {
            grant_id: [7u8; 16],
            issuer_device_key: device_kp.identity().key_id,
            agent_pk: agent_kp.identity().sign_pub.clone(),
            issued_at_ms: 10_000,
            expires_at_ms: 10_000 + MAX_AGENT_GRANT_TTL_MS + 1,
            base_green: [0xaau8; 32],
            allowed_layer: [0xbbu8; 32],
            write_set: vec![101, 102],
            forbid_frozen_wire: true,
        };
        assert_eq!(
            AgentGrant::issue(over_ttl_spec, &device_kp),
            Err(IdentityError::GrantTtlExceeded {
                ttl_ms: MAX_AGENT_GRANT_TTL_MS + 1,
                max_ttl_ms: MAX_AGENT_GRANT_TTL_MS,
            })
        );

        // Exact 30m grant succeeds
        let valid_spec = AgentGrantSpec {
            grant_id: [8u8; 16],
            issuer_device_key: device_kp.identity().key_id,
            agent_pk: agent_kp.identity().sign_pub.clone(),
            issued_at_ms: 10_000,
            expires_at_ms: 10_000 + MAX_AGENT_GRANT_TTL_MS,
            base_green: [0xaau8; 32],
            allowed_layer: [0xbbu8; 32],
            write_set: vec![101, 102],
            forbid_frozen_wire: true,
        };
        let grant = AgentGrant::issue(valid_spec, &device_kp).unwrap();

        let valid_patch = PatchAttestation::sign(
            grant.clone(),
            vec![(101, false), (102, false)],
            Some([0x11u8; 32]),
            [0x22u8; 32],
            [0x33u8; 32],
            &agent_kp,
        );
        assert_eq!(
            verify_patch_attestation(&device_kp.identity().sign_pub, &valid_patch, 50_000),
            Ok(())
        );

        // Expired timestamp rejected
        assert_eq!(
            verify_patch_attestation(
                &device_kp.identity().sign_pub,
                &valid_patch,
                10_000 + MAX_AGENT_GRANT_TTL_MS + 1,
            ),
            Err(IdentityError::GrantExpired {
                now_ms: 10_000 + MAX_AGENT_GRANT_TTL_MS + 1,
                expires_at_ms: 10_000 + MAX_AGENT_GRANT_TTL_MS,
            })
        );

        // Out-of-scope SymbolId rejected
        let oob_patch = PatchAttestation::sign(
            grant.clone(),
            vec![(101, false), (999, false)],
            None,
            [0x22u8; 32],
            [0x33u8; 32],
            &agent_kp,
        );
        assert_eq!(
            verify_patch_attestation(&device_kp.identity().sign_pub, &oob_patch, 50_000),
            Err(IdentityError::UnauthorizedSymbolMutation(999))
        );

        // FROZEN_WIRE SymbolId rejected (DRG-02)
        let frozen_patch = PatchAttestation::sign(
            grant.clone(),
            vec![(101, true)],
            None,
            [0x22u8; 32],
            [0x33u8; 32],
            &agent_kp,
        );
        assert_eq!(
            verify_patch_attestation(&device_kp.identity().sign_pub, &frozen_patch, 50_000),
            Err(IdentityError::FrozenWireMutationForbidden(101))
        );

        // Forged agent signature or wrong device key rejected
        let rogue_patch = PatchAttestation::sign(
            grant,
            vec![(101, false)],
            None,
            [0x22u8; 32],
            [0x33u8; 32],
            &rogue_kp,
        );
        assert_eq!(
            verify_patch_attestation(&device_kp.identity().sign_pub, &rogue_patch, 50_000),
            Err(IdentityError::InvalidPatchAgentSignature)
        );
        assert_eq!(
            verify_patch_attestation(&rogue_kp.identity().sign_pub, &valid_patch, 50_000),
            Err(IdentityError::InvalidGrantDeviceSignature)
        );
    }

    #[test]
    fn verify_patch_attestation_with_caps_rejects_unsafe_under_forbid_unsafe_cap() {
        let device_kp = AgilePeerKeypair::from_seed(&[0x71u8; 32]);
        let agent_kp = AgilePeerKeypair::from_seed(&[0x72u8; 32]);

        let grant = AgentGrant::issue(
            AgentGrantSpec {
                grant_id: [9u8; 16],
                issuer_device_key: device_kp.identity().key_id,
                agent_pk: agent_kp.identity().sign_pub.clone(),
                issued_at_ms: 1_000,
                expires_at_ms: 61_000,
                base_green: [0x11u8; 32],
                allowed_layer: [0x22u8; 32],
                write_set: vec![501, 502],
                forbid_frozen_wire: true,
            },
            &device_kp,
        )
        .unwrap();

        let patch = PatchAttestation::sign(
            grant,
            vec![(501, false), (502, false)],
            Some([0x33u8; 32]),
            [0x44u8; 32],
            [0x55u8; 32],
            &agent_kp,
        );
        let dev_pk = &device_kp.identity().sign_pub;

        // Safe edit on FORBID_UNSAFE symbol (501) + unsafe edit on non-FORBID_UNSAFE HAL symbol (502) passes
        assert_eq!(
            verify_patch_attestation_with_caps(
                dev_pk,
                &patch,
                &[(501, true, false), (502, false, true)],
                5_000,
            ),
            Ok(())
        );

        // Introducing `unsafe` inside a FORBID_UNSAFE symbol fails closed with DRG-02 error
        assert_eq!(
            verify_patch_attestation_with_caps(
                dev_pk,
                &patch,
                &[(501, true, false), (502, true, true)],
                5_000,
            ),
            Err(IdentityError::UnsafeInForbidUnsafeForbidden(502))
        );

        // Underlying attestation checks (expiry, signatures) still run and fail closed
        assert_eq!(
            verify_patch_attestation_with_caps(dev_pk, &patch, &[(501, true, false)], 99_999),
            Err(IdentityError::GrantExpired {
                now_ms: 99_999,
                expires_at_ms: 61_000,
            })
        );
    }
}
