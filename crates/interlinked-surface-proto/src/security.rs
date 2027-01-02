//! Fail-closed live-sharing host kill-switch and single-use `FocusEpoch`-bound transfer
//! capabilities authenticated with keyed BLAKE3.

use std::collections::BTreeSet;

use interlinked_crypto::{blake3_keyed, ct_eq};
use interlinked_dispatch::InputOrigin;
use interlinked_model::FocusEpoch;

use crate::planes::SurfaceProtoError;

const TRANSFER_TOKEN_DOMAIN: &[u8] = b"interlinked.ursdp.transfer_token.v1";
const TRANSFER_MAC_DOMAIN: &[u8] = b"interlinked.ursdp.transfer_mac.v1";

/// Monotonic instant-revoke latch blocking all remote peer actions once triggered (`Esc` kill-switch).
///
/// Hardware-local workstation input ([`InputOrigin::HardwareLocal`]) is always permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostKillSwitch {
    revoked_epoch: u64,
}

impl HostKillSwitch {
    /// Creates an armed, non-revoked kill-switch at epoch `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self { revoked_epoch: 0 }
    }

    /// Returns `true` once the kill-switch has been triggered at least once.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked_epoch > 0
    }

    /// Returns `0` while inactive, or the monotonic revocation epoch (`>= 1`) once triggered.
    #[must_use]
    pub const fn revoked_epoch(&self) -> u64 {
        self.revoked_epoch
    }

    /// Monotonically latches revocation (e.g. hardware `Esc` kill-switch) and returns the new epoch.
    pub fn trigger_esc_kill_switch(&mut self) -> u64 {
        self.revoked_epoch = self.revoked_epoch.saturating_add(1);
        self.revoked_epoch
    }

    /// Verifies whether `origin` is permitted under the current kill-switch state.
    ///
    /// [`InputOrigin::HardwareLocal`] is always allowed; [`InputOrigin::RemotePeer`] is
    /// unconditionally denied with [`SurfaceProtoError::KillSwitchActive`] once revoked.
    pub const fn check_remote_allowed(&self, origin: InputOrigin) -> Result<(), SurfaceProtoError> {
        match origin {
            InputOrigin::HardwareLocal => Ok(()),
            InputOrigin::RemotePeer { .. } => {
                if self.is_revoked() {
                    Err(SurfaceProtoError::KillSwitchActive)
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// Single-use, `FocusEpoch`-scoped, size-bounded transfer authorization token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferCapability {
    pub token_id: [u8; 32],
    pub focus_epoch: FocusEpoch,
    pub max_bytes: usize,
    pub mac: [u8; 32],
}

/// Keyed-BLAKE3 authority minting and single-use redeeming [`TransferCapability`] tokens.
#[derive(Debug, Clone)]
pub struct TransferAuthority {
    secret_key: [u8; 32],
    next_nonce: u64,
    spent_tokens: BTreeSet<[u8; 32]>,
}

impl TransferAuthority {
    /// Initializes a new [`TransferAuthority`] keyed with `secret_key`.
    #[must_use]
    pub fn new(secret_key: [u8; 32]) -> Self {
        Self {
            secret_key,
            next_nonce: 0,
            spent_tokens: BTreeSet::new(),
        }
    }

    /// Mints a fresh single-use [`TransferCapability`] bound to `epoch` and `max_bytes`.
    #[must_use]
    pub fn mint(&mut self, epoch: FocusEpoch, max_bytes: usize) -> TransferCapability {
        self.next_nonce = self.next_nonce.saturating_add(1);
        let token_id = self.derive_token_id(self.next_nonce, epoch, max_bytes);
        let mac = self.compute_mac(&token_id, epoch, max_bytes);
        TransferCapability {
            token_id,
            focus_epoch: epoch,
            max_bytes,
            mac,
        }
    }

    /// Verifies and atomically consumes `cap` once, failing closed on active kill-switch,
    /// invalid MAC, replay, stale [`FocusEpoch`], or oversized payload.
    pub fn redeem_once(
        &mut self,
        cap: &TransferCapability,
        current_epoch: FocusEpoch,
        payload_bytes: usize,
        kill_switch: &HostKillSwitch,
    ) -> Result<(), SurfaceProtoError> {
        if kill_switch.is_revoked() {
            return Err(SurfaceProtoError::KillSwitchActive);
        }
        let expected_mac = self.compute_mac(&cap.token_id, cap.focus_epoch, cap.max_bytes);
        if !ct_eq(&expected_mac, &cap.mac) {
            return Err(SurfaceProtoError::InvalidTransferMac);
        }
        if self.spent_tokens.contains(&cap.token_id) {
            return Err(SurfaceProtoError::TransferAlreadyRedeemed);
        }
        if !FocusEpoch::matches(cap.focus_epoch, current_epoch) {
            return Err(SurfaceProtoError::StaleFocusEpoch {
                expected: cap.focus_epoch.raw(),
                current: current_epoch.raw(),
            });
        }
        if payload_bytes > cap.max_bytes {
            return Err(SurfaceProtoError::PayloadExceedsCap {
                limit: cap.max_bytes,
                actual: payload_bytes,
            });
        }
        self.spent_tokens.insert(cap.token_id);
        Ok(())
    }

    fn derive_token_id(&self, nonce: u64, epoch: FocusEpoch, max_bytes: usize) -> [u8; 32] {
        let mut msg = Vec::with_capacity(TRANSFER_TOKEN_DOMAIN.len() + 24);
        msg.extend_from_slice(TRANSFER_TOKEN_DOMAIN);
        msg.extend_from_slice(&nonce.to_le_bytes());
        msg.extend_from_slice(&epoch.raw().to_le_bytes());
        msg.extend_from_slice(&(max_bytes as u64).to_le_bytes());
        blake3_keyed(&self.secret_key, &msg)
    }

    fn compute_mac(&self, token_id: &[u8; 32], epoch: FocusEpoch, max_bytes: usize) -> [u8; 32] {
        let mut msg = Vec::with_capacity(TRANSFER_MAC_DOMAIN.len() + 48);
        msg.extend_from_slice(TRANSFER_MAC_DOMAIN);
        msg.extend_from_slice(token_id);
        msg.extend_from_slice(&epoch.raw().to_le_bytes());
        msg.extend_from_slice(&(max_bytes as u64).to_le_bytes());
        blake3_keyed(&self.secret_key, &msg)
    }
}
