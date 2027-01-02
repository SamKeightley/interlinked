//! 100% Sans-I/O PQ P2P collaborative chat and chunked file transfer controllers.
//!
//! - [`CollabHostController`]: Owns the authoritative [`CollabSessionState`], monotonic
//!   [`HostKillSwitch`], current [`FocusEpoch`], and monotonic transfer/chat counters;
//!   mints `FocusEpoch`-bound [`TransferCapability`] tokens and synthesizes [`FileAck`] replies.
//! - [`CollabSenderController`]: Builds validated [`CollabFrame::Chat`] messages and chunked
//!   BLAKE3 file transfer frame sequences (`[FileOffer, FileChunk...]`), tracking receiver
//!   [`FileAck`] progression and root-hash verification status.

use std::collections::{BTreeMap, BTreeSet};

use interlinked_crypto::blake3_hash;
use interlinked_model::FocusEpoch;

use crate::collab::{
    CollabChatMessage, CollabEvent, CollabFrame, CollabSessionState, CompletedFile, FileAck,
    FileOffer, build_file_chunks,
};
use crate::planes::SurfaceProtoError;
use crate::security::{HostKillSwitch, TransferCapability};

/// 100% Sans-I/O host-side controller for PQ collaborative chat and verified chunked file transfer.
#[derive(Debug, Clone)]
pub struct CollabHostController {
    state: CollabSessionState,
    kill_switch: HostKillSwitch,
    focus_epoch: FocusEpoch,
    next_transfer_id: u64,
    next_chat_seq: u64,
}

impl CollabHostController {
    /// Creates a new host controller keyed with `transfer_secret` at `initial_epoch`.
    #[must_use]
    pub fn new(transfer_secret: [u8; 32], initial_epoch: FocusEpoch) -> Self {
        Self {
            state: CollabSessionState::new(transfer_secret),
            kill_switch: HostKillSwitch::new(),
            focus_epoch: initial_epoch,
            next_transfer_id: 1,
            next_chat_seq: 1,
        }
    }

    /// Returns the host's current [`FocusEpoch`].
    #[must_use]
    pub const fn focus_epoch(&self) -> FocusEpoch {
        self.focus_epoch
    }

    /// Advances the host's [`FocusEpoch`] and returns the new epoch, invalidating prior
    /// epoch-scoped [`TransferCapability`] tokens.
    pub fn advance_focus_epoch(&mut self) -> FocusEpoch {
        self.focus_epoch.next()
    }

    /// Returns `true` once the monotonic [`HostKillSwitch`] has been triggered.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.kill_switch.is_revoked()
    }

    /// Monotonically latches the hardware `Esc` kill-switch and returns the new revocation epoch.
    pub fn trigger_esc_kill_switch(&mut self) -> u64 {
        self.kill_switch.trigger_esc_kill_switch()
    }

    /// Allocates the next monotonic transfer identifier (`>= 1`).
    pub fn alloc_transfer_id(&mut self) -> u64 {
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.saturating_add(1);
        id
    }

    /// Mints a single-use `FocusEpoch`-bound [`TransferCapability`] capped at `max_bytes`.
    ///
    /// Fails closed with [`SurfaceProtoError::KillSwitchActive`] once revoked.
    pub fn mint_file_transfer_cap(
        &mut self,
        max_bytes: u64,
    ) -> Result<TransferCapability, SurfaceProtoError> {
        if self.kill_switch.is_revoked() {
            return Err(SurfaceProtoError::KillSwitchActive);
        }
        let max_bytes_usize = usize::try_from(max_bytes).map_err(|_| {
            SurfaceProtoError::InvalidBounds("transfer cap max_bytes exceeds platform usize")
        })?;
        Ok(self
            .state
            .mint_transfer_cap(self.focus_epoch, max_bytes_usize))
    }

    /// Processes an authenticated remote [`CollabFrame`] against the host kill-switch and
    /// [`CollabSessionState`], synthesizing a [`CollabFrame::FileAck`] reply on file offer,
    /// chunk acceptance, and verified root completion.
    pub fn handle_remote_frame(
        &mut self,
        frame: CollabFrame,
    ) -> Result<(CollabEvent, Option<CollabFrame>), SurfaceProtoError> {
        if self.kill_switch.is_revoked() {
            return Ok((CollabEvent::RejectedByKillSwitch, None));
        }

        let chunk_total_chunks = match &frame {
            CollabFrame::FileChunk(chunk) => Some(chunk.total_chunks),
            _ => None,
        };

        let event = self
            .state
            .ingest_remote_frame(frame, self.focus_epoch, &self.kill_switch)?;
        let reply = synthesize_file_ack(&event, chunk_total_chunks);
        Ok((event, reply))
    }

    /// Validates and builds a monotonic host-originated [`CollabFrame::Chat`] reply.
    pub fn build_chat_reply(
        &mut self,
        sender_key_id: [u8; 32],
        timestamp_ms: u64,
        channel: &str,
        body: &str,
    ) -> Result<CollabFrame, SurfaceProtoError> {
        let frame = CollabFrame::Chat(CollabChatMessage {
            seq: self.next_chat_seq,
            sender_key_id,
            timestamp_ms,
            channel: channel.to_string(),
            body: body.to_string(),
        });
        let _ = frame.encode()?;
        self.next_chat_seq = self.next_chat_seq.saturating_add(1);
        Ok(frame)
    }

    /// Removes and returns a completed, root-BLAKE3-verified file by `transfer_id`.
    #[must_use]
    pub fn take_completed_file(&mut self, transfer_id: u64) -> Option<CompletedFile> {
        self.state.take_completed_file(transfer_id)
    }

    /// Returns the bounded history of received collaborative chat messages as a contiguous slice.
    #[must_use]
    pub fn chat_history(&self) -> &[CollabChatMessage] {
        self.state.chat_history_slice()
    }

    /// Returns the underlying [`CollabSessionState`].
    #[must_use]
    pub const fn state(&self) -> &CollabSessionState {
        &self.state
    }

    /// Returns the monotonic [`HostKillSwitch`].
    #[must_use]
    pub const fn kill_switch(&self) -> &HostKillSwitch {
        &self.kill_switch
    }
}

fn synthesize_file_ack(
    event: &CollabEvent,
    chunk_total_chunks: Option<u32>,
) -> Option<CollabFrame> {
    match event {
        CollabEvent::FileAccepted { transfer_id, .. } => Some(CollabFrame::FileAck(FileAck {
            transfer_id: *transfer_id,
            next_chunk_index: 0,
            verified_root: false,
        })),
        CollabEvent::FileChunkAccepted {
            transfer_id,
            next_chunk_index,
        } => Some(CollabFrame::FileAck(FileAck {
            transfer_id: *transfer_id,
            next_chunk_index: *next_chunk_index,
            verified_root: false,
        })),
        CollabEvent::FileCompleted { transfer_id, .. } => Some(CollabFrame::FileAck(FileAck {
            transfer_id: *transfer_id,
            next_chunk_index: chunk_total_chunks.unwrap_or(0),
            verified_root: true,
        })),
        CollabEvent::ChatRecorded { .. }
        | CollabEvent::FileAckReceived(_)
        | CollabEvent::RejectedByKillSwitch => None,
    }
}

/// 100% Sans-I/O sender-side controller for PQ collaborative chat and chunked file transfer.
#[derive(Debug, Clone)]
pub struct CollabSenderController {
    sender_key_id: [u8; 32],
    next_chat_seq: u64,
    acked_chunks: BTreeMap<u64, u32>,
    verified_transfers: BTreeSet<u64>,
}

impl CollabSenderController {
    /// Creates a new sender controller tagged with `sender_key_id`.
    #[must_use]
    pub fn new(sender_key_id: [u8; 32]) -> Self {
        Self {
            sender_key_id,
            next_chat_seq: 1,
            acked_chunks: BTreeMap::new(),
            verified_transfers: BTreeSet::new(),
        }
    }

    /// Returns this sender's cryptographic key identifier.
    #[must_use]
    pub const fn sender_key_id(&self) -> [u8; 32] {
        self.sender_key_id
    }

    /// Validates and builds a monotonic [`CollabFrame::Chat`] frame from this sender.
    pub fn build_chat(
        &mut self,
        timestamp_ms: u64,
        channel: &str,
        body: &str,
    ) -> Result<CollabFrame, SurfaceProtoError> {
        let frame = CollabFrame::Chat(CollabChatMessage {
            seq: self.next_chat_seq,
            sender_key_id: self.sender_key_id,
            timestamp_ms,
            channel: channel.to_string(),
            body: body.to_string(),
        });
        let _ = frame.encode()?;
        self.next_chat_seq = self.next_chat_seq.saturating_add(1);
        Ok(frame)
    }

    /// Validates `filename` and `chunk_size`, computes `blake3_hash(data)`, and builds the
    /// complete wire frame sequence `[CollabFrame::FileOffer, CollabFrame::FileChunk, ...]`.
    pub fn build_file_transfer_frames(
        &self,
        transfer_id: u64,
        filename: &str,
        data: &[u8],
        chunk_size: usize,
        cap: TransferCapability,
    ) -> Result<Vec<CollabFrame>, SurfaceProtoError> {
        let chunks = build_file_chunks(transfer_id, data, chunk_size)?;
        let chunk_size_u32 = u32::try_from(chunk_size).map_err(|_| {
            SurfaceProtoError::InvalidBounds("chunk_size must be within 1..=MAX_COLLAB_CHUNK_BYTES")
        })?;
        let total_bytes = u64::try_from(data.len())
            .map_err(|_| SurfaceProtoError::InvalidBounds("file data length exceeds u64"))?;
        let offer = CollabFrame::FileOffer(FileOffer {
            transfer_id,
            filename: filename.to_string(),
            total_bytes,
            chunk_size: chunk_size_u32,
            root_blake3: blake3_hash(data),
            cap,
        });
        let _ = offer.encode()?;

        let mut frames = Vec::with_capacity(chunks.len().saturating_add(1));
        frames.push(offer);
        for chunk in chunks {
            frames.push(CollabFrame::FileChunk(chunk));
        }
        Ok(frames)
    }

    /// Records a receiver [`FileAck`], monotonically advancing `acked_chunks` and marking the
    /// transfer verified if `ack.verified_root` is `true`. Returns `ack.verified_root`.
    pub fn record_ack(&mut self, ack: &FileAck) -> bool {
        self.acked_chunks
            .entry(ack.transfer_id)
            .and_modify(|prev| {
                if ack.next_chunk_index > *prev {
                    *prev = ack.next_chunk_index;
                }
            })
            .or_insert(ack.next_chunk_index);
        if ack.verified_root {
            self.verified_transfers.insert(ack.transfer_id);
        }
        ack.verified_root
    }

    /// Returns `true` if the host has acknowledged full BLAKE3 root verification for `transfer_id`.
    #[must_use]
    pub fn is_transfer_verified(&self, transfer_id: u64) -> bool {
        self.verified_transfers.contains(&transfer_id)
    }

    /// Returns the highest `next_chunk_index` acknowledged for `transfer_id`, if any.
    #[must_use]
    pub fn last_acked_chunk(&self, transfer_id: u64) -> Option<u32> {
        self.acked_chunks.get(&transfer_id).copied()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use interlinked_crypto::AgilePeerKeypair;
    use interlinked_mesh_auth::{EstablishedSession, Session};

    use super::*;
    use crate::collab::{
        MAX_CHAT_HISTORY, MAX_COLLAB_CHUNK_BYTES, open_collab_frame, seal_collab_frame,
    };

    type CollabResult<T = ()> = Result<T, SurfaceProtoError>;

    const HOST_SECRET: [u8; 32] = [0x4D; 32];
    const HOST_KEY_ID: [u8; 32] = [0x11; 32];
    const SENDER_KEY_ID: [u8; 32] = [0x22; 32];

    fn make_session_pair(now: Instant) -> (Session, Session) {
        let kp_host = AgilePeerKeypair::from_seed(&[0x31; 32]);
        let kp_sender = AgilePeerKeypair::from_seed(&[0x32; 32]);
        let sess_host = EstablishedSession {
            peer_sign_pub: kp_sender.identity().sign_pub.clone(),
            tx_key: [0xA1; 32],
            rx_key: [0xB2; 32],
            transcript_hash: [0xC3; 32],
        }
        .into_live_session(now);
        let sess_sender = EstablishedSession {
            peer_sign_pub: kp_host.identity().sign_pub.clone(),
            tx_key: [0xB2; 32],
            rx_key: [0xA1; 32],
            transcript_hash: [0xC3; 32],
        }
        .into_live_session(now);
        (sess_host, sess_sender)
    }

    fn extract_ack(reply: Option<CollabFrame>) -> Result<FileAck, SurfaceProtoError> {
        match reply {
            Some(CollabFrame::FileAck(ack)) => Ok(ack),
            _ => Err(SurfaceProtoError::InvalidTag(0xFF)),
        }
    }

    #[test]
    fn end_to_end_chat_exchange_over_live_pq_session() -> CollabResult {
        let now = Instant::now();
        let (mut sess_host, mut sess_sender) = make_session_pair(now);
        let mut host = CollabHostController::new(HOST_SECRET, FocusEpoch::new(2));
        let mut sender = CollabSenderController::new(SENDER_KEY_ID);

        assert_eq!(host.focus_epoch(), FocusEpoch::new(2));
        assert!(!host.is_revoked());
        assert_eq!(sender.sender_key_id(), SENDER_KEY_ID);

        let chat1 = sender.build_chat(1_000, "collab", "uploading build log")?;
        let sealed_chat1 = seal_collab_frame(&chat1, &mut sess_sender, now)?;
        let opened_chat1 = open_collab_frame(&sealed_chat1, &mut sess_host, now)?;
        let (ev_chat, reply_chat) = host.handle_remote_frame(opened_chat1)?;
        assert_eq!(
            ev_chat,
            CollabEvent::ChatRecorded {
                seq: 1,
                channel: "collab".to_string(),
            }
        );
        assert!(reply_chat.is_none());
        assert_eq!(host.chat_history().len(), 1);
        assert_eq!(host.chat_history()[0].body, "uploading build log");

        let host_reply =
            host.build_chat_reply(HOST_KEY_ID, 1_050, "collab", "ready for transfer")?;
        let sealed_reply = seal_collab_frame(&host_reply, &mut sess_host, now)?;
        let opened_reply = open_collab_frame(&sealed_reply, &mut sess_sender, now)?;
        assert_eq!(opened_reply, host_reply);
        Ok(())
    }

    #[test]
    fn end_to_end_multichunk_file_transfer_with_ack_progression() -> CollabResult {
        let now = Instant::now();
        let (mut sess_host, mut sess_sender) = make_session_pair(now);
        let mut host = CollabHostController::new(HOST_SECRET, FocusEpoch::new(2));
        let mut sender = CollabSenderController::new(SENDER_KEY_ID);

        let transfer_id = host.alloc_transfer_id();
        assert_eq!(transfer_id, 1);
        assert_eq!(host.alloc_transfer_id(), 2);

        let payload: Vec<u8> = (0..2_600u32).map(|i| ((i * 7) % 251) as u8).collect();
        let expected_root = blake3_hash(&payload);
        let cap = host.mint_file_transfer_cap(4_096)?;
        let frames = sender.build_file_transfer_frames(
            transfer_id,
            "build_log.bin",
            &payload,
            1_024,
            cap,
        )?;
        assert_eq!(frames.len(), 4);

        let expected_acks = [(0u32, false), (1u32, false), (2u32, false), (3u32, true)];
        for (frame, (exp_next, exp_verified)) in frames.into_iter().zip(expected_acks) {
            let wire = seal_collab_frame(&frame, &mut sess_sender, now)?;
            let delivered = open_collab_frame(&wire, &mut sess_host, now)?;
            let (_event, reply) = host.handle_remote_frame(delivered)?;
            let ack = extract_ack(reply)?;
            assert_eq!(
                ack,
                FileAck {
                    transfer_id,
                    next_chunk_index: exp_next,
                    verified_root: exp_verified,
                }
            );
            assert_eq!(sender.record_ack(&ack), exp_verified);
            assert_eq!(sender.last_acked_chunk(transfer_id), Some(exp_next));
            assert_eq!(sender.is_transfer_verified(transfer_id), exp_verified);
        }

        let completed = host
            .take_completed_file(transfer_id)
            .ok_or(SurfaceProtoError::UnknownTransfer(transfer_id))?;
        assert_eq!(completed.filename, "build_log.bin");
        assert_eq!(completed.bytes, payload);
        assert_eq!(completed.root_blake3, expected_root);
        assert!(host.take_completed_file(transfer_id).is_none());
        assert!(host.state().completed_files().is_empty());
        Ok(())
    }

    #[test]
    fn advance_focus_epoch_rejects_stale_capability_offers() -> CollabResult {
        let mut host = CollabHostController::new(HOST_SECRET, FocusEpoch::new(5));
        let sender = CollabSenderController::new(SENDER_KEY_ID);

        let stale_cap = host.mint_file_transfer_cap(1_024)?;
        let next_epoch = host.advance_focus_epoch();
        assert_eq!(next_epoch, FocusEpoch::new(6));
        assert_eq!(host.focus_epoch(), FocusEpoch::new(6));

        let tid_stale = host.alloc_transfer_id();
        let stale_frames =
            sender.build_file_transfer_frames(tid_stale, "stale.txt", b"hello", 64, stale_cap)?;
        let stale_offer = stale_frames
            .into_iter()
            .next()
            .ok_or(SurfaceProtoError::Truncated)?;
        assert_eq!(
            host.handle_remote_frame(stale_offer),
            Err(SurfaceProtoError::StaleFocusEpoch {
                expected: 5,
                current: 6,
            })
        );

        // A freshly minted capability at epoch 6 succeeds.
        let fresh_cap = host.mint_file_transfer_cap(1_024)?;
        let tid_fresh = host.alloc_transfer_id();
        let fresh_frames =
            sender.build_file_transfer_frames(tid_fresh, "fresh.txt", b"hello", 64, fresh_cap)?;
        let mut iter = fresh_frames.into_iter();
        let fresh_offer = iter.next().ok_or(SurfaceProtoError::Truncated)?;
        let (ev, reply) = host.handle_remote_frame(fresh_offer)?;
        assert_eq!(
            ev,
            CollabEvent::FileAccepted {
                transfer_id: tid_fresh,
                filename: "fresh.txt".to_string(),
            }
        );
        assert_eq!(
            extract_ack(reply)?,
            FileAck {
                transfer_id: tid_fresh,
                next_chunk_index: 0,
                verified_root: false,
            }
        );
        Ok(())
    }

    #[test]
    fn trigger_esc_kill_switch_blocks_minting_and_all_post_revoke_frames() -> CollabResult {
        let mut host = CollabHostController::new(HOST_SECRET, FocusEpoch::new(1));
        let mut sender = CollabSenderController::new(SENDER_KEY_ID);

        // Start one transfer (offer + chunk 0 accepted) and mint a second unused cap before revoke.
        let cap_active = host.mint_file_transfer_cap(2_048)?;
        let cap_unused = host.mint_file_transfer_cap(1_024)?;
        let tid_active = host.alloc_transfer_id();
        let active_frames = sender.build_file_transfer_frames(
            tid_active,
            "stream.bin",
            &[0x5A; 128],
            64,
            cap_active,
        )?;
        assert_eq!(active_frames.len(), 3); // offer + 2 chunks
        let _ = host.handle_remote_frame(active_frames[0].clone())?;
        let _ = host.handle_remote_frame(active_frames[1].clone())?;

        // Trigger hardware Esc kill-switch.
        assert_eq!(host.trigger_esc_kill_switch(), 1);
        assert!(host.is_revoked());
        assert_eq!(host.kill_switch().revoked_epoch(), 1);

        // Minting new capabilities fails closed.
        assert_eq!(
            host.mint_file_transfer_cap(512),
            Err(SurfaceProtoError::KillSwitchActive)
        );

        // Post-revoke chat is immediately rejected with (RejectedByKillSwitch, None).
        let post_chat = sender.build_chat(2_000, "ops", "blocked message")?;
        assert_eq!(
            host.handle_remote_frame(post_chat)?,
            (CollabEvent::RejectedByKillSwitch, None)
        );
        assert!(host.chat_history().is_empty());

        // Post-revoke offer using a pre-minted valid cap is rejected.
        let tid_blocked = host.alloc_transfer_id();
        let blocked_frames = sender.build_file_transfer_frames(
            tid_blocked,
            "blocked.txt",
            b"data",
            64,
            cap_unused,
        )?;
        assert_eq!(
            host.handle_remote_frame(blocked_frames[0].clone())?,
            (CollabEvent::RejectedByKillSwitch, None)
        );

        // Post-revoke chunk for the already-accepted in-flight transfer is rejected.
        assert_eq!(
            host.handle_remote_frame(active_frames[2].clone())?,
            (CollabEvent::RejectedByKillSwitch, None)
        );
        assert!(host.take_completed_file(tid_active).is_none());

        // Repeated trigger advances revocation epoch monotonically.
        assert_eq!(host.trigger_esc_kill_switch(), 2);
        Ok(())
    }

    #[test]
    fn validation_bounds_reject_invalid_chat_filename_and_chunk_size() -> CollabResult {
        let mut host = CollabHostController::new(HOST_SECRET, FocusEpoch::ZERO);
        let mut sender = CollabSenderController::new(SENDER_KEY_ID);

        assert!(matches!(
            sender.build_chat(10, "", "invalid"),
            Err(SurfaceProtoError::InvalidBounds(_))
        ));
        let valid_sender_chat = sender.build_chat(11, "dev", "first")?;
        assert!(matches!(
            valid_sender_chat,
            CollabFrame::Chat(CollabChatMessage { seq: 1, .. })
        ));

        assert!(matches!(
            host.build_chat_reply(HOST_KEY_ID, 12, "", "invalid"),
            Err(SurfaceProtoError::InvalidBounds(_))
        ));
        let valid_host_chat = host.build_chat_reply(HOST_KEY_ID, 13, "dev", "reply")?;
        assert!(matches!(
            valid_host_chat,
            CollabFrame::Chat(CollabChatMessage { seq: 1, .. })
        ));

        let cap = host.mint_file_transfer_cap(1_024)?;
        assert_eq!(
            sender.build_file_transfer_frames(9, "../escape.txt", b"x", 64, cap),
            Err(SurfaceProtoError::InvalidFilename)
        );
        assert!(matches!(
            sender.build_file_transfer_frames(9, "ok.txt", b"x", 0, cap),
            Err(SurfaceProtoError::InvalidBounds(_))
        ));
        assert!(matches!(
            sender.build_file_transfer_frames(9, "ok.txt", b"x", MAX_COLLAB_CHUNK_BYTES + 1, cap),
            Err(SurfaceProtoError::InvalidBounds(_))
        ));
        Ok(())
    }

    #[test]
    fn empty_file_transfer_completes_with_verified_root_ack() -> CollabResult {
        let mut host = CollabHostController::new(HOST_SECRET, FocusEpoch::ZERO);
        let mut sender = CollabSenderController::new(SENDER_KEY_ID);

        let cap = host.mint_file_transfer_cap(1_024)?;
        let empty_tid = host.alloc_transfer_id();
        let empty_frames =
            sender.build_file_transfer_frames(empty_tid, "empty.txt", &[], 64, cap)?;
        assert_eq!(empty_frames.len(), 2);

        let (_, ack_offer) = host.handle_remote_frame(empty_frames[0].clone())?;
        assert!(!sender.record_ack(&extract_ack(ack_offer)?));
        let (_, ack_done) = host.handle_remote_frame(empty_frames[1].clone())?;
        let final_ack = extract_ack(ack_done)?;
        assert_eq!(
            final_ack,
            FileAck {
                transfer_id: empty_tid,
                next_chunk_index: 1,
                verified_root: true,
            }
        );
        assert!(sender.record_ack(&final_ack));
        assert!(sender.is_transfer_verified(empty_tid));

        let empty_file = host
            .take_completed_file(empty_tid)
            .ok_or(SurfaceProtoError::UnknownTransfer(empty_tid))?;
        assert!(empty_file.bytes.is_empty());
        assert_eq!(empty_file.root_blake3, blake3_hash(&[]));
        Ok(())
    }

    #[test]
    fn chat_history_slice_remains_contiguous_past_ring_eviction() -> CollabResult {
        let mut host = CollabHostController::new(HOST_SECRET, FocusEpoch::ZERO);
        let total = (MAX_CHAT_HISTORY + 8) as u64;
        for i in 1..=total {
            let msg = CollabFrame::Chat(CollabChatMessage {
                seq: i,
                sender_key_id: SENDER_KEY_ID,
                timestamp_ms: i,
                channel: "ring".to_string(),
                body: format!("m-{i}"),
            });
            let _ = host.handle_remote_frame(msg)?;
        }
        let history = host.chat_history();
        assert_eq!(history.len(), MAX_CHAT_HISTORY);
        assert_eq!(history.first().map(|m| m.seq), Some(9));
        assert_eq!(history.last().map(|m| m.seq), Some(total));
        Ok(())
    }
}
