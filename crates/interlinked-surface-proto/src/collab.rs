//! 100% Sans-I/O PQ-authenticated collaborative chat and chunked BLAKE3 file transfer protocol.
//!
//! - Deterministic binary codec ([`CollabFrame`]) with fail-closed validation of magic, version,
//!   UTF-8, safe filenames, message/chunk bounds, and trailing garbage.
//! - Session transport helpers ([`seal_collab_frame`], [`open_collab_frame`]) multiplexing
//!   interactive chat/acks on `ChannelTag::ShadowStream` (P1) and bulk file data on
//!   `ChannelTag::BulkCas` (P2) over live PQ [`Session`] ciphers.
//! - Bounded state machine ([`CollabSessionState`]) enforcing monotonic [`HostKillSwitch`]
//!   cutoffs, single-use `FocusEpoch`-bound [`TransferCapability`] redemption, per-chunk BLAKE3
//!   verification, and end-to-end reassembled root BLAKE3 verification.

use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

use drongo_mesh::{ChannelTag, WireFrame};
use interlinked_crypto::{blake3_hash, ct_eq};
use interlinked_mesh_auth::Session;
use interlinked_model::FocusEpoch;

use crate::planes::SurfaceProtoError;
use crate::security::{HostKillSwitch, TransferAuthority, TransferCapability};
use crate::session_bridge::map_mesh_error;

/// 4-byte collaborative protocol magic header (`"ILCB"`).
pub const COLLAB_MAGIC: [u8; 4] = *b"ILCB";

/// Current collaborative wire protocol version.
pub const COLLAB_VERSION: u8 = 1;

/// Maximum UTF-8 byte length of a chat channel identifier.
pub const MAX_CHAT_CHANNEL_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a chat message body.
pub const MAX_CHAT_BODY_BYTES: usize = 8 * 1024;

/// Maximum number of chat messages retained in the bounded history ring.
pub const MAX_CHAT_HISTORY: usize = 256;

/// Maximum payload bytes carried in a single [`FileChunk`].
pub const MAX_COLLAB_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 byte length of an offered filename.
pub const MAX_FILENAME_BYTES: usize = 255;

/// Maximum number of concurrent active incoming file transfers tracked in memory.
pub const MAX_ACTIVE_TRANSFERS: usize = 64;

/// Maximum number of completed verified files retained in memory.
pub const MAX_COMPLETED_FILES: usize = 64;

const TAG_CHAT: u8 = 1;
const TAG_FILE_OFFER: u8 = 2;
const TAG_FILE_CHUNK: u8 = 3;
const TAG_FILE_ACK: u8 = 4;

/// Authenticated collaborative chat message routed over a PQ session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollabChatMessage {
    pub seq: u64,
    pub sender_key_id: [u8; 32],
    pub timestamp_ms: u64,
    pub channel: String,
    pub body: String,
}

/// Capability-authorized chunked file transfer offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOffer {
    pub transfer_id: u64,
    pub filename: String,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub root_blake3: [u8; 32],
    pub cap: TransferCapability,
}

/// Individual BLAKE3-authenticated file chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChunk {
    pub transfer_id: u64,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub chunk_blake3: [u8; 32],
    pub data: Vec<u8>,
}

/// Receiver acknowledgement reporting the next contiguous missing chunk and root verification status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileAck {
    pub transfer_id: u64,
    pub next_chunk_index: u32,
    pub verified_root: bool,
}

/// Top-level collaborative chat and chunked file transfer wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollabFrame {
    Chat(CollabChatMessage),
    FileOffer(FileOffer),
    FileChunk(FileChunk),
    FileAck(FileAck),
}

impl CollabFrame {
    /// Serializes this frame into deterministic little-endian binary bytes after validating bounds.
    pub fn encode(&self) -> Result<Vec<u8>, SurfaceProtoError> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(&COLLAB_MAGIC);
        out.push(COLLAB_VERSION);
        match self {
            Self::Chat(msg) => {
                validate_chat(msg)?;
                out.push(TAG_CHAT);
                encode_chat(&mut out, msg)?;
            }
            Self::FileOffer(offer) => {
                let _ = validate_file_offer(offer)?;
                out.push(TAG_FILE_OFFER);
                encode_file_offer(&mut out, offer)?;
            }
            Self::FileChunk(chunk) => {
                validate_file_chunk(chunk)?;
                out.push(TAG_FILE_CHUNK);
                encode_file_chunk(&mut out, chunk)?;
            }
            Self::FileAck(ack) => {
                out.push(TAG_FILE_ACK);
                encode_file_ack(&mut out, ack);
            }
        }
        Ok(out)
    }

    /// Decodes a deterministic binary [`CollabFrame`], failing closed on invalid headers, UTF-8,
    /// unsafe filenames, bounds violations, or trailing garbage.
    pub fn decode(bytes: &[u8]) -> Result<Self, SurfaceProtoError> {
        let mut reader = CollabReader::new(bytes);
        let magic = reader.read_fixed::<4>()?;
        if magic != COLLAB_MAGIC {
            return Err(SurfaceProtoError::InvalidMagic);
        }
        let version = reader.read_u8()?;
        if version != COLLAB_VERSION {
            return Err(SurfaceProtoError::UnsupportedVersion(version));
        }
        let tag = reader.read_u8()?;
        let frame = match tag {
            TAG_CHAT => Self::Chat(decode_chat(&mut reader)?),
            TAG_FILE_OFFER => Self::FileOffer(decode_file_offer(&mut reader)?),
            TAG_FILE_CHUNK => Self::FileChunk(decode_file_chunk(&mut reader)?),
            TAG_FILE_ACK => Self::FileAck(decode_file_ack(&mut reader)?),
            other => return Err(SurfaceProtoError::InvalidTag(other)),
        };
        if reader.remaining() != 0 {
            return Err(SurfaceProtoError::TrailingBytes);
        }
        Ok(frame)
    }
}

/// Active chunked file receive slot awaiting remaining verified chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingFileTransfer {
    pub transfer_id: u64,
    pub filename: String,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub root_blake3: [u8; 32],
    pub received_chunks: BTreeMap<u32, Vec<u8>>,
    pub received_bytes: usize,
}

/// Completed, root-BLAKE3-verified file payload held in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedFile {
    pub transfer_id: u64,
    pub filename: String,
    pub root_blake3: [u8; 32],
    pub bytes: Vec<u8>,
}

/// Deterministic event produced by [`CollabSessionState::ingest_remote_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollabEvent {
    ChatRecorded {
        seq: u64,
        channel: String,
    },
    FileAccepted {
        transfer_id: u64,
        filename: String,
    },
    FileChunkAccepted {
        transfer_id: u64,
        next_chunk_index: u32,
    },
    FileCompleted {
        transfer_id: u64,
        filename: String,
        total_bytes: usize,
        root_blake3: [u8; 32],
    },
    FileAckReceived(FileAck),
    RejectedByKillSwitch,
}

/// 100% Sans-I/O collaborative chat and verified chunked file transfer session state machine.
#[derive(Debug, Clone)]
pub struct CollabSessionState {
    chat_history: VecDeque<CollabChatMessage>,
    transfer_auth: TransferAuthority,
    incoming_transfers: BTreeMap<u64, IncomingFileTransfer>,
    completed_files: BTreeMap<u64, CompletedFile>,
}

impl CollabSessionState {
    /// Initializes a new collaborative session state with a fresh keyed [`TransferAuthority`].
    #[must_use]
    pub fn new(transfer_secret: [u8; 32]) -> Self {
        Self {
            chat_history: VecDeque::new(),
            transfer_auth: TransferAuthority::new(transfer_secret),
            incoming_transfers: BTreeMap::new(),
            completed_files: BTreeMap::new(),
        }
    }

    /// Initializes a collaborative session state from an existing [`TransferAuthority`].
    #[must_use]
    pub fn with_authority(transfer_auth: TransferAuthority) -> Self {
        Self {
            chat_history: VecDeque::new(),
            transfer_auth,
            incoming_transfers: BTreeMap::new(),
            completed_files: BTreeMap::new(),
        }
    }

    /// Mints a single-use `FocusEpoch`-bound [`TransferCapability`] for a file offer.
    #[must_use]
    pub fn mint_transfer_cap(
        &mut self,
        focus_epoch: FocusEpoch,
        max_bytes: usize,
    ) -> TransferCapability {
        self.transfer_auth.mint(focus_epoch, max_bytes)
    }

    /// Returns the bounded ring of received collaborative chat messages.
    #[must_use]
    pub const fn chat_history(&self) -> &VecDeque<CollabChatMessage> {
        &self.chat_history
    }

    /// Returns the bounded ring of received collaborative chat messages as a contiguous slice.
    #[must_use]
    pub fn chat_history_slice(&self) -> &[CollabChatMessage] {
        self.chat_history.as_slices().0
    }

    /// Returns the owned [`TransferAuthority`].
    #[must_use]
    pub const fn transfer_authority(&self) -> &TransferAuthority {
        &self.transfer_auth
    }

    /// Returns mutable access to the owned [`TransferAuthority`].
    #[must_use]
    pub fn transfer_authority_mut(&mut self) -> &mut TransferAuthority {
        &mut self.transfer_auth
    }

    /// Returns active in-flight chunked file transfers keyed by `transfer_id`.
    #[must_use]
    pub const fn incoming_transfers(&self) -> &BTreeMap<u64, IncomingFileTransfer> {
        &self.incoming_transfers
    }

    /// Returns completed, root-verified files keyed by `transfer_id`.
    #[must_use]
    pub const fn completed_files(&self) -> &BTreeMap<u64, CompletedFile> {
        &self.completed_files
    }

    /// Looks up a completed, root-verified file by `transfer_id`.
    #[must_use]
    pub fn completed_file(&self, transfer_id: u64) -> Option<&CompletedFile> {
        self.completed_files.get(&transfer_id)
    }

    /// Removes and returns a completed, root-verified file by `transfer_id`.
    #[must_use]
    pub fn take_completed_file(&mut self, transfer_id: u64) -> Option<CompletedFile> {
        self.completed_files.remove(&transfer_id)
    }

    /// Ingests an authenticated remote [`CollabFrame`], enforcing the monotonic
    /// [`HostKillSwitch`], single-use `FocusEpoch`-bound [`TransferCapability`] redemption,
    /// per-chunk BLAKE3 digests, and full-file BLAKE3 root verification.
    pub fn ingest_remote_frame(
        &mut self,
        frame: CollabFrame,
        current_focus_epoch: FocusEpoch,
        kill_switch: &HostKillSwitch,
    ) -> Result<CollabEvent, SurfaceProtoError> {
        if kill_switch.is_revoked() {
            return Ok(CollabEvent::RejectedByKillSwitch);
        }

        match frame {
            CollabFrame::Chat(msg) => self.ingest_chat(msg),
            CollabFrame::FileOffer(offer) => {
                self.ingest_file_offer(offer, current_focus_epoch, kill_switch)
            }
            CollabFrame::FileChunk(chunk) => self.ingest_file_chunk(chunk),
            CollabFrame::FileAck(ack) => Ok(CollabEvent::FileAckReceived(ack)),
        }
    }

    fn ingest_chat(&mut self, msg: CollabChatMessage) -> Result<CollabEvent, SurfaceProtoError> {
        validate_chat(&msg)?;
        if self.chat_history.len() == MAX_CHAT_HISTORY {
            let _ = self.chat_history.pop_front();
        }
        let seq = msg.seq;
        let channel = msg.channel.clone();
        self.chat_history.push_back(msg);
        let _ = self.chat_history.make_contiguous();
        Ok(CollabEvent::ChatRecorded { seq, channel })
    }

    fn ingest_file_offer(
        &mut self,
        offer: FileOffer,
        current_focus_epoch: FocusEpoch,
        kill_switch: &HostKillSwitch,
    ) -> Result<CollabEvent, SurfaceProtoError> {
        let total_chunks = validate_file_offer(&offer)?;
        if self.incoming_transfers.contains_key(&offer.transfer_id)
            || self.completed_files.contains_key(&offer.transfer_id)
        {
            return Err(SurfaceProtoError::DuplicateTransfer(offer.transfer_id));
        }
        if self.incoming_transfers.len() >= MAX_ACTIVE_TRANSFERS {
            return Err(SurfaceProtoError::InvalidBounds(
                "concurrent incoming file transfer limit reached",
            ));
        }

        let total_bytes_usize = usize::try_from(offer.total_bytes).map_err(|_| {
            SurfaceProtoError::InvalidBounds("file offer total_bytes exceeds platform usize")
        })?;
        self.transfer_auth.redeem_once(
            &offer.cap,
            current_focus_epoch,
            total_bytes_usize,
            kill_switch,
        )?;

        let transfer_id = offer.transfer_id;
        let filename = offer.filename.clone();
        let slot = IncomingFileTransfer {
            transfer_id,
            filename: offer.filename,
            total_bytes: offer.total_bytes,
            chunk_size: offer.chunk_size,
            total_chunks,
            root_blake3: offer.root_blake3,
            received_chunks: BTreeMap::new(),
            received_bytes: 0,
        };
        self.incoming_transfers.insert(transfer_id, slot);
        Ok(CollabEvent::FileAccepted {
            transfer_id,
            filename,
        })
    }

    fn ingest_file_chunk(&mut self, chunk: FileChunk) -> Result<CollabEvent, SurfaceProtoError> {
        validate_file_chunk(&chunk)?;
        let transfer_id = chunk.transfer_id;
        let is_complete = {
            let transfer = self
                .incoming_transfers
                .get_mut(&transfer_id)
                .ok_or(SurfaceProtoError::UnknownTransfer(transfer_id))?;
            absorb_verified_chunk(transfer, chunk)?
        };

        if !is_complete {
            let transfer = self
                .incoming_transfers
                .get(&transfer_id)
                .ok_or(SurfaceProtoError::UnknownTransfer(transfer_id))?;
            let next_chunk_index = contiguous_next_chunk_index(transfer);
            return Ok(CollabEvent::FileChunkAccepted {
                transfer_id,
                next_chunk_index,
            });
        }

        let transfer = self
            .incoming_transfers
            .remove(&transfer_id)
            .ok_or(SurfaceProtoError::UnknownTransfer(transfer_id))?;
        self.finalize_transfer(transfer)
    }

    fn finalize_transfer(
        &mut self,
        transfer: IncomingFileTransfer,
    ) -> Result<CollabEvent, SurfaceProtoError> {
        let total_bytes = usize::try_from(transfer.total_bytes).map_err(|_| {
            SurfaceProtoError::InvalidBounds("file total_bytes exceeds platform usize")
        })?;
        let mut assembled = Vec::with_capacity(total_bytes);
        for idx in 0..transfer.total_chunks {
            let bytes = transfer
                .received_chunks
                .get(&idx)
                .ok_or(SurfaceProtoError::Truncated)?;
            assembled.extend_from_slice(bytes);
        }
        if assembled.len() != total_bytes {
            return Err(SurfaceProtoError::InvalidBounds(
                "reassembled byte count does not match file offer total_bytes",
            ));
        }

        let actual_root = blake3_hash(&assembled);
        if !ct_eq(&actual_root, &transfer.root_blake3) {
            return Err(SurfaceProtoError::RootHashMismatch {
                transfer_id: transfer.transfer_id,
            });
        }

        if self.completed_files.len() >= MAX_COMPLETED_FILES
            && let Some(oldest_key) = self.completed_files.keys().next().copied()
        {
            self.completed_files.remove(&oldest_key);
        }
        let filename = transfer.filename.clone();
        let root_blake3 = transfer.root_blake3;
        let transfer_id = transfer.transfer_id;
        self.completed_files.insert(
            transfer_id,
            CompletedFile {
                transfer_id,
                filename: transfer.filename,
                root_blake3,
                bytes: assembled,
            },
        );
        Ok(CollabEvent::FileCompleted {
            transfer_id,
            filename,
            total_bytes,
            root_blake3,
        })
    }
}

/// Deterministically splits `data` into BLAKE3-tagged [`FileChunk`] frames of at most `chunk_size`
/// bytes each. Empty payloads yield a single 0-byte verified chunk (`total_chunks = 1`).
pub fn build_file_chunks(
    transfer_id: u64,
    data: &[u8],
    chunk_size: usize,
) -> Result<Vec<FileChunk>, SurfaceProtoError> {
    if chunk_size == 0 || chunk_size > MAX_COLLAB_CHUNK_BYTES {
        return Err(SurfaceProtoError::InvalidBounds(
            "chunk_size must be within 1..=MAX_COLLAB_CHUNK_BYTES",
        ));
    }
    if data.is_empty() {
        return Ok(vec![FileChunk {
            transfer_id,
            chunk_index: 0,
            total_chunks: 1,
            chunk_blake3: blake3_hash(&[]),
            data: Vec::new(),
        }]);
    }
    let total_chunks_usize = data.len().div_ceil(chunk_size);
    let total_chunks = u32::try_from(total_chunks_usize)
        .map_err(|_| SurfaceProtoError::InvalidBounds("chunk count exceeds u32"))?;
    let mut chunks = Vec::with_capacity(total_chunks_usize);
    for (idx, slice) in data.chunks(chunk_size).enumerate() {
        let chunk_index = u32::try_from(idx)
            .map_err(|_| SurfaceProtoError::InvalidBounds("chunk index exceeds u32"))?;
        chunks.push(FileChunk {
            transfer_id,
            chunk_index,
            total_chunks,
            chunk_blake3: blake3_hash(slice),
            data: slice.to_vec(),
        });
    }
    Ok(chunks)
}

/// Encodes `frame` into a priority-tagged [`WireFrame`] (`ShadowStream` for chat & acks,
/// `BulkCas` for file offers & chunks) and seals it through `session`.
pub fn seal_collab_frame(
    frame: &CollabFrame,
    session: &mut Session,
    now: Instant,
) -> Result<Vec<u8>, SurfaceProtoError> {
    let payload = frame.encode()?;
    let (channel, sequence) = collab_channel_and_sequence(frame);
    let wire = WireFrame::new(channel, sequence, payload);
    wire.seal_session(session, now).map_err(map_mesh_error)
}

/// Opens, authenticates, anti-replay verifies, and decodes a sealed [`CollabFrame`] packet from
/// `session`, confirming that its [`ChannelTag`] matches its collaborative lane assignment.
pub fn open_collab_frame(
    wire_packet: &[u8],
    session: &mut Session,
    now: Instant,
) -> Result<CollabFrame, SurfaceProtoError> {
    let wire = WireFrame::open_session(wire_packet, session, now).map_err(map_mesh_error)?;
    let frame = CollabFrame::decode(&wire.payload)?;
    let (expected_channel, _) = collab_channel_and_sequence(&frame);
    if wire.channel != expected_channel {
        return Err(SurfaceProtoError::InvalidTag(wire.channel as u8));
    }
    Ok(frame)
}

fn collab_channel_and_sequence(frame: &CollabFrame) -> (ChannelTag, u64) {
    match frame {
        CollabFrame::Chat(msg) => (ChannelTag::ShadowStream, msg.seq),
        CollabFrame::FileAck(ack) => (ChannelTag::ShadowStream, ack.transfer_id),
        CollabFrame::FileOffer(offer) => (ChannelTag::BulkCas, offer.transfer_id),
        CollabFrame::FileChunk(chunk) => {
            let seq = (chunk.transfer_id.wrapping_shl(16)) ^ u64::from(chunk.chunk_index);
            (ChannelTag::BulkCas, seq)
        }
    }
}

fn absorb_verified_chunk(
    transfer: &mut IncomingFileTransfer,
    chunk: FileChunk,
) -> Result<bool, SurfaceProtoError> {
    if chunk.total_chunks != transfer.total_chunks {
        return Err(SurfaceProtoError::InvalidBounds(
            "file chunk total_chunks does not match offer",
        ));
    }
    let expected_len = expected_chunk_len(
        transfer.total_bytes,
        transfer.chunk_size,
        chunk.chunk_index,
        transfer.total_chunks,
    )?;
    if chunk.data.len() != expected_len {
        return Err(SurfaceProtoError::InvalidBounds(
            "file chunk byte length does not match offer geometry",
        ));
    }

    let actual_hash = blake3_hash(&chunk.data);
    if !ct_eq(&actual_hash, &chunk.chunk_blake3) {
        return Err(SurfaceProtoError::ChunkHashMismatch {
            transfer_id: chunk.transfer_id,
            chunk_index: chunk.chunk_index,
        });
    }

    if !transfer.received_chunks.contains_key(&chunk.chunk_index) {
        let total_limit = usize::try_from(transfer.total_bytes).map_err(|_| {
            SurfaceProtoError::InvalidBounds("file total_bytes exceeds platform usize")
        })?;
        let new_received = transfer
            .received_bytes
            .checked_add(chunk.data.len())
            .ok_or(SurfaceProtoError::PayloadExceedsCap {
                limit: total_limit,
                actual: usize::MAX,
            })?;
        if new_received > total_limit {
            return Err(SurfaceProtoError::PayloadExceedsCap {
                limit: total_limit,
                actual: new_received,
            });
        }
        transfer.received_bytes = new_received;
        transfer
            .received_chunks
            .insert(chunk.chunk_index, chunk.data);
    }

    Ok(transfer.received_chunks.len() == transfer.total_chunks as usize)
}

fn contiguous_next_chunk_index(transfer: &IncomingFileTransfer) -> u32 {
    let mut next_idx = 0u32;
    while next_idx < transfer.total_chunks && transfer.received_chunks.contains_key(&next_idx) {
        next_idx = next_idx.saturating_add(1);
    }
    next_idx
}

fn expected_chunk_len(
    total_bytes: u64,
    chunk_size: u32,
    chunk_index: u32,
    total_chunks: u32,
) -> Result<usize, SurfaceProtoError> {
    if total_bytes == 0 {
        return Ok(0);
    }
    let chunk_size_u64 = u64::from(chunk_size);
    let len_u64 = if chunk_index.saturating_add(1) < total_chunks {
        chunk_size_u64
    } else {
        let prefix = u64::from(chunk_index).checked_mul(chunk_size_u64).ok_or(
            SurfaceProtoError::InvalidBounds("chunk byte offset overflow"),
        )?;
        total_bytes
            .checked_sub(prefix)
            .ok_or(SurfaceProtoError::InvalidBounds(
                "chunk offset exceeds total_bytes",
            ))?
    };
    usize::try_from(len_u64)
        .map_err(|_| SurfaceProtoError::InvalidBounds("chunk length exceeds platform usize"))
}

fn validate_chat(msg: &CollabChatMessage) -> Result<(), SurfaceProtoError> {
    if msg.channel.is_empty() || msg.channel.len() > MAX_CHAT_CHANNEL_BYTES {
        return Err(SurfaceProtoError::InvalidBounds(
            "chat channel length must be within 1..=MAX_CHAT_CHANNEL_BYTES",
        ));
    }
    if msg.channel.chars().any(char::is_control) {
        return Err(SurfaceProtoError::InvalidBounds(
            "chat channel must not contain control characters",
        ));
    }
    if msg.body.len() > MAX_CHAT_BODY_BYTES {
        return Err(SurfaceProtoError::InvalidBounds(
            "chat body exceeds MAX_CHAT_BODY_BYTES",
        ));
    }
    Ok(())
}

fn validate_filename(filename: &str) -> Result<(), SurfaceProtoError> {
    if filename.is_empty() || filename.len() > MAX_FILENAME_BYTES {
        return Err(SurfaceProtoError::InvalidFilename);
    }
    if filename == "." || filename == ".." || filename.contains("..") {
        return Err(SurfaceProtoError::InvalidFilename);
    }
    if filename.contains('/') || filename.contains('\\') || filename.contains('\0') {
        return Err(SurfaceProtoError::InvalidFilename);
    }
    if filename.chars().any(char::is_control) {
        return Err(SurfaceProtoError::InvalidFilename);
    }
    Ok(())
}

fn validate_file_offer(offer: &FileOffer) -> Result<u32, SurfaceProtoError> {
    validate_filename(&offer.filename)?;
    let chunk_size = offer.chunk_size as usize;
    if chunk_size == 0 || chunk_size > MAX_COLLAB_CHUNK_BYTES {
        return Err(SurfaceProtoError::InvalidBounds(
            "file offer chunk_size must be within 1..=MAX_COLLAB_CHUNK_BYTES",
        ));
    }
    let _ = usize::try_from(offer.total_bytes).map_err(|_| {
        SurfaceProtoError::InvalidBounds("file offer total_bytes exceeds platform usize")
    })?;
    let expected_chunks = if offer.total_bytes == 0 {
        1u64
    } else {
        offer.total_bytes.div_ceil(u64::from(offer.chunk_size))
    };
    u32::try_from(expected_chunks)
        .map_err(|_| SurfaceProtoError::InvalidBounds("file offer chunk count exceeds u32"))
}

fn validate_file_chunk(chunk: &FileChunk) -> Result<(), SurfaceProtoError> {
    if chunk.total_chunks == 0 {
        return Err(SurfaceProtoError::InvalidBounds(
            "file chunk total_chunks must be >= 1",
        ));
    }
    if chunk.chunk_index >= chunk.total_chunks {
        return Err(SurfaceProtoError::InvalidBounds(
            "file chunk index must be < total_chunks",
        ));
    }
    if chunk.data.len() > MAX_COLLAB_CHUNK_BYTES {
        return Err(SurfaceProtoError::InvalidBounds(
            "file chunk payload exceeds MAX_COLLAB_CHUNK_BYTES",
        ));
    }
    Ok(())
}

fn encode_len_prefixed_bytes(out: &mut Vec<u8>, data: &[u8]) -> Result<(), SurfaceProtoError> {
    let len = u32::try_from(data.len())
        .map_err(|_| SurfaceProtoError::InvalidBounds("field length exceeds u32"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn encode_chat(out: &mut Vec<u8>, msg: &CollabChatMessage) -> Result<(), SurfaceProtoError> {
    out.extend_from_slice(&msg.seq.to_le_bytes());
    out.extend_from_slice(&msg.sender_key_id);
    out.extend_from_slice(&msg.timestamp_ms.to_le_bytes());
    encode_len_prefixed_bytes(out, msg.channel.as_bytes())?;
    encode_len_prefixed_bytes(out, msg.body.as_bytes())
}

fn decode_chat(reader: &mut CollabReader<'_>) -> Result<CollabChatMessage, SurfaceProtoError> {
    let seq = reader.read_u64()?;
    let sender_key_id = reader.read_fixed::<32>()?;
    let timestamp_ms = reader.read_u64()?;
    let channel = reader.read_bounded_string(
        MAX_CHAT_CHANNEL_BYTES,
        SurfaceProtoError::InvalidBounds("chat channel exceeds MAX_CHAT_CHANNEL_BYTES"),
    )?;
    let body = reader.read_bounded_string(
        MAX_CHAT_BODY_BYTES,
        SurfaceProtoError::InvalidBounds("chat body exceeds MAX_CHAT_BODY_BYTES"),
    )?;
    let msg = CollabChatMessage {
        seq,
        sender_key_id,
        timestamp_ms,
        channel,
        body,
    };
    validate_chat(&msg)?;
    Ok(msg)
}

fn encode_capability(out: &mut Vec<u8>, cap: &TransferCapability) {
    out.extend_from_slice(&cap.token_id);
    out.extend_from_slice(&cap.focus_epoch.raw().to_le_bytes());
    out.extend_from_slice(&(cap.max_bytes as u64).to_le_bytes());
    out.extend_from_slice(&cap.mac);
}

fn decode_capability(
    reader: &mut CollabReader<'_>,
) -> Result<TransferCapability, SurfaceProtoError> {
    let token_id = reader.read_fixed::<32>()?;
    let focus_epoch = FocusEpoch::new(reader.read_u64()?);
    let max_bytes_u64 = reader.read_u64()?;
    let max_bytes = usize::try_from(max_bytes_u64).map_err(|_| {
        SurfaceProtoError::InvalidBounds("capability max_bytes exceeds platform usize")
    })?;
    let mac = reader.read_fixed::<32>()?;
    Ok(TransferCapability {
        token_id,
        focus_epoch,
        max_bytes,
        mac,
    })
}

fn encode_file_offer(out: &mut Vec<u8>, offer: &FileOffer) -> Result<(), SurfaceProtoError> {
    out.extend_from_slice(&offer.transfer_id.to_le_bytes());
    encode_len_prefixed_bytes(out, offer.filename.as_bytes())?;
    out.extend_from_slice(&offer.total_bytes.to_le_bytes());
    out.extend_from_slice(&offer.chunk_size.to_le_bytes());
    out.extend_from_slice(&offer.root_blake3);
    encode_capability(out, &offer.cap);
    Ok(())
}

fn decode_file_offer(reader: &mut CollabReader<'_>) -> Result<FileOffer, SurfaceProtoError> {
    let transfer_id = reader.read_u64()?;
    let filename =
        reader.read_bounded_string(MAX_FILENAME_BYTES, SurfaceProtoError::InvalidFilename)?;
    let total_bytes = reader.read_u64()?;
    let chunk_size = reader.read_u32()?;
    let root_blake3 = reader.read_fixed::<32>()?;
    let cap = decode_capability(reader)?;
    let offer = FileOffer {
        transfer_id,
        filename,
        total_bytes,
        chunk_size,
        root_blake3,
        cap,
    };
    let _ = validate_file_offer(&offer)?;
    Ok(offer)
}

fn encode_file_chunk(out: &mut Vec<u8>, chunk: &FileChunk) -> Result<(), SurfaceProtoError> {
    out.extend_from_slice(&chunk.transfer_id.to_le_bytes());
    out.extend_from_slice(&chunk.chunk_index.to_le_bytes());
    out.extend_from_slice(&chunk.total_chunks.to_le_bytes());
    out.extend_from_slice(&chunk.chunk_blake3);
    encode_len_prefixed_bytes(out, &chunk.data)
}

fn decode_file_chunk(reader: &mut CollabReader<'_>) -> Result<FileChunk, SurfaceProtoError> {
    let transfer_id = reader.read_u64()?;
    let chunk_index = reader.read_u32()?;
    let total_chunks = reader.read_u32()?;
    let chunk_blake3 = reader.read_fixed::<32>()?;
    let data = reader.read_bounded_bytes(
        MAX_COLLAB_CHUNK_BYTES,
        SurfaceProtoError::InvalidBounds("file chunk payload exceeds MAX_COLLAB_CHUNK_BYTES"),
    )?;
    let chunk = FileChunk {
        transfer_id,
        chunk_index,
        total_chunks,
        chunk_blake3,
        data,
    };
    validate_file_chunk(&chunk)?;
    Ok(chunk)
}

fn encode_file_ack(out: &mut Vec<u8>, ack: &FileAck) {
    out.extend_from_slice(&ack.transfer_id.to_le_bytes());
    out.extend_from_slice(&ack.next_chunk_index.to_le_bytes());
    out.push(u8::from(ack.verified_root));
}

fn decode_file_ack(reader: &mut CollabReader<'_>) -> Result<FileAck, SurfaceProtoError> {
    let transfer_id = reader.read_u64()?;
    let next_chunk_index = reader.read_u32()?;
    let verified_root = match reader.read_u8()? {
        0 => false,
        1 => true,
        other => return Err(SurfaceProtoError::InvalidTag(other)),
    };
    Ok(FileAck {
        transfer_id,
        next_chunk_index,
        verified_root,
    })
}

struct CollabReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CollabReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], SurfaceProtoError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(SurfaceProtoError::Truncated)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(SurfaceProtoError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], SurfaceProtoError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, SurfaceProtoError> {
        Ok(self.read_fixed::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32, SurfaceProtoError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, SurfaceProtoError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_bounded_bytes(
        &mut self,
        max_bytes: usize,
        bounds_err: SurfaceProtoError,
    ) -> Result<Vec<u8>, SurfaceProtoError> {
        let len = self.read_u32()? as usize;
        if len > max_bytes {
            return Err(bounds_err);
        }
        Ok(self.read_slice(len)?.to_vec())
    }

    fn read_bounded_string(
        &mut self,
        max_bytes: usize,
        bounds_err: SurfaceProtoError,
    ) -> Result<String, SurfaceProtoError> {
        let len = self.read_u32()? as usize;
        if len > max_bytes {
            return Err(bounds_err);
        }
        let bytes = self.read_slice(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| SurfaceProtoError::InvalidUtf8)
    }
}

#[cfg(test)]
mod tests {
    use interlinked_crypto::AgilePeerKeypair;
    use interlinked_mesh_auth::EstablishedSession;

    use super::*;

    type CollabResult<T = ()> = Result<T, SurfaceProtoError>;

    fn sample_transfer_cap(epoch: FocusEpoch, max_bytes: usize) -> TransferCapability {
        let mut auth = TransferAuthority::new([0x3A; 32]);
        auth.mint(epoch, max_bytes)
    }

    #[test]
    fn collab_frame_all_variants_roundtrip_deterministically() -> CollabResult {
        let cap = sample_transfer_cap(FocusEpoch::new(4), 8_192);
        let payload = b"interlinked collaborative chunk payload".to_vec();
        let frames = [
            CollabFrame::Chat(CollabChatMessage {
                seq: 1,
                sender_key_id: [0x11; 32],
                timestamp_ms: 1_700_000_000_123,
                channel: "general".to_string(),
                body: "hello encrypted mesh".to_string(),
            }),
            CollabFrame::FileOffer(FileOffer {
                transfer_id: 99,
                filename: "design_spec_v2.md".to_string(),
                total_bytes: payload.len() as u64,
                chunk_size: 1024,
                root_blake3: blake3_hash(&payload),
                cap,
            }),
            CollabFrame::FileChunk(FileChunk {
                transfer_id: 99,
                chunk_index: 0,
                total_chunks: 1,
                chunk_blake3: blake3_hash(&payload),
                data: payload,
            }),
            CollabFrame::FileAck(FileAck {
                transfer_id: 99,
                next_chunk_index: 1,
                verified_root: true,
            }),
        ];

        for frame in &frames {
            let encoded = frame.encode()?;
            let decoded = CollabFrame::decode(&encoded)?;
            assert_eq!(&decoded, frame);
        }
        Ok(())
    }

    #[test]
    fn codec_rejects_bad_magic_version_tag_utf8_and_trailing_garbage() -> CollabResult {
        assert_eq!(
            CollabFrame::decode(b"NOPE\x01\x04\x00\x00\x00\x00\x00\x00\x00\x00"),
            Err(SurfaceProtoError::InvalidMagic)
        );
        assert_eq!(
            CollabFrame::decode(b"ILCB\x09\x04"),
            Err(SurfaceProtoError::UnsupportedVersion(9))
        );
        assert_eq!(
            CollabFrame::decode(b"ILCB\x01\x7E"),
            Err(SurfaceProtoError::InvalidTag(0x7E))
        );

        let mut ack_bytes = CollabFrame::FileAck(FileAck {
            transfer_id: 7,
            next_chunk_index: 2,
            verified_root: false,
        })
        .encode()?;
        ack_bytes.push(0xAA);
        assert_eq!(
            CollabFrame::decode(&ack_bytes),
            Err(SurfaceProtoError::TrailingBytes)
        );

        let mut chat_bytes = CollabFrame::Chat(CollabChatMessage {
            seq: 1,
            sender_key_id: [0x22; 32],
            timestamp_ms: 42,
            channel: "ok".to_string(),
            body: "hi".to_string(),
        })
        .encode()?;
        // Corrupt the 2-byte channel string with invalid UTF-8.
        let chan_off = 4 + 1 + 1 + 8 + 32 + 8 + 4;
        chat_bytes[chan_off] = 0xFF;
        chat_bytes[chan_off + 1] = 0xFE;
        assert_eq!(
            CollabFrame::decode(&chat_bytes),
            Err(SurfaceProtoError::InvalidUtf8)
        );
        Ok(())
    }

    #[test]
    fn codec_rejects_hostile_filenames_and_field_bounds() {
        let cap = sample_transfer_cap(FocusEpoch::ZERO, 1024);
        let hostile_names = [
            "",
            ".",
            "..",
            "../secret.txt",
            "dir/file.txt",
            r"dir\file.txt",
            "a..b.txt",
            "nul\0byte.txt",
            "line\nbreak.txt",
            "tab\tchar.txt",
        ];
        for bad_name in hostile_names {
            let offer = CollabFrame::FileOffer(FileOffer {
                transfer_id: 1,
                filename: bad_name.to_string(),
                total_bytes: 16,
                chunk_size: 16,
                root_blake3: [0u8; 32],
                cap,
            });
            assert_eq!(offer.encode(), Err(SurfaceProtoError::InvalidFilename));
        }

        let oversized_channel = CollabFrame::Chat(CollabChatMessage {
            seq: 1,
            sender_key_id: [0u8; 32],
            timestamp_ms: 1,
            channel: "a".repeat(MAX_CHAT_CHANNEL_BYTES + 1),
            body: "ok".to_string(),
        });
        assert!(matches!(
            oversized_channel.encode(),
            Err(SurfaceProtoError::InvalidBounds(_))
        ));

        let oversized_body = CollabFrame::Chat(CollabChatMessage {
            seq: 2,
            sender_key_id: [0u8; 32],
            timestamp_ms: 1,
            channel: "dev".to_string(),
            body: "b".repeat(MAX_CHAT_BODY_BYTES + 1),
        });
        assert!(matches!(
            oversized_body.encode(),
            Err(SurfaceProtoError::InvalidBounds(_))
        ));

        let bad_chunk_size = CollabFrame::FileOffer(FileOffer {
            transfer_id: 2,
            filename: "safe.bin".to_string(),
            total_bytes: 128,
            chunk_size: (MAX_COLLAB_CHUNK_BYTES as u32) + 1,
            root_blake3: [0u8; 32],
            cap,
        });
        assert!(matches!(
            bad_chunk_size.encode(),
            Err(SurfaceProtoError::InvalidBounds(_))
        ));

        let zero_chunk_size = CollabFrame::FileOffer(FileOffer {
            transfer_id: 3,
            filename: "safe.bin".to_string(),
            total_bytes: 128,
            chunk_size: 0,
            root_blake3: [0u8; 32],
            cap,
        });
        assert!(matches!(
            zero_chunk_size.encode(),
            Err(SurfaceProtoError::InvalidBounds(_))
        ));

        let oob_chunk = CollabFrame::FileChunk(FileChunk {
            transfer_id: 4,
            chunk_index: 2,
            total_chunks: 2,
            chunk_blake3: [0u8; 32],
            data: vec![1, 2, 3],
        });
        assert!(matches!(
            oob_chunk.encode(),
            Err(SurfaceProtoError::InvalidBounds(_))
        ));
    }

    #[test]
    fn state_machine_enforces_bounded_chat_ring_eviction() -> CollabResult {
        let mut state = CollabSessionState::new([0x55; 32]);
        let ks = HostKillSwitch::new();
        let epoch = FocusEpoch::new(1);

        let total_sent = (MAX_CHAT_HISTORY + 10) as u64;
        for seq in 1..=total_sent {
            let ev = state.ingest_remote_frame(
                CollabFrame::Chat(CollabChatMessage {
                    seq,
                    sender_key_id: [0x99; 32],
                    timestamp_ms: seq * 10,
                    channel: "team".to_string(),
                    body: format!("msg-{seq}"),
                }),
                epoch,
                &ks,
            )?;
            assert_eq!(
                ev,
                CollabEvent::ChatRecorded {
                    seq,
                    channel: "team".to_string(),
                }
            );
        }

        assert_eq!(state.chat_history().len(), MAX_CHAT_HISTORY);
        assert_eq!(state.chat_history().front().map(|m| m.seq), Some(11));
        assert_eq!(state.chat_history().back().map(|m| m.seq), Some(total_sent));
        Ok(())
    }

    #[test]
    fn state_machine_verifies_chunks_root_hash_and_rejects_tampering_and_cap_replay() -> CollabResult
    {
        let mut state = CollabSessionState::new([0x77; 32]);
        let ks = HostKillSwitch::new();
        let epoch = FocusEpoch::new(3);

        let payload: Vec<u8> = (0..3_000u32).map(|i| (i % 251) as u8).collect();
        let root_blake3 = blake3_hash(&payload);
        let chunks = build_file_chunks(10, &payload, 1_024)?;
        assert_eq!(chunks.len(), 3);

        let cap = state.mint_transfer_cap(epoch, 4_096);
        let offer = FileOffer {
            transfer_id: 10,
            filename: "bundle.bin".to_string(),
            total_bytes: payload.len() as u64,
            chunk_size: 1_024,
            root_blake3,
            cap,
        };

        assert_eq!(
            state.ingest_remote_frame(CollabFrame::FileOffer(offer), epoch, &ks)?,
            CollabEvent::FileAccepted {
                transfer_id: 10,
                filename: "bundle.bin".to_string(),
            }
        );

        // Replaying the same single-use TransferCapability under a new transfer_id fails closed.
        let replay_offer = FileOffer {
            transfer_id: 11,
            filename: "replay.bin".to_string(),
            total_bytes: payload.len() as u64,
            chunk_size: 1_024,
            root_blake3,
            cap,
        };
        assert_eq!(
            state.ingest_remote_frame(CollabFrame::FileOffer(replay_offer), epoch, &ks),
            Err(SurfaceProtoError::TransferAlreadyRedeemed)
        );

        // Tampering a single byte in chunk 1 fails chunk BLAKE3 verification without advancing state.
        let mut tampered = chunks[1].clone();
        tampered.data[0] ^= 0xFF;
        assert_eq!(
            state.ingest_remote_frame(CollabFrame::FileChunk(tampered), epoch, &ks),
            Err(SurfaceProtoError::ChunkHashMismatch {
                transfer_id: 10,
                chunk_index: 1,
            })
        );

        // Ingest out-of-order (chunk 1, then chunk 0, then chunk 2) and verify contiguous ack progress.
        assert_eq!(
            state.ingest_remote_frame(CollabFrame::FileChunk(chunks[1].clone()), epoch, &ks)?,
            CollabEvent::FileChunkAccepted {
                transfer_id: 10,
                next_chunk_index: 0,
            }
        );
        assert_eq!(
            state.ingest_remote_frame(CollabFrame::FileChunk(chunks[0].clone()), epoch, &ks)?,
            CollabEvent::FileChunkAccepted {
                transfer_id: 10,
                next_chunk_index: 2,
            }
        );
        assert_eq!(
            state.ingest_remote_frame(CollabFrame::FileChunk(chunks[2].clone()), epoch, &ks)?,
            CollabEvent::FileCompleted {
                transfer_id: 10,
                filename: "bundle.bin".to_string(),
                total_bytes: payload.len(),
                root_blake3,
            }
        );

        let completed = state
            .completed_file(10)
            .ok_or(SurfaceProtoError::UnknownTransfer(10))?;
        assert_eq!(completed.bytes, payload);
        assert_eq!(completed.root_blake3, root_blake3);
        assert!(state.incoming_transfers().is_empty());

        // Root hash mismatch on an otherwise validly chunk-hashed transfer fails closed.
        let bad_cap = state.mint_transfer_cap(epoch, 1_024);
        let small = b"valid chunk, wrong root";
        let small_chunks = build_file_chunks(12, small, 64)?;
        let mut wrong_root = blake3_hash(small);
        wrong_root[0] ^= 0x01;
        let _ = state.ingest_remote_frame(
            CollabFrame::FileOffer(FileOffer {
                transfer_id: 12,
                filename: "corrupt_root.bin".to_string(),
                total_bytes: small.len() as u64,
                chunk_size: 64,
                root_blake3: wrong_root,
                cap: bad_cap,
            }),
            epoch,
            &ks,
        )?;
        assert_eq!(
            state.ingest_remote_frame(CollabFrame::FileChunk(small_chunks[0].clone()), epoch, &ks),
            Err(SurfaceProtoError::RootHashMismatch { transfer_id: 12 })
        );
        assert!(state.completed_file(12).is_none());
        assert!(!state.incoming_transfers().contains_key(&12));
        Ok(())
    }

    #[test]
    fn kill_switch_instantly_cuts_off_chat_offers_and_chunks() -> CollabResult {
        let mut state = CollabSessionState::new([0x88; 32]);
        let mut ks = HostKillSwitch::new();
        let epoch = FocusEpoch::new(2);
        let cap = state.mint_transfer_cap(epoch, 1_024);

        let _ = ks.trigger_esc_kill_switch();

        let chat_ev = state.ingest_remote_frame(
            CollabFrame::Chat(CollabChatMessage {
                seq: 1,
                sender_key_id: [0x10; 32],
                timestamp_ms: 100,
                channel: "ops".to_string(),
                body: "post-revoke".to_string(),
            }),
            epoch,
            &ks,
        )?;
        assert_eq!(chat_ev, CollabEvent::RejectedByKillSwitch);
        assert!(state.chat_history().is_empty());

        let offer_ev = state.ingest_remote_frame(
            CollabFrame::FileOffer(FileOffer {
                transfer_id: 1,
                filename: "blocked.txt".to_string(),
                total_bytes: 4,
                chunk_size: 64,
                root_blake3: blake3_hash(b"test"),
                cap,
            }),
            epoch,
            &ks,
        )?;
        assert_eq!(offer_ev, CollabEvent::RejectedByKillSwitch);
        assert!(state.incoming_transfers().is_empty());
        Ok(())
    }

    #[test]
    fn session_bridge_seals_opens_and_enforces_replay_and_channel_tag() -> CollabResult {
        let now = Instant::now();
        let kp_a = AgilePeerKeypair::from_seed(&[0x41; 32]);
        let kp_b = AgilePeerKeypair::from_seed(&[0x42; 32]);
        let mut sess_a = EstablishedSession {
            peer_sign_pub: kp_b.identity().sign_pub.clone(),
            tx_key: [0xA1; 32],
            rx_key: [0xB2; 32],
            transcript_hash: [0xC3; 32],
        }
        .into_live_session(now);
        let mut sess_b = EstablishedSession {
            peer_sign_pub: kp_a.identity().sign_pub.clone(),
            tx_key: [0xB2; 32],
            rx_key: [0xA1; 32],
            transcript_hash: [0xC3; 32],
        }
        .into_live_session(now);

        let frame = CollabFrame::Chat(CollabChatMessage {
            seq: 42,
            sender_key_id: [0xAB; 32],
            timestamp_ms: 9_999,
            channel: "pairing".to_string(),
            body: "pq session verified".to_string(),
        });
        let sealed = seal_collab_frame(&frame, &mut sess_a, now)?;
        let opened = open_collab_frame(&sealed, &mut sess_b, now)?;
        assert_eq!(opened, frame);

        assert!(matches!(
            open_collab_frame(&sealed, &mut sess_b, now),
            Err(SurfaceProtoError::Session(_))
        ));
        Ok(())
    }
}
