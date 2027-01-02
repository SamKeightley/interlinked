#![forbid(unsafe_code)]
//! Live two-endpoint post-quantum P2P `interlinked collab host` and `interlinked collab send`
//! over real dual-stack UDP (`XQF2` 4-flight PQ handshake -> `XQF3` authenticated session)
//! driven by [`CollabHostController`] and [`CollabSenderController`].

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use drongo_mesh::{
    FragReplayWindow, FragmentCookies, MeshError, MeshUdpSocket, Reassembler, ReassemblyTier,
    derive_xqf3_directional_keys, parse_fragment, verify_authenticated_fragment,
};
use interlinked_core::json::JsonValue;
use interlinked_core::util::canonicalize_confined;
use interlinked_crypto::{AgilePeerKeypair, blake3_hash, blake3_keyed, ct_eq};
use interlinked_mesh_auth::{
    AntiAmplificationGuard, EstablishedSession, HandshakePacketV4, InitiatorHandshake,
    ResponderHelloStep, RetryCookie, Session, responder_process_client_hello,
};
use interlinked_model::FocusEpoch;
use interlinked_surface_proto::{
    CollabEvent, CollabFrame, CollabHostController, CollabSenderController, CompletedFile,
    TransferCapability, open_collab_frame, seal_collab_frame,
};

const LIVE_COOKIE_KEY: [u8; 32] = [0xC9; 32];
const LIVE_HOST_SEED: [u8; 32] = [0x62; 32];
const LIVE_SENDER_SEED: [u8; 32] = [0x51; 32];
const LIVE_TRANSFER_MASTER: [u8; 32] = [0x9A; 32];
const LIVE_FRAG_COOKIES: FragmentCookies = FragmentCookies {
    echo: [0x31; 8],
    ret: [0x42; 8],
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_IO_TIMEOUT: Duration = Duration::from_secs(5);
const LIVE_CHUNK_SIZE: usize = 4_096;
const MAX_LIVE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_EVENTS: usize = 1_024;
pub(super) const DEFAULT_COLLAB_CHANNEL: &str = "general";

const CAP_GRANT_CHANNEL: &str = "__il_cap_grant";
const CONTROL_EOF_CHANNEL: &str = "__il_collab_eof";
const CONTROL_DONE_ACK_CHANNEL: &str = "__il_collab_done";

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WrittenCollabFile {
    pub(crate) filename: String,
    pub(crate) bytes: usize,
    pub(crate) blake3: String,
    pub(crate) path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CollabHostReport {
    pub(crate) ok: bool,
    pub(crate) mode: &'static str,
    pub(crate) bind_addr: String,
    pub(crate) peer_addr: String,
    pub(crate) out_dir: String,
    pub(crate) chat_messages_received: usize,
    pub(crate) files_written: Vec<WrittenCollabFile>,
    pub(crate) datagrams_sent: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CollabSendOptions {
    pub(crate) host_addr: SocketAddr,
    pub(crate) message: Option<String>,
    pub(crate) file_path: Option<PathBuf>,
    pub(crate) channel: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CollabSendReport {
    pub(crate) ok: bool,
    pub(crate) mode: &'static str,
    pub(crate) host_addr: String,
    pub(crate) local_addr: String,
    pub(crate) channel: String,
    pub(crate) chat_sent: bool,
    pub(crate) file_sent: bool,
    pub(crate) filename: Option<String>,
    pub(crate) file_bytes: usize,
    pub(crate) file_blake3: String,
    pub(crate) chunks_sent: usize,
    pub(crate) verified_root: bool,
    pub(crate) datagrams_sent: usize,
}

fn j_obj<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn j_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode_32(raw: &str) -> Result<[u8; 32], String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return Err("expected 64-character hex digest".to_string());
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo =
            hex_nibble(bytes[idx * 2 + 1]).ok_or_else(|| "invalid hex character".to_string())?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(1)
}

fn encode_cap_grant(transfer_id: u64, cap: &TransferCapability) -> String {
    format!(
        "v1:{transfer_id}:{}:{}:{}:{}",
        cap.focus_epoch.raw(),
        cap.max_bytes,
        hex_encode(&cap.token_id),
        hex_encode(&cap.mac)
    )
}

fn decode_cap_grant(body: &str) -> Result<(u64, TransferCapability), String> {
    let parts: Vec<&str> = body.split(':').collect();
    if parts.len() != 6 || parts[0] != "v1" {
        return Err("malformed transfer capability grant frame".to_string());
    }
    let transfer_id = parts[1]
        .parse::<u64>()
        .map_err(|_| "invalid transfer_id in capability grant".to_string())?;
    let epoch = parts[2]
        .parse::<u64>()
        .map_err(|_| "invalid focus_epoch in capability grant".to_string())?;
    let max_bytes = parts[3]
        .parse::<usize>()
        .map_err(|_| "invalid max_bytes in capability grant".to_string())?;
    let token_id = hex_decode_32(parts[4])?;
    let mac = hex_decode_32(parts[5])?;
    Ok((
        transfer_id,
        TransferCapability {
            token_id,
            focus_epoch: FocusEpoch::new(epoch),
            max_bytes,
            mac,
        },
    ))
}

struct Xqf3CollabChannel {
    sock: MeshUdpSocket,
    peer_addr: SocketAddr,
    session: Session,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    reasm: Reassembler,
    replay: FragReplayWindow,
    next_msg_id: u64,
    datagrams_sent: usize,
}

impl Xqf3CollabChannel {
    fn new(
        sock: MeshUdpSocket,
        peer_addr: SocketAddr,
        session: Session,
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        start_msg_id: u64,
        handshake_datagrams: usize,
    ) -> Self {
        Self {
            sock,
            peer_addr,
            session,
            tx_key,
            rx_key,
            reasm: Reassembler::new(),
            replay: FragReplayWindow::new(),
            next_msg_id: start_msg_id,
            datagrams_sent: handshake_datagrams,
        }
    }

    fn send_collab(&mut self, frame: &CollabFrame) -> Result<(), String> {
        let now = Instant::now();
        let sealed = seal_collab_frame(frame, &mut self.session, now).map_err(|e| e.to_string())?;
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        let sent = self
            .sock
            .send_xqf3_packet(self.peer_addr, msg_id, &self.tx_key, &sealed)
            .map_err(|e| e.to_string())?;
        self.datagrams_sent = self.datagrams_sent.saturating_add(sent);
        Ok(())
    }

    fn recv_collab(&mut self, timeout: Duration) -> Result<CollabFrame, String> {
        let pkt = self.recv_xqf3_packet(timeout)?;
        open_collab_frame(&pkt, &mut self.session, Instant::now()).map_err(|e| e.to_string())
    }

    fn recv_xqf3_packet(&mut self, timeout: Duration) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let (dgram, src) = match self.sock.recv_from() {
                Ok(pair) => pair,
                Err(MeshError::Io(_)) if Instant::now() < deadline => continue,
                Err(err) => return Err(format!("XQF3 UDP receive failed: {err}")),
            };
            let Some(parsed) = parse_fragment(&dgram) else {
                return Ok(dgram);
            };
            if !verify_authenticated_fragment(&dgram, &self.rx_key) {
                return Err("XQF3 MAC verification failed".to_string());
            }
            if self.replay.is_replayed(parsed.message_id) {
                return Err("XQF3 message_id replayed".to_string());
            }
            let msg_id = parsed.message_id;
            if let Some(pkt) = self.reasm.absorb_tiered_with_epoch(
                src,
                ReassemblyTier::Established,
                &dgram,
                0,
                Instant::now(),
            ) {
                self.replay.mark_completed(msg_id);
                return Ok(pkt);
            }
        }
    }
}

fn recv_xqf2_with_deadline(
    sock: &MeshUdpSocket,
    reassembler: &mut Reassembler,
    deadline: Instant,
) -> Result<(Vec<u8>, SocketAddr), String> {
    loop {
        let (dgram, src) = match sock.recv_from() {
            Ok(pair) => pair,
            Err(MeshError::Io(_)) if Instant::now() < deadline => continue,
            Err(err) => return Err(format!("XQF2 handshake receive failed: {err}")),
        };
        if parse_fragment(&dgram).is_none() {
            return Ok((dgram, src));
        }
        if let Some(pkt) =
            reassembler.absorb_tiered(src, ReassemblyTier::Unauthenticated, &dgram, Instant::now())
        {
            return Ok((pkt, src));
        }
    }
}

struct HostHandshakeOut {
    established: EstablishedSession,
    peer_addr: SocketAddr,
    host_key_id: [u8; 32],
    datagrams_sent: usize,
}

fn host_complete_pq_handshake(
    sock: &MeshUdpSocket,
    deadline: Instant,
) -> Result<HostHandshakeOut, String> {
    let host_kp = AgilePeerKeypair::from_seed(&LIVE_HOST_SEED);
    let host_key_id = host_kp.identity().key_id;
    let mut budget = AntiAmplificationGuard::new();
    let mut reasm = Reassembler::new();

    let (rx_hello1, peer_addr) = recv_xqf2_with_deadline(sock, &mut reasm, deadline)?;
    let peer_ep = peer_addr.to_string().into_bytes();

    let ResponderHelloStep::SendRetry(retry_wire) = responder_process_client_hello(
        &host_kp,
        &LIVE_COOKIE_KEY,
        &peer_ep,
        (20, 1),
        (&[0xD1; 32], &[0xE2; 32]),
        &mut budget,
        &rx_hello1,
    )
    .map_err(|e| e.to_string())?
    else {
        return Err("expected ServerRetry on initial ClientHello".to_string());
    };
    let d1 = sock
        .send_xqf2_packet(peer_addr, 2, LIVE_FRAG_COOKIES, &retry_wire)
        .map_err(|e| e.to_string())?;

    let (rx_hello2, _) = recv_xqf2_with_deadline(sock, &mut reasm, deadline)?;
    let ResponderHelloStep::SendResponse {
        wire: resp_wire,
        pending,
    } = responder_process_client_hello(
        &host_kp,
        &LIVE_COOKIE_KEY,
        &peer_ep,
        (20, 1),
        (&[0xD1; 32], &[0xE2; 32]),
        &mut budget,
        &rx_hello2,
    )
    .map_err(|e| e.to_string())?
    else {
        return Err("expected ServerResponse after valid RetryCookie".to_string());
    };
    let d2 = sock
        .send_xqf2_packet(peer_addr, 4, LIVE_FRAG_COOKIES, &resp_wire)
        .map_err(|e| e.to_string())?;

    let (rx_auth, _) = recv_xqf2_with_deadline(sock, &mut reasm, deadline)?;
    let established = pending
        .finalize_client_auth(&rx_auth)
        .map_err(|e| e.to_string())?;
    Ok(HostHandshakeOut {
        established,
        peer_addr,
        host_key_id,
        datagrams_sent: d1.saturating_add(d2),
    })
}

fn sender_obtain_retry_cookie(
    sock: &MeshUdpSocket,
    host_addr: SocketAddr,
    initiator: &InitiatorHandshake,
    reasm: &mut Reassembler,
    deadline: Instant,
) -> Result<(RetryCookie, usize), String> {
    let hello1 = initiator.build_client_hello(None, 0);
    let mut msg_id = 1u64;
    let mut sent = 0usize;
    loop {
        sent = sent.saturating_add(
            sock.send_xqf2_packet(host_addr, msg_id, LIVE_FRAG_COOKIES, &hello1)
                .map_err(|e| e.to_string())?,
        );
        msg_id = msg_id.saturating_add(10);
        let attempt_deadline = (Instant::now() + Duration::from_millis(800)).min(deadline);
        match recv_xqf2_with_deadline(sock, reasm, attempt_deadline) {
            Ok((rx_retry, _)) => {
                let HandshakePacketV4::ServerRetry { cookie, .. } =
                    HandshakePacketV4::decode(&rx_retry).map_err(|e| e.to_string())?
                else {
                    return Err("expected decoded ServerRetry from collab host".to_string());
                };
                return Ok((cookie, sent));
            }
            Err(_) if Instant::now() < deadline => continue,
            Err(err) => return Err(err),
        }
    }
}

struct SenderHandshakeOut {
    established: EstablishedSession,
    sender_key_id: [u8; 32],
    datagrams_sent: usize,
}

fn sender_complete_pq_handshake(
    sock: &MeshUdpSocket,
    host_addr: SocketAddr,
    deadline: Instant,
) -> Result<SenderHandshakeOut, String> {
    let sender_kp = AgilePeerKeypair::from_seed(&LIVE_SENDER_SEED);
    let sender_key_id = sender_kp.identity().key_id;
    let initiator = InitiatorHandshake::new(sender_kp, [0x73; 32]);
    let mut reasm = Reassembler::new();

    let (cookie, d1) =
        sender_obtain_retry_cookie(sock, host_addr, &initiator, &mut reasm, deadline)?;
    let hello2 = initiator.build_client_hello(Some(cookie), 0);
    let d2 = sock
        .send_xqf2_packet(host_addr, 3, LIVE_FRAG_COOKIES, &hello2)
        .map_err(|e| e.to_string())?;

    let (rx_resp, _) = recv_xqf2_with_deadline(sock, &mut reasm, deadline)?;
    let (auth_wire, established) = initiator
        .handle_server_response(&rx_resp, &[0x66; 32])
        .map_err(|e| e.to_string())?;
    let d3 = sock
        .send_xqf2_packet(host_addr, 5, LIVE_FRAG_COOKIES, &auth_wire)
        .map_err(|e| e.to_string())?;

    Ok(SenderHandshakeOut {
        established,
        sender_key_id,
        datagrams_sent: d1.saturating_add(d2).saturating_add(d3),
    })
}

fn validate_safe_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains("..")
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains('\0')
        || filename.chars().any(char::is_control)
    {
        return Err(format!("rejected unsafe transfer filename '{filename}'"));
    }
    Ok(())
}

fn atomic_write_bytes(dest: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating directory '{}': {e}", parent.display()))?;
    }
    let pid = std::process::id();
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("collab");
    let tmp_path = dest.with_file_name(format!(".{base}.{pid}.{seq}.tmp"));
    fs::write(&tmp_path, data)
        .map_err(|e| format!("failed writing temp file '{}': {e}", tmp_path.display()))?;

    if fs::rename(&tmp_path, dest).is_ok() {
        return Ok(());
    }
    for delay_ms in [2_u64, 5, 10, 20] {
        thread::sleep(Duration::from_millis(delay_ms));
        if fs::rename(&tmp_path, dest).is_ok() {
            return Ok(());
        }
    }
    let _ = fs::remove_file(dest);
    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed committing '{}': {err}", dest.display()));
    }
    Ok(())
}

fn write_verified_file_confined(
    out_dir: &Path,
    completed: &CompletedFile,
) -> Result<WrittenCollabFile, String> {
    validate_safe_filename(&completed.filename)?;
    let actual_root = blake3_hash(&completed.bytes);
    if !ct_eq(&actual_root, &completed.root_blake3) {
        return Err(format!(
            "BLAKE3 root mismatch while writing '{}'",
            completed.filename
        ));
    }
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed creating --out-dir '{}': {e}", out_dir.display()))?;
    let dest = canonicalize_confined(out_dir, Path::new(&completed.filename)).map_err(|e| {
        format!(
            "transfer path '{}' rejected outside --out-dir: {e}",
            completed.filename
        )
    })?;
    atomic_write_bytes(&dest, &completed.bytes)?;
    Ok(WrittenCollabFile {
        filename: completed.filename.clone(),
        bytes: completed.bytes.len(),
        blake3: hex_encode(&completed.root_blake3),
        path: dest.to_string_lossy().replace('\\', "/"),
    })
}

pub(crate) fn run_collab_host(
    bind_addr: SocketAddr,
    out_dir: &Path,
    max_events: Option<usize>,
) -> Result<CollabHostReport, String> {
    let sock = MeshUdpSocket::bind_dual_stack(bind_addr).map_err(|e| e.to_string())?;
    run_collab_host_on_socket(sock, out_dir, max_events)
}

pub(crate) fn run_collab_host_on_socket(
    sock: MeshUdpSocket,
    out_dir: &Path,
    max_events: Option<usize>,
) -> Result<CollabHostReport, String> {
    let bind_addr = sock.local_addr().map_err(|e| e.to_string())?.to_string();
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed creating --out-dir '{}': {e}", out_dir.display()))?;

    let hs = host_complete_pq_handshake(&sock, Instant::now() + HANDSHAKE_TIMEOUT)?;
    let transcript = hs.established.transcript_hash;
    let host_sess = hs.established.into_live_session(Instant::now());
    let (h2s, s2h) = derive_xqf3_directional_keys(&transcript, host_sess.session_id());
    let mut ch = Xqf3CollabChannel::new(
        sock,
        hs.peer_addr,
        host_sess,
        h2s,
        s2h,
        100,
        hs.datagrams_sent,
    );

    let transfer_secret = blake3_keyed(&LIVE_TRANSFER_MASTER, &transcript);
    let mut host = CollabHostController::new(transfer_secret, FocusEpoch::new(1));
    send_initial_capability_grant(&mut host, &mut ch, hs.host_key_id)?;

    let event_limit = max_events.unwrap_or(DEFAULT_MAX_EVENTS);
    let (chat_messages_received, files_written) =
        run_host_event_loop(&mut host, &mut ch, hs.host_key_id, out_dir, event_limit)?;

    Ok(CollabHostReport {
        ok: true,
        mode: "host",
        bind_addr,
        peer_addr: hs.peer_addr.to_string(),
        out_dir: out_dir.to_string_lossy().replace('\\', "/"),
        chat_messages_received,
        files_written,
        datagrams_sent: ch.datagrams_sent,
    })
}

fn send_initial_capability_grant(
    host: &mut CollabHostController,
    ch: &mut Xqf3CollabChannel,
    host_key_id: [u8; 32],
) -> Result<(), String> {
    let transfer_id = host.alloc_transfer_id();
    let cap = host
        .mint_file_transfer_cap(MAX_LIVE_FILE_BYTES)
        .map_err(|e| e.to_string())?;
    let grant_body = encode_cap_grant(transfer_id, &cap);
    let grant_frame = host
        .build_chat_reply(host_key_id, now_unix_ms(), CAP_GRANT_CHANNEL, &grant_body)
        .map_err(|e| e.to_string())?;
    ch.send_collab(&grant_frame)
}

fn send_host_done_ack(
    host: &mut CollabHostController,
    ch: &mut Xqf3CollabChannel,
    host_key_id: [u8; 32],
) -> Result<(), String> {
    let done_frame = host
        .build_chat_reply(host_key_id, now_unix_ms(), CONTROL_DONE_ACK_CHANNEL, "ok")
        .map_err(|e| e.to_string())?;
    ch.send_collab(&done_frame)
}

fn run_host_event_loop(
    host: &mut CollabHostController,
    ch: &mut Xqf3CollabChannel,
    host_key_id: [u8; 32],
    out_dir: &Path,
    event_limit: usize,
) -> Result<(usize, Vec<WrittenCollabFile>), String> {
    let mut chat_received = 0usize;
    let mut files_written = Vec::new();
    let mut events_handled = 0usize;

    while events_handled < event_limit {
        let frame = ch.recv_collab(SESSION_IO_TIMEOUT)?;
        if matches!(&frame, CollabFrame::Chat(msg) if msg.channel == CONTROL_EOF_CHANNEL) {
            send_host_done_ack(host, ch, host_key_id)?;
            return Ok((chat_received, files_written));
        }

        let (event, reply) = host.handle_remote_frame(frame).map_err(|e| e.to_string())?;
        if let Some(reply_frame) = reply {
            ch.send_collab(&reply_frame)?;
        }

        match event {
            CollabEvent::ChatRecorded { .. } => {
                chat_received = chat_received.saturating_add(1);
                events_handled = events_handled.saturating_add(1);
            }
            CollabEvent::FileCompleted { transfer_id, .. } => {
                let completed = host
                    .take_completed_file(transfer_id)
                    .ok_or_else(|| format!("completed transfer {transfer_id} missing from host"))?;
                let written = write_verified_file_confined(out_dir, &completed)?;
                files_written.push(written);
                events_handled = events_handled.saturating_add(1);
            }
            CollabEvent::FileAccepted { .. }
            | CollabEvent::FileChunkAccepted { .. }
            | CollabEvent::FileAckReceived(_)
            | CollabEvent::RejectedByKillSwitch => {}
        }
    }

    send_host_done_ack(host, ch, host_key_id)?;
    Ok((chat_received, files_written))
}

struct PreparedSendFile {
    filename: String,
    bytes: Vec<u8>,
    blake3_hex: String,
}

fn load_send_file(path: &Path) -> Result<PreparedSendFile, String> {
    let raw_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid file name for '{}'", path.display()))?;
    validate_safe_filename(raw_name)?;
    let bytes = fs::read(path).map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if len_u64 > MAX_LIVE_FILE_BYTES {
        return Err(format!(
            "file '{}' ({} bytes) exceeds max live transfer size ({MAX_LIVE_FILE_BYTES} bytes)",
            path.display(),
            bytes.len()
        ));
    }
    let blake3_hex = hex_encode(&blake3_hash(&bytes));
    Ok(PreparedSendFile {
        filename: raw_name.to_string(),
        bytes,
        blake3_hex,
    })
}

fn sender_bind_addr_for(host_addr: SocketAddr) -> SocketAddr {
    match host_addr {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        }
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        }
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

pub(crate) fn run_collab_send(opts: &CollabSendOptions) -> Result<CollabSendReport, String> {
    if opts.message.is_none() && opts.file_path.is_none() {
        return Err(
            "collab send requires at least one of --message <text> or --file <path>".into(),
        );
    }
    let prepared_file = match opts.file_path.as_deref() {
        Some(path) => Some(load_send_file(path)?),
        None => None,
    };

    let sock = MeshUdpSocket::bind_dual_stack(sender_bind_addr_for(opts.host_addr))
        .map_err(|e| e.to_string())?;
    let local_addr = sock.local_addr().map_err(|e| e.to_string())?.to_string();

    let hs =
        sender_complete_pq_handshake(&sock, opts.host_addr, Instant::now() + HANDSHAKE_TIMEOUT)?;
    let transcript = hs.established.transcript_hash;
    let sender_sess = hs.established.into_live_session(Instant::now());
    let (h2s, s2h) = derive_xqf3_directional_keys(&transcript, sender_sess.session_id());
    let mut ch = Xqf3CollabChannel::new(
        sock,
        opts.host_addr,
        sender_sess,
        s2h,
        h2s,
        200,
        hs.datagrams_sent,
    );

    let (transfer_id, cap) = recv_initial_capability_grant(&mut ch)?;
    let mut sender = CollabSenderController::new(hs.sender_key_id);

    let chat_sent = if let Some(ref body) = opts.message {
        let chat_frame = sender
            .build_chat(now_unix_ms(), &opts.channel, body)
            .map_err(|e| e.to_string())?;
        ch.send_collab(&chat_frame)?;
        true
    } else {
        false
    };

    let (file_sent, filename, file_bytes, file_blake3, chunks_sent, verified_root) =
        if let Some(file) = prepared_file {
            let (chunks, verified) =
                transmit_file_with_acks(&mut sender, &mut ch, transfer_id, &file, cap)?;
            (
                true,
                Some(file.filename),
                file.bytes.len(),
                file.blake3_hex,
                chunks,
                verified,
            )
        } else {
            (false, None, 0, String::new(), 0, false)
        };

    finish_sender_session(&mut sender, &mut ch)?;

    Ok(CollabSendReport {
        ok: (!file_sent || verified_root) && (chat_sent || file_sent),
        mode: "send",
        host_addr: opts.host_addr.to_string(),
        local_addr,
        channel: opts.channel.clone(),
        chat_sent,
        file_sent,
        filename,
        file_bytes,
        file_blake3,
        chunks_sent,
        verified_root,
        datagrams_sent: ch.datagrams_sent,
    })
}

fn recv_initial_capability_grant(
    ch: &mut Xqf3CollabChannel,
) -> Result<(u64, TransferCapability), String> {
    let frame = ch.recv_collab(SESSION_IO_TIMEOUT)?;
    match frame {
        CollabFrame::Chat(msg) if msg.channel == CAP_GRANT_CHANNEL => decode_cap_grant(&msg.body),
        other => Err(format!(
            "expected initial capability grant frame from host, got {other:?}"
        )),
    }
}

fn transmit_file_with_acks(
    sender: &mut CollabSenderController,
    ch: &mut Xqf3CollabChannel,
    transfer_id: u64,
    file: &PreparedSendFile,
    cap: TransferCapability,
) -> Result<(usize, bool), String> {
    let frames = sender
        .build_file_transfer_frames(
            transfer_id,
            &file.filename,
            &file.bytes,
            LIVE_CHUNK_SIZE,
            cap,
        )
        .map_err(|e| e.to_string())?;
    let chunk_count = frames.len().saturating_sub(1);

    for frame in frames {
        ch.send_collab(&frame)?;
        let ack_frame = ch.recv_collab(SESSION_IO_TIMEOUT)?;
        let CollabFrame::FileAck(ack) = ack_frame else {
            return Err(format!("expected FileAck from host, got {ack_frame:?}"));
        };
        if ack.transfer_id != transfer_id {
            return Err(format!(
                "FileAck transfer_id mismatch: expected {transfer_id}, got {}",
                ack.transfer_id
            ));
        }
        let _ = sender.record_ack(&ack);
    }

    let verified = sender.is_transfer_verified(transfer_id);
    if !verified {
        return Err("host did not confirm verified_root == true for file transfer".to_string());
    }
    Ok((chunk_count, verified))
}

fn finish_sender_session(
    sender: &mut CollabSenderController,
    ch: &mut Xqf3CollabChannel,
) -> Result<(), String> {
    let eof_frame = sender
        .build_chat(now_unix_ms(), CONTROL_EOF_CHANNEL, "eof")
        .map_err(|e| e.to_string())?;
    ch.send_collab(&eof_frame)?;
    let ack = ch.recv_collab(SESSION_IO_TIMEOUT)?;
    match ack {
        CollabFrame::Chat(msg) if msg.channel == CONTROL_DONE_ACK_CHANNEL => Ok(()),
        other => Err(format!("expected host completion ack, got {other:?}")),
    }
}

pub(crate) fn collab_host_report_to_json(report: &CollabHostReport) -> JsonValue {
    let files_json: Vec<JsonValue> = report
        .files_written
        .iter()
        .map(|f| {
            j_obj([
                ("filename", JsonValue::Str(f.filename.clone())),
                ("bytes", j_usize(f.bytes)),
                ("blake3", JsonValue::Str(f.blake3.clone())),
                ("path", JsonValue::Str(f.path.clone())),
            ])
        })
        .collect();
    j_obj([
        ("ok", JsonValue::Bool(report.ok)),
        ("mode", JsonValue::Str(report.mode.to_string())),
        ("bind_addr", JsonValue::Str(report.bind_addr.clone())),
        ("peer_addr", JsonValue::Str(report.peer_addr.clone())),
        ("out_dir", JsonValue::Str(report.out_dir.clone())),
        (
            "chat_messages_received",
            j_usize(report.chat_messages_received),
        ),
        ("files_written", JsonValue::Array(files_json)),
        ("datagrams_sent", j_usize(report.datagrams_sent)),
    ])
}

pub(crate) fn collab_send_report_to_json(report: &CollabSendReport) -> JsonValue {
    let filename_val = match &report.filename {
        Some(name) => JsonValue::Str(name.clone()),
        None => JsonValue::Null,
    };
    j_obj([
        ("ok", JsonValue::Bool(report.ok)),
        ("mode", JsonValue::Str(report.mode.to_string())),
        ("host_addr", JsonValue::Str(report.host_addr.clone())),
        ("local_addr", JsonValue::Str(report.local_addr.clone())),
        ("channel", JsonValue::Str(report.channel.clone())),
        ("chat_sent", JsonValue::Bool(report.chat_sent)),
        ("file_sent", JsonValue::Bool(report.file_sent)),
        ("filename", filename_val),
        ("file_bytes", j_usize(report.file_bytes)),
        ("file_blake3", JsonValue::Str(report.file_blake3.clone())),
        ("chunks_sent", j_usize(report.chunks_sent)),
        ("verified_root", JsonValue::Bool(report.verified_root)),
        ("datagrams_sent", j_usize(report.datagrams_sent)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_collab_dir(tag: &str) -> Result<PathBuf, String> {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "interlinked-cli-collab-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[test]
    fn live_collab_host_and_send_transfer_chat_and_multichunk_file_bit_identically()
    -> Result<(), String> {
        let dir = temp_collab_dir("two-endpoint")?;
        let out_dir = dir.join("received");
        let src_file = dir.join("artifact_v4.bin");

        // Multi-chunk deterministic binary payload (10 KiB -> 3 chunks at 4 KiB/chunk).
        let payload: Vec<u8> = (0..10_240u32)
            .map(|i| ((i.wrapping_mul(53).wrapping_add(17)) & 0xFF) as u8)
            .collect();
        let expected_hash = hex_encode(&blake3_hash(&payload));
        fs::write(&src_file, &payload).map_err(|e| e.to_string())?;

        let host_sock = MeshUdpSocket::bind_dual_stack(SocketAddr::from(([127, 0, 0, 1], 0)))
            .map_err(|e| e.to_string())?;
        let host_addr = host_sock.local_addr().map_err(|e| e.to_string())?;

        let out_dir_host = out_dir.clone();
        let host_handle =
            thread::spawn(move || run_collab_host_on_socket(host_sock, &out_dir_host, Some(2)));

        let send_report = run_collab_send(&CollabSendOptions {
            host_addr,
            message: Some("hello pq".to_string()),
            file_path: Some(src_file),
            channel: "ops".to_string(),
        })?;
        let host_report = host_handle
            .join()
            .map_err(|_| "collab host thread panicked".to_string())??;

        assert!(send_report.ok);
        assert_eq!(send_report.mode, "send");
        assert!(send_report.chat_sent);
        assert!(send_report.file_sent);
        assert_eq!(send_report.file_bytes, payload.len());
        assert_eq!(send_report.file_blake3, expected_hash);
        assert_eq!(send_report.chunks_sent, 3);
        assert!(send_report.verified_root);

        assert!(host_report.ok);
        assert_eq!(host_report.mode, "host");
        assert_eq!(host_report.chat_messages_received, 1);
        assert_eq!(host_report.files_written.len(), 1);
        let written = &host_report.files_written[0];
        assert_eq!(written.filename, "artifact_v4.bin");
        assert_eq!(written.bytes, payload.len());
        assert_eq!(written.blake3, expected_hash);

        let disk_bytes = fs::read(out_dir.join("artifact_v4.bin")).map_err(|e| e.to_string())?;
        assert_eq!(disk_bytes, payload);

        let host_json = collab_host_report_to_json(&host_report);
        assert_eq!(
            host_json
                .get("chat_messages_received")
                .and_then(JsonValue::as_i64),
            Some(1)
        );
        let send_json = collab_send_report_to_json(&send_report);
        assert_eq!(
            send_json.get("verified_root").and_then(JsonValue::as_bool),
            Some(true)
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn write_verified_file_confined_rejects_traversal_and_hash_mismatch() -> Result<(), String> {
        let dir = temp_collab_dir("confine")?;
        let out_dir = dir.join("out");
        let bad_name = CompletedFile {
            transfer_id: 1,
            filename: "../escape.bin".to_string(),
            root_blake3: blake3_hash(b"data"),
            bytes: b"data".to_vec(),
        };
        assert!(write_verified_file_confined(&out_dir, &bad_name).is_err());

        let bad_hash = CompletedFile {
            transfer_id: 2,
            filename: "tampered.bin".to_string(),
            root_blake3: [0xFF; 32],
            bytes: b"data".to_vec(),
        };
        assert!(write_verified_file_confined(&out_dir, &bad_hash).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
