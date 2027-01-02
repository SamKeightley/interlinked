#![forbid(unsafe_code)]
//! `interlinked collab` — Live post-quantum P2P collaborative chat and capability-authorized,
//! BLAKE3-verified chunked file transfer over real dual-stack UDP (`XQF2` 4-flight PQ handshake
//! -> `XQF3` encrypted session): `loopback-demo`, `host`, and `send`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Instant;

use drongo_mesh::{
    FragReplayWindow, FragmentCookies, MeshUdpSocket, Reassembler, ReassemblyTier,
    derive_xqf3_directional_keys, parse_fragment, verify_authenticated_fragment,
};
use interlinked_core::json::JsonValue;
use interlinked_crypto::{AgilePeerKeypair, blake3_hash};
use interlinked_mesh_auth::{
    AntiAmplificationGuard, EstablishedSession, HandshakePacketV4, InitiatorHandshake,
    ResponderHelloStep, RetryCookie, Session, responder_process_client_hello,
};
use interlinked_model::FocusEpoch;
use interlinked_surface_proto::{
    CollabChatMessage, CollabEvent, CollabFrame, CollabSessionState, FileAck, FileOffer,
    HostKillSwitch, SurfaceProtoError, build_file_chunks, open_collab_frame, seal_collab_frame,
};

use super::collab_live::{
    CollabSendOptions, DEFAULT_COLLAB_CHANNEL, collab_host_report_to_json,
    collab_send_report_to_json, run_collab_host, run_collab_send,
};
use super::{fail_err, fail_usage, next_flag_val};

const COOKIE_KEY: [u8; 32] = [0xC9; 32];
const FRAG_COOKIES: FragmentCookies = FragmentCookies {
    echo: [0x31; 8],
    ret: [0x42; 8],
};
const DEMO_PAYLOAD_BYTES: usize = 6_000;
const DEMO_CHUNK_SIZE: usize = 1_024;
const DEMO_TRANSFER_ID: u64 = 77;
const DEMO_FILENAME: &str = "release_notes_v3.bin";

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum CollabSubcmd {
    LoopbackDemo,
    Host {
        bind: String,
        out_dir: String,
        max_events: Option<usize>,
    },
    Send {
        host: String,
        message: Option<String>,
        file: Option<String>,
        channel: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CollabCliArgs {
    subcmd: CollabSubcmd,
    as_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CollabLoopbackReport {
    pub(crate) ok: bool,
    pub(crate) mode: &'static str,
    pub(crate) chat_messages_exchanged: usize,
    pub(crate) file_transfer_verified: bool,
    pub(crate) file_bytes: usize,
    pub(crate) file_blake3: String,
    pub(crate) chunks_transferred: usize,
    pub(crate) tampered_chunk_rejected: bool,
    pub(crate) kill_switch_revoked: bool,
    pub(crate) post_revoke_rejected: bool,
    pub(crate) datagrams_sent: usize,
    pub(crate) host_addr: String,
    pub(crate) peer_addr: String,
}

pub(crate) fn cmd_collab(args: &[String]) -> i32 {
    let parsed = match parse_collab_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };

    match parsed.subcmd {
        CollabSubcmd::LoopbackDemo => execute_loopback_demo_cmd(parsed.as_json),
        CollabSubcmd::Host {
            bind,
            out_dir,
            max_events,
        } => execute_collab_host_cmd(&bind, &out_dir, max_events, parsed.as_json),
        CollabSubcmd::Send {
            host,
            message,
            file,
            channel,
        } => execute_collab_send_cmd(&host, message, file, channel, parsed.as_json),
    }
}

fn execute_loopback_demo_cmd(as_json: bool) -> i32 {
    match run_collab_loopback_demo() {
        Ok(report) => {
            if as_json {
                println!(
                    "{}",
                    collab_report_to_json(&report).to_pretty_string().trim_end()
                );
            } else {
                println!(
                    "collab loopback-demo: ok={} | chat={} | file_verified={} ({} bytes, {} chunks, blake3={}) | tamper_rejected={} | kill_switch={} | post_revoke_rejected={} | datagrams={}",
                    report.ok,
                    report.chat_messages_exchanged,
                    report.file_transfer_verified,
                    report.file_bytes,
                    report.chunks_transferred,
                    report.file_blake3,
                    report.tampered_chunk_rejected,
                    report.kill_switch_revoked,
                    report.post_revoke_rejected,
                    report.datagrams_sent
                );
            }
            if report.ok { 0 } else { 1 }
        }
        Err(msg) => fail_err(&msg),
    }
}

fn execute_collab_host_cmd(
    bind: &str,
    out_dir: &str,
    max_events: Option<usize>,
    as_json: bool,
) -> i32 {
    let bind_addr: SocketAddr = match bind.parse() {
        Ok(addr) => addr,
        Err(err) => return fail_usage(&format!("invalid --bind address '{bind}': {err}")),
    };
    match run_collab_host(bind_addr, &PathBuf::from(out_dir), max_events) {
        Ok(report) => {
            if as_json {
                println!(
                    "{}",
                    collab_host_report_to_json(&report)
                        .to_pretty_string()
                        .trim_end()
                );
            } else {
                println!(
                    "collab host: ok={} | bind={} peer={} | chat_received={} | files_written={} | out_dir={}",
                    report.ok,
                    report.bind_addr,
                    report.peer_addr,
                    report.chat_messages_received,
                    report.files_written.len(),
                    report.out_dir
                );
                for f in &report.files_written {
                    println!(
                        "  wrote {} ({} bytes, blake3={})",
                        f.filename, f.bytes, f.blake3
                    );
                }
            }
            if report.ok { 0 } else { 1 }
        }
        Err(msg) => fail_err(&msg),
    }
}

fn execute_collab_send_cmd(
    host: &str,
    message: Option<String>,
    file: Option<String>,
    channel: String,
    as_json: bool,
) -> i32 {
    let host_addr: SocketAddr = match host.parse() {
        Ok(addr) => addr,
        Err(err) => return fail_usage(&format!("invalid --host address '{host}': {err}")),
    };
    let opts = CollabSendOptions {
        host_addr,
        message,
        file_path: file.map(PathBuf::from),
        channel,
    };
    match run_collab_send(&opts) {
        Ok(report) => {
            if as_json {
                println!(
                    "{}",
                    collab_send_report_to_json(&report)
                        .to_pretty_string()
                        .trim_end()
                );
            } else {
                println!(
                    "collab send: ok={} | host={} | chat_sent={} | file_sent={} ({} bytes, verified_root={}, blake3={})",
                    report.ok,
                    report.host_addr,
                    report.chat_sent,
                    report.file_sent,
                    report.file_bytes,
                    report.verified_root,
                    report.file_blake3
                );
            }
            if report.ok { 0 } else { 1 }
        }
        Err(msg) => fail_err(&msg),
    }
}

fn parse_collab_args(args: &[String]) -> Result<CollabCliArgs, String> {
    let Some((subcmd, rest)) = args.split_first() else {
        return Err("collab requires subcommand: loopback-demo | host | send".to_string());
    };
    match subcmd.as_str() {
        "loopback-demo" => parse_loopback_demo_flags(rest),
        "host" => parse_collab_host_flags(rest),
        "send" => parse_collab_send_flags(rest),
        other => Err(format!(
            "unknown collab subcommand '{other}' (expected loopback-demo | host | send)"
        )),
    }
}

fn parse_loopback_demo_flags(rest: &[String]) -> Result<CollabCliArgs, String> {
    let mut as_json = false;
    for flag in rest {
        match flag.as_str() {
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for collab loopback-demo")),
        }
    }
    Ok(CollabCliArgs {
        subcmd: CollabSubcmd::LoopbackDemo,
        as_json,
    })
}

fn parse_collab_host_flags(rest: &[String]) -> Result<CollabCliArgs, String> {
    let mut bind: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut max_events: Option<usize> = None;
    let mut as_json = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--bind" => bind = Some(next_flag_val(rest, &mut i, "--bind")?.to_string()),
            "--out-dir" => {
                let raw = next_flag_val(rest, &mut i, "--out-dir")?.trim();
                if raw.is_empty() {
                    return Err("--out-dir requires a non-empty directory path".to_string());
                }
                out_dir = Some(raw.to_string());
            }
            "--max-events" => {
                let raw = next_flag_val(rest, &mut i, "--max-events")?;
                let parsed = raw
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| format!("invalid --max-events '{raw}' (expected >= 1)"))?;
                max_events = Some(parsed);
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for collab host")),
        }
        i += 1;
    }
    let bind = bind.ok_or_else(|| "collab host requires --bind <addr>".to_string())?;
    let out_dir = out_dir.ok_or_else(|| "collab host requires --out-dir <dir>".to_string())?;
    Ok(CollabCliArgs {
        subcmd: CollabSubcmd::Host {
            bind,
            out_dir,
            max_events,
        },
        as_json,
    })
}

fn parse_collab_send_flags(rest: &[String]) -> Result<CollabCliArgs, String> {
    let mut host: Option<String> = None;
    let mut message: Option<String> = None;
    let mut file: Option<String> = None;
    let mut channel = DEFAULT_COLLAB_CHANNEL.to_string();
    let mut as_json = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--host" => host = Some(next_flag_val(rest, &mut i, "--host")?.to_string()),
            "--message" => message = Some(next_flag_val(rest, &mut i, "--message")?.to_string()),
            "--file" => {
                let raw = next_flag_val(rest, &mut i, "--file")?.trim();
                if raw.is_empty() {
                    return Err("--file requires a non-empty file path".to_string());
                }
                file = Some(raw.to_string());
            }
            "--channel" => {
                let raw = next_flag_val(rest, &mut i, "--channel")?.trim();
                if raw.is_empty() {
                    return Err("--channel requires a non-empty channel name".to_string());
                }
                channel = raw.to_string();
            }
            "--json" => as_json = true,
            other => return Err(format!("unknown option '{other}' for collab send")),
        }
        i += 1;
    }
    let host = host.ok_or_else(|| "collab send requires --host <addr>".to_string())?;
    if message.is_none() && file.is_none() {
        return Err(
            "collab send requires at least one of --message <text> or --file <path>".into(),
        );
    }
    Ok(CollabCliArgs {
        subcmd: CollabSubcmd::Send {
            host,
            message,
            file,
            channel,
        },
        as_json,
    })
}

struct Xqf3Rx {
    reasm: Reassembler,
    replay: FragReplayWindow,
    frag_key: [u8; 32],
}

impl Xqf3Rx {
    fn new(frag_key: [u8; 32]) -> Self {
        Self {
            reasm: Reassembler::new(),
            replay: FragReplayWindow::new(),
            frag_key,
        }
    }

    fn recv_packet(&mut self, sock: &MeshUdpSocket, now: Instant) -> Result<Vec<u8>, String> {
        loop {
            let (dgram, src) = sock.recv_from().map_err(|e| e.to_string())?;
            let Some(parsed) = parse_fragment(&dgram) else {
                return Ok(dgram);
            };
            if !verify_authenticated_fragment(&dgram, &self.frag_key) {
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
                now,
            ) {
                self.replay.mark_completed(msg_id);
                return Ok(pkt);
            }
        }
    }
}

struct CollabLiveLink {
    host_sock: MeshUdpSocket,
    peer_sock: MeshUdpSocket,
    host_addr: SocketAddr,
    peer_addr: SocketAddr,
    host_sess: Session,
    peer_sess: Session,
    host_to_peer_key: [u8; 32],
    peer_to_host_key: [u8; 32],
    peer_rx: Xqf3Rx,
    host_rx: Xqf3Rx,
    host_key_id: [u8; 32],
    peer_key_id: [u8; 32],
    next_msg_id: u64,
    datagrams_sent: usize,
}

impl CollabLiveLink {
    fn establish(now: Instant) -> Result<Self, String> {
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let host_sock = MeshUdpSocket::bind_dual_stack(bind_addr).map_err(|e| e.to_string())?;
        let peer_sock = MeshUdpSocket::bind_dual_stack(bind_addr).map_err(|e| e.to_string())?;
        let host_addr = host_sock.local_addr().map_err(|e| e.to_string())?;
        let peer_addr = peer_sock.local_addr().map_err(|e| e.to_string())?;

        let hs = run_pq_xqf2_handshake(&host_sock, &peer_sock, (host_addr, peer_addr), now)?;
        let transcript = hs.host_est.transcript_hash;
        let host_sess = hs.host_est.into_live_session(now);
        let peer_sess = hs.peer_est.into_live_session(now);
        let (host_to_peer_key, peer_to_host_key) =
            derive_xqf3_directional_keys(&transcript, host_sess.session_id());

        Ok(Self {
            host_sock,
            peer_sock,
            host_addr,
            peer_addr,
            host_sess,
            peer_sess,
            host_to_peer_key,
            peer_to_host_key,
            peer_rx: Xqf3Rx::new(host_to_peer_key),
            host_rx: Xqf3Rx::new(peer_to_host_key),
            host_key_id: hs.host_key_id,
            peer_key_id: hs.peer_key_id,
            next_msg_id: 200,
            datagrams_sent: hs.datagrams_sent,
        })
    }

    fn alloc_msg_id(&mut self) -> u64 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        id
    }

    fn host_send_collab(&mut self, frame: &CollabFrame, now: Instant) -> Result<(), String> {
        let sealed =
            seal_collab_frame(frame, &mut self.host_sess, now).map_err(|e| e.to_string())?;
        let msg_id = self.alloc_msg_id();
        let sent = self
            .host_sock
            .send_xqf3_packet(self.peer_addr, msg_id, &self.host_to_peer_key, &sealed)
            .map_err(|e| e.to_string())?;
        self.datagrams_sent = self.datagrams_sent.saturating_add(sent);
        Ok(())
    }

    fn peer_recv_collab(&mut self, now: Instant) -> Result<CollabFrame, String> {
        let pkt = self.peer_rx.recv_packet(&self.peer_sock, now)?;
        open_collab_frame(&pkt, &mut self.peer_sess, now).map_err(|e| e.to_string())
    }

    fn peer_send_collab(&mut self, frame: &CollabFrame, now: Instant) -> Result<(), String> {
        let sealed =
            seal_collab_frame(frame, &mut self.peer_sess, now).map_err(|e| e.to_string())?;
        let msg_id = self.alloc_msg_id();
        let sent = self
            .peer_sock
            .send_xqf3_packet(self.host_addr, msg_id, &self.peer_to_host_key, &sealed)
            .map_err(|e| e.to_string())?;
        self.datagrams_sent = self.datagrams_sent.saturating_add(sent);
        Ok(())
    }

    fn host_recv_collab(&mut self, now: Instant) -> Result<CollabFrame, String> {
        let pkt = self.host_rx.recv_packet(&self.host_sock, now)?;
        open_collab_frame(&pkt, &mut self.host_sess, now).map_err(|e| e.to_string())
    }
}

fn recv_reassembled_xqf2(
    sock: &MeshUdpSocket,
    reassembler: &mut Reassembler,
    now: Instant,
) -> Result<Vec<u8>, String> {
    loop {
        let (dgram, src) = sock.recv_from().map_err(|e| e.to_string())?;
        if parse_fragment(&dgram).is_none() {
            return Ok(dgram);
        }
        if let Some(pkt) =
            reassembler.absorb_tiered(src, ReassemblyTier::Unauthenticated, &dgram, now)
        {
            return Ok(pkt);
        }
    }
}

fn handshake_flights_1_2(
    socks: (&MeshUdpSocket, &MeshUdpSocket),
    addrs: (SocketAddr, SocketAddr),
    initiator: &InitiatorHandshake,
    host_kp: &AgilePeerKeypair,
    state: (
        &mut AntiAmplificationGuard,
        &mut Reassembler,
        &mut Reassembler,
    ),
    now: Instant,
) -> Result<(RetryCookie, usize), String> {
    let (host_sock, peer_sock) = socks;
    let (host_addr, peer_addr) = addrs;
    let (budget, host_reasm, peer_reasm) = state;
    let peer_ep = peer_addr.to_string().into_bytes();

    let hello1 = initiator.build_client_hello(None, 0);
    let d1 = peer_sock
        .send_xqf2_packet(host_addr, 1, FRAG_COOKIES, &hello1)
        .map_err(|e| e.to_string())?;
    let rx_hello1 = recv_reassembled_xqf2(host_sock, host_reasm, now)?;

    let ResponderHelloStep::SendRetry(retry_wire) = responder_process_client_hello(
        host_kp,
        &COOKIE_KEY,
        &peer_ep,
        (20, 1),
        (&[0xD1; 32], &[0xE2; 32]),
        budget,
        &rx_hello1,
    )
    .map_err(|e| e.to_string())?
    else {
        return Err("expected ServerRetry on initial ClientHello".to_string());
    };
    let d2 = host_sock
        .send_xqf2_packet(peer_addr, 2, FRAG_COOKIES, &retry_wire)
        .map_err(|e| e.to_string())?;
    let rx_retry = recv_reassembled_xqf2(peer_sock, peer_reasm, now)?;
    let HandshakePacketV4::ServerRetry { cookie, .. } =
        HandshakePacketV4::decode(&rx_retry).map_err(|e| e.to_string())?
    else {
        return Err("expected decoded ServerRetry".to_string());
    };
    Ok((cookie, d1.saturating_add(d2)))
}

fn handshake_flights_3_4(
    socks: (&MeshUdpSocket, &MeshUdpSocket),
    addrs: (SocketAddr, SocketAddr),
    initiator: &InitiatorHandshake,
    host_kp: &AgilePeerKeypair,
    cookie: RetryCookie,
    state: (
        &mut AntiAmplificationGuard,
        &mut Reassembler,
        &mut Reassembler,
    ),
    now: Instant,
) -> Result<(EstablishedSession, EstablishedSession, usize), String> {
    let (host_sock, peer_sock) = socks;
    let (host_addr, peer_addr) = addrs;
    let (budget, host_reasm, peer_reasm) = state;
    let peer_ep = peer_addr.to_string().into_bytes();

    let hello2 = initiator.build_client_hello(Some(cookie), 0);
    let d3 = peer_sock
        .send_xqf2_packet(host_addr, 3, FRAG_COOKIES, &hello2)
        .map_err(|e| e.to_string())?;
    let rx_hello2 = recv_reassembled_xqf2(host_sock, host_reasm, now)?;

    let ResponderHelloStep::SendResponse {
        wire: resp_wire,
        pending,
    } = responder_process_client_hello(
        host_kp,
        &COOKIE_KEY,
        &peer_ep,
        (20, 1),
        (&[0xD1; 32], &[0xE2; 32]),
        budget,
        &rx_hello2,
    )
    .map_err(|e| e.to_string())?
    else {
        return Err("expected ServerResponse after valid RetryCookie".to_string());
    };
    let d4 = host_sock
        .send_xqf2_packet(peer_addr, 4, FRAG_COOKIES, &resp_wire)
        .map_err(|e| e.to_string())?;
    let rx_resp = recv_reassembled_xqf2(peer_sock, peer_reasm, now)?;

    let (auth_wire, peer_est) = initiator
        .handle_server_response(&rx_resp, &[0x66; 32])
        .map_err(|e| e.to_string())?;
    let d5 = peer_sock
        .send_xqf2_packet(host_addr, 5, FRAG_COOKIES, &auth_wire)
        .map_err(|e| e.to_string())?;
    let rx_auth = recv_reassembled_xqf2(host_sock, host_reasm, now)?;
    let host_est = pending
        .finalize_client_auth(&rx_auth)
        .map_err(|e| e.to_string())?;
    if host_est.transcript_hash != peer_est.transcript_hash {
        return Err("PQ handshake transcript hash mismatch".to_string());
    }
    Ok((host_est, peer_est, d3.saturating_add(d4).saturating_add(d5)))
}

struct PqHandshakeOutcome {
    host_est: EstablishedSession,
    peer_est: EstablishedSession,
    host_key_id: [u8; 32],
    peer_key_id: [u8; 32],
    datagrams_sent: usize,
}

fn run_pq_xqf2_handshake(
    host_sock: &MeshUdpSocket,
    peer_sock: &MeshUdpSocket,
    addrs: (SocketAddr, SocketAddr),
    now: Instant,
) -> Result<PqHandshakeOutcome, String> {
    let peer_kp = AgilePeerKeypair::from_seed(&[0x51; 32]);
    let peer_key_id = peer_kp.identity().key_id;
    let host_kp = AgilePeerKeypair::from_seed(&[0x62; 32]);
    let host_key_id = host_kp.identity().key_id;
    let initiator = InitiatorHandshake::new(peer_kp, [0x73; 32]);
    let mut budget = AntiAmplificationGuard::new();
    let mut host_reasm = Reassembler::new();
    let mut peer_reasm = Reassembler::new();

    let (cookie, d12) = handshake_flights_1_2(
        (host_sock, peer_sock),
        addrs,
        &initiator,
        &host_kp,
        (&mut budget, &mut host_reasm, &mut peer_reasm),
        now,
    )?;
    let (host_est, peer_est, d34) = handshake_flights_3_4(
        (host_sock, peer_sock),
        addrs,
        &initiator,
        &host_kp,
        cookie,
        (&mut budget, &mut host_reasm, &mut peer_reasm),
        now,
    )?;
    Ok(PqHandshakeOutcome {
        host_est,
        peer_est,
        host_key_id,
        peer_key_id,
        datagrams_sent: d12.saturating_add(d34),
    })
}

fn run_bidirectional_chat(
    link: &mut CollabLiveLink,
    host_state: &mut CollabSessionState,
    peer_state: &mut CollabSessionState,
    focus_epoch: FocusEpoch,
    kill_switch: &HostKillSwitch,
    now: Instant,
) -> Result<usize, String> {
    let peer_msg = CollabChatMessage {
        seq: 1,
        sender_key_id: link.peer_key_id,
        timestamp_ms: 1_710_000_000_001,
        channel: "pair-review".to_string(),
        body: "Uploading architecture notes over PQ UDP".to_string(),
    };
    link.peer_send_collab(&CollabFrame::Chat(peer_msg.clone()), now)?;
    let rx_on_host = link.host_recv_collab(now)?;
    let ev1 = host_state
        .ingest_remote_frame(rx_on_host, focus_epoch, kill_switch)
        .map_err(|e| e.to_string())?;
    if !matches!(ev1, CollabEvent::ChatRecorded { seq: 1, .. })
        || host_state.chat_history().back() != Some(&peer_msg)
    {
        return Err("peer chat message was not recorded on host".to_string());
    }

    let host_reply = CollabChatMessage {
        seq: 2,
        sender_key_id: link.host_key_id,
        timestamp_ms: 1_710_000_000_050,
        channel: "pair-review".to_string(),
        body: "Capability minted; ready for 6 KiB BLAKE3 transfer".to_string(),
    };
    link.host_send_collab(&CollabFrame::Chat(host_reply.clone()), now)?;
    let rx_on_peer = link.peer_recv_collab(now)?;
    let peer_ks = HostKillSwitch::new();
    let ev2 = peer_state
        .ingest_remote_frame(rx_on_peer, focus_epoch, &peer_ks)
        .map_err(|e| e.to_string())?;
    if !matches!(ev2, CollabEvent::ChatRecorded { seq: 2, .. })
        || peer_state.chat_history().back() != Some(&host_reply)
    {
        return Err("host chat reply was not recorded on peer".to_string());
    }
    Ok(2)
}

struct FileTransferProof {
    file_transfer_verified: bool,
    file_bytes: usize,
    file_blake3: String,
    chunks_transferred: usize,
    tampered_chunk_rejected: bool,
}

fn run_chunked_file_transfer(
    link: &mut CollabLiveLink,
    host_state: &mut CollabSessionState,
    peer_state: &mut CollabSessionState,
    focus_epoch: FocusEpoch,
    kill_switch: &HostKillSwitch,
    now: Instant,
) -> Result<FileTransferProof, String> {
    let payload: Vec<u8> = (0..DEMO_PAYLOAD_BYTES as u32)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
        .collect();
    let root_blake3 = blake3_hash(&payload);
    let chunks = build_file_chunks(DEMO_TRANSFER_ID, &payload, DEMO_CHUNK_SIZE)
        .map_err(|e| e.to_string())?;
    let chunk_count = chunks.len();

    let cap = host_state.mint_transfer_cap(focus_epoch, 8_192);
    let offer = FileOffer {
        transfer_id: DEMO_TRANSFER_ID,
        filename: DEMO_FILENAME.to_string(),
        total_bytes: payload.len() as u64,
        chunk_size: DEMO_CHUNK_SIZE as u32,
        root_blake3,
        cap,
    };

    link.peer_send_collab(&CollabFrame::FileOffer(offer), now)?;
    let rx_offer = link.host_recv_collab(now)?;
    let offer_ev = host_state
        .ingest_remote_frame(rx_offer, focus_epoch, kill_switch)
        .map_err(|e| e.to_string())?;
    if !matches!(
        offer_ev,
        CollabEvent::FileAccepted {
            transfer_id: DEMO_TRANSFER_ID,
            ..
        }
    ) {
        return Err("host did not accept authorized file offer".to_string());
    }

    let mut tampered_chunk = chunks
        .get(2)
        .cloned()
        .ok_or_else(|| "expected >= 3 chunks for tamper check".to_string())?;
    if let Some(byte) = tampered_chunk.data.get_mut(17) {
        *byte ^= 0xA5;
    }
    link.peer_send_collab(&CollabFrame::FileChunk(tampered_chunk), now)?;
    let rx_tampered = link.host_recv_collab(now)?;
    let tampered_chunk_rejected = matches!(
        host_state.ingest_remote_frame(rx_tampered, focus_epoch, kill_switch),
        Err(SurfaceProtoError::ChunkHashMismatch {
            transfer_id: DEMO_TRANSFER_ID,
            chunk_index: 2,
        })
    );

    let peer_ks = HostKillSwitch::new();
    for chunk in chunks {
        let ack = stream_single_chunk(
            link,
            host_state,
            chunk,
            focus_epoch,
            kill_switch,
            root_blake3,
            now,
        )?;
        link.host_send_collab(&CollabFrame::FileAck(ack), now)?;
        let rx_ack = link.peer_recv_collab(now)?;
        let ack_ev = peer_state
            .ingest_remote_frame(rx_ack, focus_epoch, &peer_ks)
            .map_err(|e| e.to_string())?;
        if ack_ev != CollabEvent::FileAckReceived(ack) {
            return Err("peer did not receive expected FileAck".to_string());
        }
    }

    let file_transfer_verified = host_state
        .completed_file(DEMO_TRANSFER_ID)
        .is_some_and(|c| {
            c.filename == DEMO_FILENAME && c.root_blake3 == root_blake3 && c.bytes == payload
        })
        && host_state.incoming_transfers().is_empty();

    Ok(FileTransferProof {
        file_transfer_verified,
        file_bytes: payload.len(),
        file_blake3: hex_encode(&root_blake3),
        chunks_transferred: chunk_count,
        tampered_chunk_rejected,
    })
}

fn stream_single_chunk(
    link: &mut CollabLiveLink,
    host_state: &mut CollabSessionState,
    chunk: interlinked_surface_proto::FileChunk,
    focus_epoch: FocusEpoch,
    kill_switch: &HostKillSwitch,
    expected_root: [u8; 32],
    now: Instant,
) -> Result<FileAck, String> {
    let total_chunks = chunk.total_chunks;
    link.peer_send_collab(&CollabFrame::FileChunk(chunk), now)?;
    let rx_chunk = link.host_recv_collab(now)?;
    let event = host_state
        .ingest_remote_frame(rx_chunk, focus_epoch, kill_switch)
        .map_err(|e| e.to_string())?;
    match event {
        CollabEvent::FileChunkAccepted {
            transfer_id,
            next_chunk_index,
        } => Ok(FileAck {
            transfer_id,
            next_chunk_index,
            verified_root: false,
        }),
        CollabEvent::FileCompleted {
            transfer_id,
            root_blake3,
            ..
        } => {
            if root_blake3 != expected_root {
                return Err("completed file root BLAKE3 mismatch".to_string());
            }
            Ok(FileAck {
                transfer_id,
                next_chunk_index: total_chunks,
                verified_root: true,
            })
        }
        other => Err(format!("unexpected file chunk event: {other:?}")),
    }
}

fn run_kill_switch_cutoff(
    link: &mut CollabLiveLink,
    host_state: &mut CollabSessionState,
    focus_epoch: FocusEpoch,
    kill_switch: &mut HostKillSwitch,
    now: Instant,
) -> Result<(bool, bool), String> {
    let cap_post = host_state.mint_transfer_cap(focus_epoch, 2_048);
    let chat_before = host_state.chat_history().len();
    let revoked_epoch = kill_switch.trigger_esc_kill_switch();
    let kill_switch_revoked = revoked_epoch >= 1 && kill_switch.is_revoked();

    let post_chat = CollabFrame::Chat(CollabChatMessage {
        seq: 99,
        sender_key_id: link.peer_key_id,
        timestamp_ms: 1_710_000_009_999,
        channel: "pair-review".to_string(),
        body: "blocked after Esc kill-switch".to_string(),
    });
    link.peer_send_collab(&post_chat, now)?;
    let rx_post_chat = link.host_recv_collab(now)?;
    let chat_rejected = host_state
        .ingest_remote_frame(rx_post_chat, focus_epoch, kill_switch)
        .map_err(|e| e.to_string())?
        == CollabEvent::RejectedByKillSwitch
        && host_state.chat_history().len() == chat_before;

    let post_offer = CollabFrame::FileOffer(FileOffer {
        transfer_id: 88,
        filename: "blocked_after_esc.bin".to_string(),
        total_bytes: 64,
        chunk_size: 64,
        root_blake3: blake3_hash(&[0xBB; 64]),
        cap: cap_post,
    });
    link.peer_send_collab(&post_offer, now)?;
    let rx_post_offer = link.host_recv_collab(now)?;
    let offer_rejected = host_state
        .ingest_remote_frame(rx_post_offer, focus_epoch, kill_switch)
        .map_err(|e| e.to_string())?
        == CollabEvent::RejectedByKillSwitch
        && host_state.incoming_transfers().is_empty();

    Ok((kill_switch_revoked, chat_rejected && offer_rejected))
}

pub(crate) fn run_collab_loopback_demo() -> Result<CollabLoopbackReport, String> {
    let now = Instant::now();
    let mut link = CollabLiveLink::establish(now)?;
    let focus_epoch = FocusEpoch::new(7);
    let mut kill_switch = HostKillSwitch::new();
    let mut host_state = CollabSessionState::new([0x9A; 32]);
    let mut peer_state = CollabSessionState::new([0x8B; 32]);

    let chat_messages_exchanged = run_bidirectional_chat(
        &mut link,
        &mut host_state,
        &mut peer_state,
        focus_epoch,
        &kill_switch,
        now,
    )?;
    let file_proof = run_chunked_file_transfer(
        &mut link,
        &mut host_state,
        &mut peer_state,
        focus_epoch,
        &kill_switch,
        now,
    )?;
    let (kill_switch_revoked, post_revoke_rejected) = run_kill_switch_cutoff(
        &mut link,
        &mut host_state,
        focus_epoch,
        &mut kill_switch,
        now,
    )?;

    let ok = chat_messages_exchanged == 2
        && file_proof.file_transfer_verified
        && file_proof.tampered_chunk_rejected
        && kill_switch_revoked
        && post_revoke_rejected;

    Ok(CollabLoopbackReport {
        ok,
        mode: "loopback-demo",
        chat_messages_exchanged,
        file_transfer_verified: file_proof.file_transfer_verified,
        file_bytes: file_proof.file_bytes,
        file_blake3: file_proof.file_blake3,
        chunks_transferred: file_proof.chunks_transferred,
        tampered_chunk_rejected: file_proof.tampered_chunk_rejected,
        kill_switch_revoked,
        post_revoke_rejected,
        datagrams_sent: link.datagrams_sent,
        host_addr: link.host_addr.to_string(),
        peer_addr: link.peer_addr.to_string(),
    })
}

pub(crate) fn collab_report_to_json(report: &CollabLoopbackReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(report.ok)),
        ("mode", JsonValue::Str(report.mode.to_string())),
        (
            "chat_messages_exchanged",
            j_usize(report.chat_messages_exchanged),
        ),
        (
            "file_transfer_verified",
            JsonValue::Bool(report.file_transfer_verified),
        ),
        ("file_bytes", j_usize(report.file_bytes)),
        ("file_blake3", JsonValue::Str(report.file_blake3.clone())),
        ("chunks_transferred", j_usize(report.chunks_transferred)),
        (
            "tampered_chunk_rejected",
            JsonValue::Bool(report.tampered_chunk_rejected),
        ),
        (
            "kill_switch_revoked",
            JsonValue::Bool(report.kill_switch_revoked),
        ),
        (
            "post_revoke_rejected",
            JsonValue::Bool(report.post_revoke_rejected),
        ),
        ("datagrams_sent", j_usize(report.datagrams_sent)),
        ("host_addr", JsonValue::Str(report.host_addr.clone())),
        ("peer_addr", JsonValue::Str(report.peer_addr.clone())),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn collab_loopback_demo_verifies_chat_file_transfer_tamper_and_kill_switch()
    -> Result<(), String> {
        let report = run_collab_loopback_demo()?;
        assert!(report.ok);
        assert_eq!(report.mode, "loopback-demo");
        assert_eq!(report.chat_messages_exchanged, 2);
        assert!(report.file_transfer_verified);
        assert_eq!(report.file_bytes, DEMO_PAYLOAD_BYTES);
        assert_eq!(report.file_blake3.len(), 64);
        assert!(report.tampered_chunk_rejected);
        assert!(report.kill_switch_revoked);
        assert!(report.post_revoke_rejected);

        let json = collab_report_to_json(&report);
        for key in [
            "ok",
            "file_transfer_verified",
            "tampered_chunk_rejected",
            "kill_switch_revoked",
            "post_revoke_rejected",
        ] {
            assert_eq!(
                json.get(key).and_then(JsonValue::as_bool),
                Some(true),
                "expected {key} == true"
            );
        }
        assert_eq!(
            json.get("mode").and_then(JsonValue::as_str),
            Some("loopback-demo")
        );
        assert_eq!(
            json.get("chat_messages_exchanged")
                .and_then(JsonValue::as_i64),
            Some(2)
        );
        assert_eq!(
            json.get("file_bytes").and_then(JsonValue::as_i64),
            Some(i64::try_from(DEMO_PAYLOAD_BYTES).unwrap_or(0))
        );

        assert_eq!(cmd_collab(&s(&["loopback-demo", "--json"])), 0);
        assert_eq!(cmd_collab(&[]), 2);
        assert_eq!(cmd_collab(&s(&["unknown"])), 2);
        assert_eq!(cmd_collab(&s(&["loopback-demo", "--bogus"])), 2);
        Ok(())
    }

    #[test]
    fn parse_collab_host_and_send_args_validate_flags() -> Result<(), String> {
        assert_eq!(cmd_collab(&s(&["host"])), 2);
        assert_eq!(cmd_collab(&s(&["send", "--host", "127.0.0.1:9999"])), 2);

        let host_parsed = parse_collab_args(&s(&[
            "host",
            "--bind",
            "127.0.0.1:0",
            "--out-dir",
            "out",
            "--max-events",
            "3",
            "--json",
        ]))?;
        assert!(host_parsed.as_json);
        assert_eq!(
            host_parsed.subcmd,
            CollabSubcmd::Host {
                bind: "127.0.0.1:0".to_string(),
                out_dir: "out".to_string(),
                max_events: Some(3),
            }
        );

        let send_parsed = parse_collab_args(&s(&[
            "send",
            "--host",
            "127.0.0.1:4555",
            "--message",
            "hello pq",
            "--file",
            "demo.bin",
            "--channel",
            "review",
            "--json",
        ]))?;
        assert!(send_parsed.as_json);
        assert_eq!(
            send_parsed.subcmd,
            CollabSubcmd::Send {
                host: "127.0.0.1:4555".to_string(),
                message: Some("hello pq".to_string()),
                file: Some("demo.bin".to_string()),
                channel: "review".to_string(),
            }
        );
        Ok(())
    }
}
