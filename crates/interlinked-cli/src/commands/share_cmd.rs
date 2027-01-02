#![forbid(unsafe_code)]
//! Live URSDP dual-place sharing CLI (`interlinked share loopback-demo | host | join`)
//! over real dual-stack UDP, 4-flight post-quantum `HandshakePacketV4` (`XQF2`),
//! MAC-authenticated `XQF3` fragmentation/reassembly, `HostShareController` /
//! `GuestShareController`, bit-exact `PersistentCpuSurface` parity, `PolicyGate`
//! `ModelTwin` authorization, and hardware `Esc` `HostKillSwitch` revocation.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use drongo_mesh::{
    FragReplayWindow, FragmentCookies, MeshError, MeshUdpSocket, Reassembler, ReassemblyTier,
    derive_xqf3_directional_keys, parse_fragment, verify_authenticated_fragment,
};
use interlinked_core::json::JsonValue;
use interlinked_crypto::AgilePeerKeypair;
use interlinked_dispatch::{AgentGrantFlags, InputOrigin, Principal};
use interlinked_mesh_auth::{
    AntiAmplificationGuard, EstablishedSession, HandshakePacketV4, InitiatorHandshake,
    ResponderHelloStep, RetryCookie, Session, responder_process_client_hello,
};
use interlinked_model::FocusEpoch;
use interlinked_surface_proto::{
    GuestShareAction, GuestShareController, HostShareAction, HostShareController, URSDP_MAGIC,
    UrsdpFrame, open_ursdp_frame, seal_ursdp_frame,
};
use mia_ui::{
    FontAtlas, PersistentCpuSurface, SlugScene, Style, UiEngine, UiFrameOutput, golden_frame_fnv1a,
};

use super::{fail_err, fail_usage, next_flag_val};

const DEFAULT_MAX_FRAMES: usize = 4;
const DEFAULT_WAN_ALPN: &str = "interlinked-ursdp/1";
const RELAY_WAKEUP_MAGIC: &[u8] = b"IL_RELAY_WAKEUP_STOP";
const VIEWPORT_PX: [u32; 2] = [320, 200];
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_IO_TIMEOUT: Duration = Duration::from_secs(5);
const COOKIE_KEY: [u8; 32] = [0xD4; 32];
const TRANSFER_SECRET: [u8; 32] = [0x7E; 32];
const HOST_SEED: [u8; 32] = [0xB2; 32];
const GUEST_SEED: [u8; 32] = [0xA1; 32];
const FRAG_COOKIES: FragmentCookies = FragmentCookies {
    echo: [0x1A; 8],
    ret: [0x2B; 8],
};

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

fn format_hash(hash: u64) -> String {
    format!("0x{hash:016x}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShareSubcmd {
    LoopbackDemo {
        relay_hop: bool,
    },
    Host {
        bind: String,
        max_frames: usize,
    },
    Join {
        host: String,
        max_frames: usize,
    },
    WanTicket {
        node_id: String,
        relay_url: String,
        alpn: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ShareCliArgs {
    subcmd: ShareSubcmd,
    as_json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WanTicketReport {
    pub(crate) ok: bool,
    pub(crate) ticket: String,
    pub(crate) node_id: String,
    pub(crate) relay_url: String,
    pub(crate) alpn: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoopbackDemoReport {
    pub(crate) ok: bool,
    pub(crate) pixel_parity: bool,
    pub(crate) host_frame_hash: u64,
    pub(crate) guest_frame_hash: u64,
    pub(crate) model_twin_applied: bool,
    pub(crate) presence_updated: bool,
    pub(crate) kill_switch_revoked: bool,
    pub(crate) guest_disconnected: bool,
    pub(crate) post_revoke_rejected: bool,
    pub(crate) host_addr: String,
    pub(crate) guest_addr: String,
    pub(crate) datagrams_sent: usize,
    pub(crate) relay_hop: bool,
    pub(crate) relayed_datagrams: usize,
    pub(crate) unencrypted_ursdp_seen: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostSessionReport {
    pub(crate) ok: bool,
    pub(crate) bind_addr: String,
    pub(crate) peer_addr: String,
    pub(crate) frames_published: usize,
    pub(crate) last_host_frame_hash: u64,
    pub(crate) presence_updates: usize,
    pub(crate) model_twin_applied: bool,
    pub(crate) kill_switch_revoked: bool,
    pub(crate) datagrams_sent: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JoinSessionReport {
    pub(crate) ok: bool,
    pub(crate) host_addr: String,
    pub(crate) local_addr: String,
    pub(crate) frames_rendered: usize,
    pub(crate) last_guest_frame_hash: u64,
    pub(crate) presence_sent: bool,
    pub(crate) model_twin_sent: bool,
    pub(crate) guest_disconnected: bool,
}

pub(crate) fn cmd_share(args: &[String]) -> i32 {
    let parsed = match parse_share_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };

    match parsed.subcmd {
        ShareSubcmd::LoopbackDemo { relay_hop } => {
            execute_loopback_demo_cmd(relay_hop, parsed.as_json)
        }
        ShareSubcmd::Host { bind, max_frames } => {
            execute_host_cmd(&bind, max_frames, parsed.as_json)
        }
        ShareSubcmd::Join { host, max_frames } => {
            execute_join_cmd(&host, max_frames, parsed.as_json)
        }
        ShareSubcmd::WanTicket {
            node_id,
            relay_url,
            alpn,
        } => execute_wan_ticket_cmd(&node_id, &relay_url, &alpn, parsed.as_json),
    }
}

fn execute_wan_ticket_cmd(node_id: &str, relay_url: &str, alpn: &str, as_json: bool) -> i32 {
    let report = match build_wan_relay_ticket(node_id, relay_url, alpn) {
        Ok(r) => r,
        Err(msg) => return fail_usage(&msg),
    };
    if as_json {
        println!(
            "{}",
            wan_ticket_report_to_json(&report)
                .to_pretty_string()
                .trim_end()
        );
    } else {
        println!(
            "share wan-ticket: {} (node_id={} relay={} alpn={})",
            report.ticket, report.node_id, report.relay_url, report.alpn
        );
    }
    0
}

fn execute_loopback_demo_cmd(relay_hop: bool, as_json: bool) -> i32 {
    let result = if relay_hop {
        run_loopback_demo_with_options(true)
    } else {
        run_loopback_demo()
    };
    match result {
        Ok(report) => {
            if as_json {
                println!(
                    "{}",
                    loopback_report_to_json(&report)
                        .to_pretty_string()
                        .trim_end()
                );
            } else {
                println!(
                    "share loopback-demo: ok={} | relay_hop={} (relayed={} unencrypted={}) | pixel_parity={} (host={} guest={}) | model_twin={} | kill_switch={} | guest_disconnected={}",
                    report.ok,
                    report.relay_hop,
                    report.relayed_datagrams,
                    report.unencrypted_ursdp_seen,
                    report.pixel_parity,
                    format_hash(report.host_frame_hash),
                    format_hash(report.guest_frame_hash),
                    report.model_twin_applied,
                    report.kill_switch_revoked,
                    report.guest_disconnected
                );
            }
            if report.ok { 0 } else { 1 }
        }
        Err(msg) => fail_err(&msg),
    }
}

fn execute_host_cmd(bind: &str, max_frames: usize, as_json: bool) -> i32 {
    let bind_addr: SocketAddr = match bind.parse() {
        Ok(addr) => addr,
        Err(err) => return fail_usage(&format!("invalid --bind address '{bind}': {err}")),
    };
    match run_share_host(bind_addr, max_frames) {
        Ok(report) => {
            if as_json {
                println!(
                    "{}",
                    host_report_to_json(&report).to_pretty_string().trim_end()
                );
            } else {
                println!(
                    "share host: bind={} peer={} | frames={} hash={} | model_twin={} | kill_switch={}",
                    report.bind_addr,
                    report.peer_addr,
                    report.frames_published,
                    format_hash(report.last_host_frame_hash),
                    report.model_twin_applied,
                    report.kill_switch_revoked
                );
            }
            if report.ok { 0 } else { 1 }
        }
        Err(msg) => fail_err(&msg),
    }
}

fn execute_join_cmd(host: &str, max_frames: usize, as_json: bool) -> i32 {
    let host_addr: SocketAddr = match host.parse() {
        Ok(addr) => addr,
        Err(err) => return fail_usage(&format!("invalid --host address '{host}': {err}")),
    };
    match run_share_join(host_addr, max_frames) {
        Ok(report) => {
            if as_json {
                println!(
                    "{}",
                    join_report_to_json(&report).to_pretty_string().trim_end()
                );
            } else {
                println!(
                    "share join: host={} local={} | frames={} hash={} | disconnected={}",
                    report.host_addr,
                    report.local_addr,
                    report.frames_rendered,
                    format_hash(report.last_guest_frame_hash),
                    report.guest_disconnected
                );
            }
            if report.ok { 0 } else { 1 }
        }
        Err(msg) => fail_err(&msg),
    }
}

#[derive(Default)]
struct RawShareFlags {
    subcmd_name: Option<String>,
    bind: Option<String>,
    host: Option<String>,
    max_frames: usize,
    relay_hop: bool,
    node_id: Option<String>,
    relay: Option<String>,
    alpn: Option<String>,
    as_json: bool,
}

fn parse_share_args(args: &[String]) -> Result<ShareCliArgs, String> {
    let mut raw = RawShareFlags {
        max_frames: DEFAULT_MAX_FRAMES,
        ..RawShareFlags::default()
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "loopback-demo" | "host" | "join" | "wan-ticket" if raw.subcmd_name.is_none() => {
                raw.subcmd_name = Some(args[i].clone());
            }
            "--bind" => raw.bind = Some(next_flag_val(args, &mut i, "--bind")?.to_string()),
            "--host" => raw.host = Some(next_flag_val(args, &mut i, "--host")?.to_string()),
            "--max-frames" => {
                let val = next_flag_val(args, &mut i, "--max-frames")?;
                raw.max_frames = val
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| format!("invalid --max-frames '{val}' (expected >= 1)"))?;
            }
            "--relay-hop" => raw.relay_hop = true,
            "--node-id" => {
                raw.node_id = Some(next_flag_val(args, &mut i, "--node-id")?.to_string());
            }
            "--relay" => raw.relay = Some(next_flag_val(args, &mut i, "--relay")?.to_string()),
            "--alpn" => raw.alpn = Some(next_flag_val(args, &mut i, "--alpn")?.to_string()),
            "--json" => raw.as_json = true,
            other => return Err(format!("unknown argument '{other}' for share")),
        }
        i += 1;
    }

    build_share_cli_args(raw)
}

fn build_share_cli_args(raw: RawShareFlags) -> Result<ShareCliArgs, String> {
    let subcmd = match raw.subcmd_name.as_deref() {
        Some("loopback-demo") => ShareSubcmd::LoopbackDemo {
            relay_hop: raw.relay_hop,
        },
        Some("host") => {
            let bind_addr = raw
                .bind
                .ok_or_else(|| "share host requires --bind <addr>".to_string())?;
            ShareSubcmd::Host {
                bind: bind_addr,
                max_frames: raw.max_frames,
            }
        }
        Some("join") => {
            let host_addr = raw
                .host
                .ok_or_else(|| "share join requires --host <addr>".to_string())?;
            ShareSubcmd::Join {
                host: host_addr,
                max_frames: raw.max_frames,
            }
        }
        Some("wan-ticket") => {
            let node_id = raw
                .node_id
                .ok_or_else(|| "share wan-ticket requires --node-id <64-hex>".to_string())?;
            let relay_url = raw
                .relay
                .ok_or_else(|| "share wan-ticket requires --relay <https://...>".to_string())?;
            let alpn = raw.alpn.unwrap_or_else(|| DEFAULT_WAN_ALPN.to_string());
            ShareSubcmd::WanTicket {
                node_id,
                relay_url,
                alpn,
            }
        }
        None => {
            return Err(
                "missing subcommand for share (expected loopback-demo | host | join | wan-ticket)"
                    .into(),
            );
        }
        Some(other) => return Err(format!("unknown subcommand '{other}' for share")),
    };
    Ok(ShareCliArgs {
        subcmd,
        as_json: raw.as_json,
    })
}

pub(crate) fn build_wan_relay_ticket(
    raw_node_id: &str,
    raw_relay: &str,
    raw_alpn: &str,
) -> Result<WanTicketReport, String> {
    let node_id = validate_wan_node_id(raw_node_id)?;
    let relay_url = validate_wan_relay_url(raw_relay)?;
    let alpn = validate_wan_alpn(raw_alpn)?;
    let ticket = format!("il-wan-v1:{alpn}@{node_id}@{relay_url}");
    Ok(WanTicketReport {
        ok: true,
        ticket,
        node_id,
        relay_url,
        alpn,
    })
}

fn validate_wan_node_id(raw: &str) -> Result<String, String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid --node-id (expected strictly 64 hexadecimal characters)".to_string());
    }
    Ok(raw.to_ascii_lowercase())
}

fn validate_wan_relay_url(raw: &str) -> Result<String, String> {
    if raw
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '@')
    {
        return Err(
            "invalid --relay URL (must not contain whitespace, control chars, or '@')".into(),
        );
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err("invalid --relay URL (must start with 'https://')".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        after_open.split_once(']').map(|(h, _)| h).unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() || authority.starts_with(':') {
        return Err("invalid --relay URL (missing non-empty host after 'https://')".to_string());
    }
    Ok(raw.to_string())
}

fn validate_wan_alpn(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || !raw.is_ascii()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '@')
    {
        return Err(
            "invalid --alpn (expected non-empty ASCII token without whitespace, control chars, or '@')"
                .to_string(),
        );
    }
    Ok(raw.to_string())
}

struct Xqf3PeerChannel {
    sock: MeshUdpSocket,
    peer_addr: SocketAddr,
    session: Session,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    reasm: Reassembler,
    replay: FragReplayWindow,
    next_msg_id: u64,
}

impl Xqf3PeerChannel {
    fn new(
        sock: MeshUdpSocket,
        peer_addr: SocketAddr,
        session: Session,
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        start_msg_id: u64,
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
        }
    }

    fn send_ursdp(&mut self, frame: &UrsdpFrame) -> Result<usize, String> {
        let now = Instant::now();
        let sealed = seal_ursdp_frame(frame, &mut self.session, now).map_err(|e| e.to_string())?;
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        self.sock
            .send_xqf3_packet(self.peer_addr, msg_id, &self.tx_key, &sealed)
            .map_err(|e| e.to_string())
    }

    fn recv_ursdp(&mut self, timeout: Duration) -> Result<UrsdpFrame, String> {
        let pkt = self.recv_xqf3_packet(timeout)?;
        let now = Instant::now();
        open_ursdp_frame(&pkt, &mut self.session, now).map_err(|e| e.to_string())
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

fn host_complete_pq_handshake(
    sock: &MeshUdpSocket,
    deadline: Instant,
) -> Result<(EstablishedSession, SocketAddr, [u8; 32]), String> {
    let host_kp = AgilePeerKeypair::from_seed(&HOST_SEED);
    let mut budget = AntiAmplificationGuard::new();
    let mut reasm = Reassembler::new();

    let (rx_hello1, peer_addr) = recv_xqf2_with_deadline(sock, &mut reasm, deadline)?;
    let peer_ep = peer_addr.to_string().into_bytes();

    let ResponderHelloStep::SendRetry(retry_wire) = responder_process_client_hello(
        &host_kp,
        &COOKIE_KEY,
        &peer_ep,
        (10, 1),
        (&[0xE5; 32], &[0xF6; 32]),
        &mut budget,
        &rx_hello1,
    )
    .map_err(|e| e.to_string())?
    else {
        return Err("expected ServerRetry on initial ClientHello".to_string());
    };
    let _ = sock
        .send_xqf2_packet(peer_addr, 2, FRAG_COOKIES, &retry_wire)
        .map_err(|e| e.to_string())?;

    let (rx_hello2, _) = recv_xqf2_with_deadline(sock, &mut reasm, deadline)?;
    let ResponderHelloStep::SendResponse {
        wire: resp_wire,
        pending,
    } = responder_process_client_hello(
        &host_kp,
        &COOKIE_KEY,
        &peer_ep,
        (10, 1),
        (&[0xE5; 32], &[0xF6; 32]),
        &mut budget,
        &rx_hello2,
    )
    .map_err(|e| e.to_string())?
    else {
        return Err("expected ServerResponse after valid RetryCookie".to_string());
    };
    let _ = sock
        .send_xqf2_packet(peer_addr, 4, FRAG_COOKIES, &resp_wire)
        .map_err(|e| e.to_string())?;

    let (rx_auth, _) = recv_xqf2_with_deadline(sock, &mut reasm, deadline)?;
    let host_est = pending
        .finalize_client_auth(&rx_auth)
        .map_err(|e| e.to_string())?;
    let peer_key_id = host_est.peer_sign_pub.commitment();
    Ok((host_est, peer_addr, peer_key_id))
}

fn guest_complete_pq_handshake(
    sock: &MeshUdpSocket,
    host_addr: SocketAddr,
    deadline: Instant,
) -> Result<(EstablishedSession, [u8; 32]), String> {
    let guest_kp = AgilePeerKeypair::from_seed(&GUEST_SEED);
    let guest_key_id = guest_kp.identity().sign_pub.commitment();
    let initiator = InitiatorHandshake::new(guest_kp, [0xC3; 32]);
    let mut reasm = Reassembler::new();

    let cookie = guest_obtain_retry_cookie(sock, host_addr, &initiator, &mut reasm, deadline)?;
    let hello2 = initiator.build_client_hello(Some(cookie), 0);
    let _ = sock
        .send_xqf2_packet(host_addr, 3, FRAG_COOKIES, &hello2)
        .map_err(|e| e.to_string())?;

    let (rx_resp, _) = recv_xqf2_with_deadline(sock, &mut reasm, deadline)?;
    let (auth_wire, peer_est) = initiator
        .handle_server_response(&rx_resp, &[0x55; 32])
        .map_err(|e| e.to_string())?;
    let _ = sock
        .send_xqf2_packet(host_addr, 5, FRAG_COOKIES, &auth_wire)
        .map_err(|e| e.to_string())?;

    Ok((peer_est, guest_key_id))
}

fn guest_obtain_retry_cookie(
    sock: &MeshUdpSocket,
    host_addr: SocketAddr,
    initiator: &InitiatorHandshake,
    reasm: &mut Reassembler,
    deadline: Instant,
) -> Result<RetryCookie, String> {
    let hello1 = initiator.build_client_hello(None, 0);
    let mut msg_id = 1u64;
    loop {
        let _ = sock
            .send_xqf2_packet(host_addr, msg_id, FRAG_COOKIES, &hello1)
            .map_err(|e| e.to_string())?;
        msg_id = msg_id.saturating_add(10);
        let attempt_deadline = (Instant::now() + Duration::from_millis(800)).min(deadline);
        match recv_xqf2_with_deadline(sock, reasm, attempt_deadline) {
            Ok((rx_retry, _)) => {
                let HandshakePacketV4::ServerRetry { cookie, .. } =
                    HandshakePacketV4::decode(&rx_retry).map_err(|e| e.to_string())?
                else {
                    return Err("expected decoded ServerRetry from host".to_string());
                };
                return Ok(cookie);
            }
            Err(_) if Instant::now() < deadline => continue,
            Err(err) => return Err(err),
        }
    }
}

fn prewarm_ascii_atlas(atlas: &mut FontAtlas, font_size_px: f32) {
    for b in 33u8..=126 {
        let _ = atlas.get_or_pack_5x7(char::from(b), font_size_px, true);
    }
}

fn build_demo_scene_frame(engine: &mut UiEngine, viewport: [u32; 2], seq: usize) -> UiFrameOutput {
    let accent = match seq % 4 {
        0 => 0x8AAD_F4FF,
        1 => 0xA6DA_95FF,
        2 => 0xF5A9_7FFF,
        _ => 0xC6A0_F6FF,
    };
    let badge = format!("Frame #{seq}");
    engine.build_frame(viewport, 1.0, |ui| {
        ui.panel(
            "root_canvas",
            Style::fill().bg(0x1819_26FF).pad(12.0).gap(8.0),
            |ui| {
                ui.row(
                    Style::fill_x()
                        .bg(0x2427_3AFF)
                        .radius(6.0)
                        .border(1.0, 0x494D_64FF)
                        .pad(8.0)
                        .gap(10.0),
                    |ui| {
                        ui.label("URSDP Live Share");
                        ui.spacer();
                        ui.label_styled(&badge, 14.0, accent);
                    },
                );
                ui.row(Style::fill().gap(10.0), |ui| {
                    ui.panel(
                        "host_card",
                        Style::card()
                            .fixed(136.0, 96.0)
                            .pad(10.0)
                            .shadow(6.0, 1.0, 0x0000_0077),
                        |ui| {
                            ui.label_styled("Host Twin", 14.0, 0xA6DA_95FF);
                            ui.panel(
                                "accent_bar",
                                Style::default().fixed(96.0, 18.0).bg(accent).radius(4.0),
                                |_| {},
                            );
                        },
                    );
                    ui.panel(
                        "guest_card",
                        Style::card()
                            .fixed(136.0, 96.0)
                            .bg(0x1E20_30FF)
                            .border(2.0, accent)
                            .pad(10.0),
                        |ui| {
                            ui.label_styled("Peer Mirror", 14.0, accent);
                        },
                    );
                });
            },
        );
    })
}

fn remote_edit_principal(peer_key_id: [u8; 32]) -> Principal {
    Principal::new(
        peer_key_id,
        2,
        InputOrigin::RemotePeer { peer_key_id },
        AgentGrantFlags::WRITE_FS,
    )
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct BlindRelayStats {
    relayed_datagrams: usize,
    unencrypted_ursdp_seen: usize,
}

struct BlindRelayHandle {
    relay_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<BlindRelayStats>>,
}

impl BlindRelayHandle {
    fn stop_and_join(mut self, wakeup_sock: &MeshUdpSocket) -> Result<BlindRelayStats, String> {
        self.stop.store(true, Ordering::Release);
        let _ = wakeup_sock.send_to(self.relay_addr, RELAY_WAKEUP_MAGIC);
        match self.join.take() {
            Some(handle) => handle
                .join()
                .map_err(|_| "blind loopback relay thread panicked".to_string()),
            None => Ok(BlindRelayStats::default()),
        }
    }
}

impl Drop for BlindRelayHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(wake) = MeshUdpSocket::bind_dual_stack(SocketAddr::from(([127, 0, 0, 1], 0))) {
            let _ = wake.send_to(self.relay_addr, RELAY_WAKEUP_MAGIC);
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

fn datagram_exposes_plaintext_ursdp(dgram: &[u8]) -> bool {
    if dgram.starts_with(&URSDP_MAGIC) || UrsdpFrame::decode(dgram).is_ok() {
        return true;
    }
    if dgram
        .windows(b"LIVE_SHARE_OK".len())
        .any(|w| w == b"LIVE_SHARE_OK")
        || dgram
            .windows(b"collab/scene.rs".len())
            .any(|w| w == b"collab/scene.rs")
    {
        return true;
    }
    if let Some(parsed) = parse_fragment(dgram)
        && (parsed.chunk.starts_with(&URSDP_MAGIC) || UrsdpFrame::decode(parsed.chunk).is_ok())
    {
        return true;
    }
    false
}

fn spawn_blind_loopback_relay(
    host_addr: SocketAddr,
    guest_addr: SocketAddr,
    deadline: Instant,
) -> Result<BlindRelayHandle, String> {
    let relay_sock = MeshUdpSocket::bind_dual_stack(SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|e| e.to_string())?;
    let relay_addr = relay_sock.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);

    let join = std::thread::spawn(move || {
        run_blind_relay_loop(&relay_sock, host_addr, guest_addr, &stop_worker, deadline)
    });

    Ok(BlindRelayHandle {
        relay_addr,
        stop,
        join: Some(join),
    })
}

fn run_blind_relay_loop(
    relay_sock: &MeshUdpSocket,
    host_addr: SocketAddr,
    guest_addr: SocketAddr,
    stop: &AtomicBool,
    deadline: Instant,
) -> BlindRelayStats {
    let mut stats = BlindRelayStats::default();
    while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
        let (dgram, src) = match relay_sock.recv_from() {
            Ok(pair) => pair,
            Err(MeshError::Io(_)) => continue,
            Err(_) => break,
        };
        if dgram.as_slice() == RELAY_WAKEUP_MAGIC {
            if stop.load(Ordering::Acquire) {
                break;
            }
            continue;
        }
        if datagram_exposes_plaintext_ursdp(&dgram) {
            stats.unencrypted_ursdp_seen = stats.unencrypted_ursdp_seen.saturating_add(1);
        }
        let dest = if src == host_addr {
            guest_addr
        } else if src == guest_addr {
            host_addr
        } else {
            continue;
        };
        if relay_sock.send_to(dest, &dgram).is_ok() {
            stats.relayed_datagrams = stats.relayed_datagrams.saturating_add(1);
        }
    }
    stats
}

type EstablishedLoopback = (
    Xqf3PeerChannel,
    Xqf3PeerChannel,
    [u8; 32],
    Option<BlindRelayHandle>,
);

fn establish_loopback_channels(relay_hop: bool) -> Result<EstablishedLoopback, String> {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let host_sock = MeshUdpSocket::bind_dual_stack(bind_addr).map_err(|e| e.to_string())?;
    let guest_sock = MeshUdpSocket::bind_dual_stack(bind_addr).map_err(|e| e.to_string())?;
    let host_addr = host_sock.local_addr().map_err(|e| e.to_string())?;
    let guest_addr = guest_sock.local_addr().map_err(|e| e.to_string())?;

    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let relay = if relay_hop {
        Some(spawn_blind_loopback_relay(
            host_addr,
            guest_addr,
            deadline + SESSION_IO_TIMEOUT,
        )?)
    } else {
        None
    };
    let guest_target_addr = relay.as_ref().map_or(host_addr, |r| r.relay_addr);

    let host_handle = std::thread::spawn(move || {
        let res = host_complete_pq_handshake(&host_sock, deadline);
        (host_sock, res)
    });

    let (guest_est, guest_key_id) =
        guest_complete_pq_handshake(&guest_sock, guest_target_addr, deadline)?;
    let (host_sock, host_res) = host_handle
        .join()
        .map_err(|_| "loopback host handshake thread panicked".to_string())?;
    let (host_est, host_peer_addr, host_seen_key_id) = host_res?;

    if host_est.transcript_hash != guest_est.transcript_hash || host_seen_key_id != guest_key_id {
        return Err("PQ handshake transcript or peer key mismatch".to_string());
    }

    let now = Instant::now();
    let transcript = host_est.transcript_hash;
    let host_sess = host_est.into_live_session(now);
    let guest_sess = guest_est.into_live_session(now);
    let (h2g, g2h) = derive_xqf3_directional_keys(&transcript, host_sess.session_id());

    let host_ch = Xqf3PeerChannel::new(host_sock, host_peer_addr, host_sess, h2g, g2h, 100);
    let guest_ch = Xqf3PeerChannel::new(guest_sock, guest_target_addr, guest_sess, g2h, h2g, 200);
    Ok((host_ch, guest_ch, guest_key_id, relay))
}

pub(crate) fn run_loopback_demo() -> Result<LoopbackDemoReport, String> {
    run_loopback_demo_with_options(false)
}

pub(crate) fn run_loopback_demo_with_options(
    relay_hop: bool,
) -> Result<LoopbackDemoReport, String> {
    let (mut host_ch, mut guest_ch, guest_key_id, relay) = establish_loopback_channels(relay_hop)?;
    let host_addr = host_ch
        .sock
        .local_addr()
        .map_err(|e| e.to_string())?
        .to_string();
    let guest_addr = guest_ch
        .sock
        .local_addr()
        .map_err(|e| e.to_string())?
        .to_string();

    let mut host = HostShareController::new(TRANSFER_SECRET);
    let mut guest = GuestShareController::new(guest_key_id, VIEWPORT_PX[0], VIEWPORT_PX[1]);
    let mut datagrams_sent = 0usize;

    let (host_frame_hash, guest_frame_hash, pixel_parity, scene_dgrams) =
        verify_loopback_scene_parity(&mut host, &mut guest, &mut host_ch, &mut guest_ch)?;
    datagrams_sent += scene_dgrams;

    let (presence_updated, model_twin_applied, edit_dgrams) =
        verify_loopback_remote_edit(&mut host, &guest, guest_key_id, &mut host_ch, &mut guest_ch)?;
    datagrams_sent += edit_dgrams;

    let (kill_switch_revoked, guest_disconnected, post_revoke_rejected, ks_dgrams) =
        verify_loopback_kill_switch(
            &mut host,
            &mut guest,
            guest_key_id,
            &mut host_ch,
            &mut guest_ch,
        )?;
    datagrams_sent += ks_dgrams;

    let relay_stats = match relay {
        Some(handle) => handle.stop_and_join(&guest_ch.sock)?,
        None => BlindRelayStats::default(),
    };

    let relay_ok = !relay_hop
        || (relay_stats.relayed_datagrams > 0 && relay_stats.unencrypted_ursdp_seen == 0);
    let ok = pixel_parity
        && presence_updated
        && model_twin_applied
        && kill_switch_revoked
        && guest_disconnected
        && post_revoke_rejected
        && relay_ok;

    Ok(LoopbackDemoReport {
        ok,
        pixel_parity,
        host_frame_hash,
        guest_frame_hash,
        model_twin_applied,
        presence_updated,
        kill_switch_revoked,
        guest_disconnected,
        post_revoke_rejected,
        host_addr,
        guest_addr,
        datagrams_sent,
        relay_hop,
        relayed_datagrams: relay_stats.relayed_datagrams,
        unencrypted_ursdp_seen: relay_stats.unencrypted_ursdp_seen,
    })
}

fn verify_loopback_scene_parity(
    host: &mut HostShareController,
    guest: &mut GuestShareController,
    host_ch: &mut Xqf3PeerChannel,
    guest_ch: &mut Xqf3PeerChannel,
) -> Result<(u64, u64, bool, usize), String> {
    let mut host_engine = UiEngine::new();
    prewarm_ascii_atlas(host_engine.font_atlas_mut(), 14.0);
    let host_output = build_demo_scene_frame(&mut host_engine, VIEWPORT_PX, 1);

    let mut host_surface = PersistentCpuSurface::new(VIEWPORT_PX[0], VIEWPORT_PX[1]);
    let _ = host_engine.rasterize_tier_c_persistent(&mut host_surface, &host_output);
    let host_hash = golden_frame_fnv1a(host_surface.pixels_rgba8());

    let scene_frame = host.publish_scene_frame(VIEWPORT_PX, &host_output);
    let sent = host_ch.send_ursdp(&scene_frame)?;

    let rx_scene = guest_ch.recv_ursdp(SESSION_IO_TIMEOUT)?;
    let mut guest_atlas = FontAtlas::new();
    prewarm_ascii_atlas(&mut guest_atlas, 14.0);
    let guest_slug = SlugScene::new();

    let GuestShareAction::RenderedScene {
        frame_hash: guest_hash,
        ..
    } = guest.apply_host_frame(rx_scene, &guest_atlas, &guest_slug)
    else {
        return Err("guest did not render incoming RetainedScene frame".to_string());
    };

    let parity =
        guest_hash == host_hash && guest.surface().pixels_rgba8() == host_surface.pixels_rgba8();
    Ok((host_hash, guest_hash, parity, sent))
}

fn verify_loopback_remote_edit(
    host: &mut HostShareController,
    guest: &GuestShareController,
    guest_key_id: [u8; 32],
    host_ch: &mut Xqf3PeerChannel,
    guest_ch: &mut Xqf3PeerChannel,
) -> Result<(bool, bool, usize), String> {
    let presence = guest.build_presence([142.5, 68.0], "host_card".to_string(), VIEWPORT_PX);
    let edit = guest.build_model_twin_edit(
        1,
        host.state().focus_epoch,
        "collab/scene.rs".to_string(),
        "pub const LIVE_SHARE_OK: bool = true;".to_string(),
    );

    let mut sent = guest_ch.send_ursdp(&presence)?;
    sent += guest_ch.send_ursdp(&edit)?;

    let principal = remote_edit_principal(guest_key_id);
    let rx_presence = host_ch.recv_ursdp(SESSION_IO_TIMEOUT)?;
    let presence_ok = matches!(
        host.handle_remote_frame(principal, rx_presence),
        HostShareAction::UpdatedPeerPresence(_)
    );

    let rx_edit = host_ch.recv_ursdp(SESSION_IO_TIMEOUT)?;
    let edit_ok = matches!(
        host.handle_remote_frame(principal, rx_edit),
        HostShareAction::AppliedBufferEdit { ref buffer_id, .. } if buffer_id == "collab/scene.rs"
    );

    Ok((presence_ok, edit_ok, sent))
}

fn verify_loopback_kill_switch(
    host: &mut HostShareController,
    guest: &mut GuestShareController,
    guest_key_id: [u8; 32],
    host_ch: &mut Xqf3PeerChannel,
    guest_ch: &mut Xqf3PeerChannel,
) -> Result<(bool, bool, bool, usize), String> {
    let notice = host.trigger_esc_kill_switch();
    let revoked = host.kill_switch().is_revoked();
    let mut sent = host_ch.send_ursdp(&notice)?;

    let rx_notice = guest_ch.recv_ursdp(SESSION_IO_TIMEOUT)?;
    let atlas = FontAtlas::new();
    let slug = SlugScene::new();
    let _ = guest.apply_host_frame(rx_notice, &atlas, &slug);
    let disconnected = guest.is_disconnected();

    let blocked = guest.build_model_twin_edit(
        2,
        FocusEpoch::ZERO,
        "collab/scene.rs".to_string(),
        "unauthorized post-revoke edit".to_string(),
    );
    sent += guest_ch.send_ursdp(&blocked)?;

    let rx_blocked = host_ch.recv_ursdp(SESSION_IO_TIMEOUT)?;
    let principal = remote_edit_principal(guest_key_id);
    let rejected =
        host.handle_remote_frame(principal, rx_blocked) == HostShareAction::RejectedByKillSwitch;

    Ok((revoked, disconnected, rejected, sent))
}

pub(crate) fn run_share_host(
    bind_addr: SocketAddr,
    max_frames: usize,
) -> Result<HostSessionReport, String> {
    let sock = MeshUdpSocket::bind_dual_stack(bind_addr).map_err(|e| e.to_string())?;
    run_share_host_on_socket(sock, max_frames)
}

pub(crate) fn run_share_host_on_socket(
    sock: MeshUdpSocket,
    max_frames: usize,
) -> Result<HostSessionReport, String> {
    let local_addr = sock.local_addr().map_err(|e| e.to_string())?.to_string();
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let (host_est, peer_addr, peer_key_id) = host_complete_pq_handshake(&sock, deadline)?;

    let now = Instant::now();
    let transcript = host_est.transcript_hash;
    let host_sess = host_est.into_live_session(now);
    let (h2g, g2h) = derive_xqf3_directional_keys(&transcript, host_sess.session_id());
    let mut ch = Xqf3PeerChannel::new(sock, peer_addr, host_sess, h2g, g2h, 100);

    let mut host = HostShareController::new(TRANSFER_SECRET);
    let (last_hash, mut datagrams_sent) = publish_host_scenes(&mut host, &mut ch, max_frames)?;
    let (presence_updates, model_twin_applied) =
        drain_guest_ingress(&mut host, &mut ch, peer_key_id)?;

    let notice = host.trigger_esc_kill_switch();
    datagrams_sent += ch.send_ursdp(&notice)?;

    let kill_switch_revoked = host.kill_switch().is_revoked();
    Ok(HostSessionReport {
        ok: max_frames > 0 && kill_switch_revoked,
        bind_addr: local_addr,
        peer_addr: peer_addr.to_string(),
        frames_published: max_frames,
        last_host_frame_hash: last_hash,
        presence_updates,
        model_twin_applied,
        kill_switch_revoked,
        datagrams_sent,
    })
}

fn publish_host_scenes(
    host: &mut HostShareController,
    ch: &mut Xqf3PeerChannel,
    max_frames: usize,
) -> Result<(u64, usize), String> {
    let mut engine = UiEngine::new();
    prewarm_ascii_atlas(engine.font_atlas_mut(), 14.0);
    let mut surface = PersistentCpuSurface::new(VIEWPORT_PX[0], VIEWPORT_PX[1]);
    let mut last_hash = 0u64;
    let mut sent = 0usize;

    for idx in 1..=max_frames {
        let output = build_demo_scene_frame(&mut engine, VIEWPORT_PX, idx);
        let _ = engine.rasterize_tier_c_persistent(&mut surface, &output);
        last_hash = golden_frame_fnv1a(surface.pixels_rgba8());
        let frame = host.publish_scene_frame(VIEWPORT_PX, &output);
        sent += ch.send_ursdp(&frame)?;
    }
    Ok((last_hash, sent))
}

fn drain_guest_ingress(
    host: &mut HostShareController,
    ch: &mut Xqf3PeerChannel,
    peer_key_id: [u8; 32],
) -> Result<(usize, bool), String> {
    let principal = remote_edit_principal(peer_key_id);
    let mut presence_updates = 0usize;
    let mut model_twin_applied = false;

    for _ in 0..2 {
        let Ok(frame) = ch.recv_ursdp(SESSION_IO_TIMEOUT) else {
            break;
        };
        match host.handle_remote_frame(principal, frame) {
            HostShareAction::UpdatedPeerPresence(_) => presence_updates += 1,
            HostShareAction::AppliedBufferEdit { .. } => model_twin_applied = true,
            HostShareAction::RejectedByKillSwitch
            | HostShareAction::RejectedByPolicy(_)
            | HostShareAction::Ignored => {}
        }
    }
    Ok((presence_updates, model_twin_applied))
}

pub(crate) fn run_share_join(
    host_addr: SocketAddr,
    max_frames: usize,
) -> Result<JoinSessionReport, String> {
    let bind_addr = match host_addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    };
    let sock = MeshUdpSocket::bind_dual_stack(bind_addr).map_err(|e| e.to_string())?;
    let local_addr = sock.local_addr().map_err(|e| e.to_string())?.to_string();

    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let (guest_est, guest_key_id) = guest_complete_pq_handshake(&sock, host_addr, deadline)?;

    let now = Instant::now();
    let transcript = guest_est.transcript_hash;
    let guest_sess = guest_est.into_live_session(now);
    let (h2g, g2h) = derive_xqf3_directional_keys(&transcript, guest_sess.session_id());
    let mut ch = Xqf3PeerChannel::new(sock, host_addr, guest_sess, g2h, h2g, 200);

    let mut guest = GuestShareController::new(guest_key_id, VIEWPORT_PX[0], VIEWPORT_PX[1]);
    let mut atlas = FontAtlas::new();
    prewarm_ascii_atlas(&mut atlas, 14.0);
    let slug = SlugScene::new();

    let (frames_rendered, last_hash) =
        recv_host_scenes(&mut guest, &mut ch, max_frames, &atlas, &slug)?;

    let presence = guest.build_presence([120.0, 64.0], "guest_card".to_string(), VIEWPORT_PX);
    let edit = guest.build_model_twin_edit(
        1,
        FocusEpoch::ZERO,
        "collab/live.rs".to_string(),
        "pub const GUEST_CONNECTED: bool = true;".to_string(),
    );
    let _ = ch.send_ursdp(&presence)?;
    let _ = ch.send_ursdp(&edit)?;

    if !guest.is_disconnected()
        && let Ok(frame) = ch.recv_ursdp(SESSION_IO_TIMEOUT)
    {
        let _ = guest.apply_host_frame(frame, &atlas, &slug);
    }

    Ok(JoinSessionReport {
        ok: frames_rendered > 0,
        host_addr: host_addr.to_string(),
        local_addr,
        frames_rendered,
        last_guest_frame_hash: last_hash,
        presence_sent: true,
        model_twin_sent: true,
        guest_disconnected: guest.is_disconnected(),
    })
}

fn recv_host_scenes(
    guest: &mut GuestShareController,
    ch: &mut Xqf3PeerChannel,
    max_frames: usize,
    atlas: &FontAtlas,
    slug: &SlugScene,
) -> Result<(usize, u64), String> {
    let mut frames_rendered = 0usize;
    let mut last_hash = 0u64;

    while frames_rendered < max_frames {
        let frame = ch.recv_ursdp(SESSION_IO_TIMEOUT)?;
        match guest.apply_host_frame(frame, atlas, slug) {
            GuestShareAction::RenderedScene { frame_hash, .. } => {
                frames_rendered += 1;
                last_hash = frame_hash;
            }
            GuestShareAction::HostKillSwitchDisconnected { .. } => break,
            GuestShareAction::Ignored => {}
        }
    }
    Ok((frames_rendered, last_hash))
}

fn wan_ticket_report_to_json(report: &WanTicketReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(report.ok)),
        ("ticket", JsonValue::Str(report.ticket.clone())),
        ("node_id", JsonValue::Str(report.node_id.clone())),
        ("relay_url", JsonValue::Str(report.relay_url.clone())),
        ("alpn", JsonValue::Str(report.alpn.clone())),
    ])
}

fn loopback_report_to_json(report: &LoopbackDemoReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(report.ok)),
        ("mode", JsonValue::Str("loopback-demo".to_string())),
        ("relay_hop", JsonValue::Bool(report.relay_hop)),
        ("relayed_datagrams", j_usize(report.relayed_datagrams)),
        (
            "unencrypted_ursdp_seen",
            j_usize(report.unencrypted_ursdp_seen),
        ),
        ("pixel_parity", JsonValue::Bool(report.pixel_parity)),
        (
            "host_frame_hash",
            JsonValue::Str(format_hash(report.host_frame_hash)),
        ),
        (
            "guest_frame_hash",
            JsonValue::Str(format_hash(report.guest_frame_hash)),
        ),
        (
            "model_twin_applied",
            JsonValue::Bool(report.model_twin_applied),
        ),
        ("presence_updated", JsonValue::Bool(report.presence_updated)),
        (
            "kill_switch_revoked",
            JsonValue::Bool(report.kill_switch_revoked),
        ),
        (
            "guest_disconnected",
            JsonValue::Bool(report.guest_disconnected),
        ),
        (
            "post_revoke_rejected",
            JsonValue::Bool(report.post_revoke_rejected),
        ),
        ("host_addr", JsonValue::Str(report.host_addr.clone())),
        ("guest_addr", JsonValue::Str(report.guest_addr.clone())),
        ("datagrams_sent", j_usize(report.datagrams_sent)),
    ])
}

fn host_report_to_json(report: &HostSessionReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(report.ok)),
        ("mode", JsonValue::Str("host".to_string())),
        ("bind_addr", JsonValue::Str(report.bind_addr.clone())),
        ("peer_addr", JsonValue::Str(report.peer_addr.clone())),
        ("frames_published", j_usize(report.frames_published)),
        (
            "last_host_frame_hash",
            JsonValue::Str(format_hash(report.last_host_frame_hash)),
        ),
        ("presence_updates", j_usize(report.presence_updates)),
        (
            "model_twin_applied",
            JsonValue::Bool(report.model_twin_applied),
        ),
        (
            "kill_switch_revoked",
            JsonValue::Bool(report.kill_switch_revoked),
        ),
        ("datagrams_sent", j_usize(report.datagrams_sent)),
    ])
}

fn join_report_to_json(report: &JoinSessionReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(report.ok)),
        ("mode", JsonValue::Str("join".to_string())),
        ("host_addr", JsonValue::Str(report.host_addr.clone())),
        ("local_addr", JsonValue::Str(report.local_addr.clone())),
        ("frames_rendered", j_usize(report.frames_rendered)),
        (
            "last_guest_frame_hash",
            JsonValue::Str(format_hash(report.last_guest_frame_hash)),
        ),
        ("presence_sent", JsonValue::Bool(report.presence_sent)),
        ("model_twin_sent", JsonValue::Bool(report.model_twin_sent)),
        (
            "guest_disconnected",
            JsonValue::Bool(report.guest_disconnected),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn share_loopback_demo_proves_pixel_parity_model_twin_and_kill_switch() -> Result<(), String> {
        let report = run_loopback_demo()?;
        assert!(report.ok);
        assert!(report.pixel_parity);
        assert_eq!(report.host_frame_hash, report.guest_frame_hash);
        assert!(report.model_twin_applied);
        assert!(report.presence_updated);
        assert!(report.kill_switch_revoked);
        assert!(report.guest_disconnected);
        assert!(report.post_revoke_rejected);
        assert!(report.datagrams_sent >= 4);

        let json = loopback_report_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("pixel_parity").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            json.get("model_twin_applied").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            json.get("kill_switch_revoked").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            json.get("guest_disconnected").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            json.get("host_frame_hash").and_then(JsonValue::as_str),
            json.get("guest_frame_hash").and_then(JsonValue::as_str)
        );

        assert_eq!(cmd_share(&s(&["loopback-demo", "--json"])), 0);
        assert_eq!(cmd_share(&s(&["bogus"])), 2);
        Ok(())
    }

    #[test]
    fn share_host_and_join_exchange_frames_over_loopback_threads() -> Result<(), String> {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let host_sock = MeshUdpSocket::bind_dual_stack(bind_addr).map_err(|e| e.to_string())?;
        let bound_addr = host_sock.local_addr().map_err(|e| e.to_string())?;

        let host_thread = std::thread::spawn(move || run_share_host_on_socket(host_sock, 3));
        let join_report = run_share_join(bound_addr, 3)?;
        let host_report = host_thread
            .join()
            .map_err(|_| "host thread panicked".to_string())??;

        assert!(host_report.ok);
        assert!(join_report.ok);
        assert_eq!(host_report.frames_published, 3);
        assert_eq!(join_report.frames_rendered, 3);
        assert_eq!(
            host_report.last_host_frame_hash,
            join_report.last_guest_frame_hash
        );
        assert_eq!(host_report.presence_updates, 1);
        assert!(host_report.model_twin_applied);
        assert!(host_report.kill_switch_revoked);
        assert!(join_report.presence_sent);
        assert!(join_report.model_twin_sent);
        assert!(join_report.guest_disconnected);
        Ok(())
    }

    #[test]
    fn share_wan_ticket_validates_and_formats_canonical_ticket() -> Result<(), String> {
        let upper_id = "ABCDEF0123456789".repeat(4);
        let lower_id = upper_id.to_ascii_lowercase();
        let relay = "https://relay.interlinked.example/v1";

        let report = build_wan_relay_ticket(&upper_id, relay, DEFAULT_WAN_ALPN)?;
        assert!(report.ok);
        assert_eq!(report.node_id, lower_id);
        assert_eq!(report.relay_url, relay);
        assert_eq!(report.alpn, DEFAULT_WAN_ALPN);
        assert_eq!(
            report.ticket,
            format!("il-wan-v1:{DEFAULT_WAN_ALPN}@{lower_id}@{relay}")
        );

        let json = wan_ticket_report_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("ticket").and_then(JsonValue::as_str),
            Some(report.ticket.as_str())
        );

        assert_eq!(
            cmd_share(&s(&[
                "wan-ticket",
                "--node-id",
                &upper_id,
                "--relay",
                relay,
                "--alpn",
                "interlinked-ursdp/2",
                "--json",
            ])),
            0
        );

        // Malformed inputs strictly fail with exit code 2.
        assert_eq!(
            cmd_share(&s(&[
                "wan-ticket",
                "--node-id",
                "shorthex",
                "--relay",
                relay,
            ])),
            2
        );
        assert_eq!(
            cmd_share(&s(&[
                "wan-ticket",
                "--node-id",
                &lower_id,
                "--relay",
                "http://insecure.example",
            ])),
            2
        );
        assert_eq!(
            cmd_share(&s(&[
                "wan-ticket",
                "--node-id",
                &lower_id,
                "--relay",
                "https://",
            ])),
            2
        );
        assert_eq!(
            cmd_share(&s(&[
                "wan-ticket",
                "--node-id",
                &lower_id,
                "--relay",
                "https://relay.example/bad url",
            ])),
            2
        );
        assert_eq!(
            cmd_share(&s(&[
                "wan-ticket",
                "--node-id",
                &lower_id,
                "--relay",
                relay,
                "--alpn",
                "bad alpn",
            ])),
            2
        );
        Ok(())
    }

    #[test]
    fn share_loopback_demo_relay_hop_routes_encrypted_traffic_through_blind_broker()
    -> Result<(), String> {
        let report = run_loopback_demo_with_options(true)?;
        assert!(report.ok);
        assert!(report.relay_hop);
        assert!(report.relayed_datagrams >= 8);
        assert_eq!(report.unencrypted_ursdp_seen, 0);
        assert!(report.pixel_parity);
        assert_eq!(report.host_frame_hash, report.guest_frame_hash);
        assert!(report.model_twin_applied);
        assert!(report.presence_updated);
        assert!(report.kill_switch_revoked);
        assert!(report.guest_disconnected);
        assert!(report.post_revoke_rejected);

        let json = loopback_report_to_json(&report);
        assert_eq!(
            json.get("relay_hop").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            json.get("unencrypted_ursdp_seen")
                .and_then(JsonValue::as_i64),
            Some(0)
        );
        assert!(
            json.get("relayed_datagrams")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0)
                >= 8
        );

        assert_eq!(
            cmd_share(&s(&["loopback-demo", "--relay-hop", "--json"])),
            0
        );
        Ok(())
    }
}
