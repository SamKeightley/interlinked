//! Loopback WAN NAT-traversal UDP relay broker and end-to-end post-quantum URSDP
//! dual-place live-sharing session orchestration.
//!
//! [`WanRelayBroker`] forwards opaque encrypted `XQF2`/`XQF3` datagrams between registered
//! host and guest endpoints without ever holding session keys or decrypting payload bytes,
//! proving end-to-end PQ confidentiality across an untrusted relay hop.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use drongo_mesh::{
    FragReplayWindow, FragmentCookies, MeshUdpSocket, Reassembler, ReassemblyTier,
    derive_xqf3_directional_keys, parse_fragment, verify_authenticated_fragment,
};
use interlinked_crypto::AgilePeerKeypair;
use interlinked_dispatch::{AgentGrantFlags, InputOrigin, Principal};
use interlinked_mesh_auth::{
    AntiAmplificationGuard, EstablishedSession, HandshakePacketV4, InitiatorHandshake,
    ResponderHelloStep, RetryCookie, Session, responder_process_client_hello,
};
use interlinked_surface_proto::{
    GuestShareAction, GuestShareController, HostShareAction, HostShareController, URSDP_MAGIC,
    UrsdpFrame, open_ursdp_frame, seal_ursdp_frame,
};
use mia_ui::{
    FontAtlas, PersistentCpuSurface, SlugScene, Style, UiEngine, UiFrameOutput, golden_frame_fnv1a,
};

use crate::AdapterError;
use crate::wan_crdt_relay::{CrdtModelTwinReplica, WanRelayTicket};

const COOKIE_KEY: [u8; 32] = [0xD4; 32];
const TRANSFER_SECRET: [u8; 32] = [0x7E; 32];
const FRAG_COOKIES: FragmentCookies = FragmentCookies {
    echo: [0x1A; 8],
    ret: [0x2B; 8],
};

/// Pure-Rust UDP relay broker simulating a WAN NAT-traversal relay hop on `127.0.0.1:0`.
///
/// Tracks registered peer socket addresses and forwards raw encrypted PQ `XQF2`/`XQF3`
/// datagrams verbatim without ever decrypting or inspecting session plaintext.
pub struct WanRelayBroker {
    local_addr: SocketAddr,
    socket: Option<MeshUdpSocket>,
    peers: Arc<Mutex<Vec<SocketAddr>>>,
    relayed_datagrams: Arc<AtomicUsize>,
    unencrypted_ursdp_seen: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl WanRelayBroker {
    /// Binds a new loopback UDP relay broker on an ephemeral `127.0.0.1:0` port with
    /// dual-stack `16 MiB -> 1 MiB` kernel socket buffer sizing.
    pub fn bind() -> Result<Self, AdapterError> {
        let socket = MeshUdpSocket::bind_dual_stack(SocketAddr::from(([127, 0, 0, 1], 0)))
            .map_err(|err| AdapterError::RelayIo(err.to_string()))?;
        let local_addr = socket
            .local_addr()
            .map_err(|err| AdapterError::RelayIo(err.to_string()))?;
        Ok(Self {
            local_addr,
            socket: Some(socket),
            peers: Arc::new(Mutex::new(Vec::new())),
            relayed_datagrams: Arc::new(AtomicUsize::new(0)),
            unencrypted_ursdp_seen: Arc::new(AtomicUsize::new(0)),
            stop: Arc::new(AtomicBool::new(false)),
            worker: None,
        })
    }

    /// Returns the bound `127.0.0.1:<port>` address of this relay broker.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Registers a peer socket address for blind datagram forwarding.
    pub fn register_peer(&mut self, addr: SocketAddr) {
        if let Ok(mut guard) = self.peers.lock()
            && !guard.contains(&addr)
        {
            guard.push(addr);
        }
    }

    /// Starts the background UDP forwarding thread.
    pub fn start(&mut self) -> Result<(), AdapterError> {
        if self.worker.is_some() {
            return Ok(());
        }
        let Some(socket) = self.socket.take() else {
            return Err(AdapterError::RelayIo(
                "relay socket already consumed".to_string(),
            ));
        };
        let peers = Arc::clone(&self.peers);
        let relayed = Arc::clone(&self.relayed_datagrams);
        let unencrypted = Arc::clone(&self.unencrypted_ursdp_seen);
        let stop = Arc::clone(&self.stop);

        let handle = thread::Builder::new()
            .name("wan-relay-broker".to_string())
            .spawn(move || run_relay_loop(socket, peers, relayed, unencrypted, stop))
            .map_err(|err| AdapterError::RelayIo(err.to_string()))?;
        self.worker = Some(handle);
        Ok(())
    }

    /// Returns the total number of raw UDP datagrams forwarded by this broker.
    #[must_use]
    pub fn relayed_datagrams(&self) -> usize {
        self.relayed_datagrams.load(Ordering::Acquire)
    }

    /// Returns the count of forwarded datagrams that contained raw unencrypted URSDP magic.
    ///
    /// For a properly encrypted PQ session this must always be `0`.
    #[must_use]
    pub fn unencrypted_ursdp_seen(&self) -> usize {
        self.unencrypted_ursdp_seen.load(Ordering::Acquire)
    }

    /// Signals the relay thread to exit, wakes it immediately, joins it, and returns
    /// total forwarded datagrams.
    pub fn stop(&mut self) -> usize {
        self.stop.store(true, Ordering::Release);
        if let Ok(wake) = UdpSocket::bind("127.0.0.1:0") {
            let _ = wake.send_to(&[0u8], self.local_addr);
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        self.relayed_datagrams()
    }
}

impl Drop for WanRelayBroker {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn run_relay_loop(
    socket: MeshUdpSocket,
    peers: Arc<Mutex<Vec<SocketAddr>>>,
    relayed: Arc<AtomicUsize>,
    unencrypted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Acquire) {
        match socket.recv_from() {
            Ok((payload, src)) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                if payload.windows(URSDP_MAGIC.len()).any(|w| w == URSDP_MAGIC) {
                    unencrypted.fetch_add(1, Ordering::AcqRel);
                }
                forward_to_registered_peers(&socket, &peers, src, &payload, &relayed);
            }
            Err(_) => {
                if stop.load(Ordering::Acquire) {
                    break;
                }
            }
        }
    }
}

fn forward_to_registered_peers(
    socket: &MeshUdpSocket,
    peers: &Arc<Mutex<Vec<SocketAddr>>>,
    src: SocketAddr,
    payload: &[u8],
    relayed: &Arc<AtomicUsize>,
) {
    let targets: Vec<SocketAddr> = match peers.lock() {
        Ok(mut guard) => {
            if !guard.contains(&src) && guard.len() < 2 {
                guard.push(src);
            }
            guard.iter().copied().filter(|&peer| peer != src).collect()
        }
        Err(_) => return,
    };

    for dest in targets {
        if socket.send_to(dest, payload).is_ok() {
            relayed.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// Verification receipt summarizing a full WAN-relayed PQ dual-place live-sharing session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanShareReceipt {
    pub ticket: String,
    pub relayed_datagrams: usize,
    pub host_frame_hash: u64,
    pub guest_frame_hash: u64,
    pub pixel_parity: bool,
    pub crdt_converged_text: String,
    pub kill_switch_revoked: bool,
    pub guest_disconnected: bool,
}

struct Xqf3Receiver {
    reasm: Reassembler,
    replay: FragReplayWindow,
    frag_key: [u8; 32],
}

impl Xqf3Receiver {
    fn new(frag_key: [u8; 32]) -> Self {
        Self {
            reasm: Reassembler::new(),
            replay: FragReplayWindow::new(),
            frag_key,
        }
    }

    fn recv_packet(&mut self, sock: &MeshUdpSocket, now: Instant) -> Result<Vec<u8>, AdapterError> {
        loop {
            let (dgram, src) = sock
                .recv_from()
                .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
            let Some(parsed) = parse_fragment(&dgram) else {
                return Ok(dgram);
            };
            if !verify_authenticated_fragment(&dgram, &self.frag_key) {
                return Err(AdapterError::MeshProtocol(
                    "XQF3 MAC verification failed".to_string(),
                ));
            }
            if self.replay.is_replayed(parsed.message_id) {
                return Err(AdapterError::MeshProtocol(
                    "XQF3 message_id replayed".to_string(),
                ));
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

struct RelayedPqLink {
    host_sock: MeshUdpSocket,
    guest_sock: MeshUdpSocket,
    relay_addr: SocketAddr,
    host_sess: Session,
    guest_sess: Session,
    host_to_guest_key: [u8; 32],
    guest_to_host_key: [u8; 32],
    guest_rx: Xqf3Receiver,
    host_rx: Xqf3Receiver,
    host_key_id: [u8; 32],
    guest_key_id: [u8; 32],
    next_msg_id: u64,
}

impl RelayedPqLink {
    fn establish(
        host_sock: MeshUdpSocket,
        guest_sock: MeshUdpSocket,
        relay_addr: SocketAddr,
        now: Instant,
    ) -> Result<Self, AdapterError> {
        let host_kp = AgilePeerKeypair::from_seed(&[0xB2; 32]);
        let guest_kp = AgilePeerKeypair::from_seed(&[0xA1; 32]);
        let host_key_id = host_kp.identity().key_id;
        let guest_key_id = guest_kp.identity().key_id;

        let (host_est, guest_est) =
            run_relayed_pq_handshake(&host_sock, &guest_sock, relay_addr, &host_kp, guest_kp, now)?;
        let transcript = host_est.transcript_hash;
        let host_sess = host_est.into_live_session(now);
        let guest_sess = guest_est.into_live_session(now);
        let (host_to_guest_key, guest_to_host_key) =
            derive_xqf3_directional_keys(&transcript, host_sess.session_id());

        Ok(Self {
            host_sock,
            guest_sock,
            relay_addr,
            host_sess,
            guest_sess,
            host_to_guest_key,
            guest_to_host_key,
            guest_rx: Xqf3Receiver::new(host_to_guest_key),
            host_rx: Xqf3Receiver::new(guest_to_host_key),
            host_key_id,
            guest_key_id,
            next_msg_id: 100,
        })
    }

    fn alloc_msg_id(&mut self) -> u64 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        id
    }

    fn host_send_ursdp(&mut self, frame: &UrsdpFrame, now: Instant) -> Result<usize, AdapterError> {
        let sealed = seal_ursdp_frame(frame, &mut self.host_sess, now)?;
        let msg_id = self.alloc_msg_id();
        self.host_sock
            .send_xqf3_packet(self.relay_addr, msg_id, &self.host_to_guest_key, &sealed)
            .map_err(|err| AdapterError::MeshProtocol(err.to_string()))
    }

    fn guest_recv_ursdp(&mut self, now: Instant) -> Result<UrsdpFrame, AdapterError> {
        let pkt = self.guest_rx.recv_packet(&self.guest_sock, now)?;
        open_ursdp_frame(&pkt, &mut self.guest_sess, now).map_err(AdapterError::from)
    }

    fn guest_send_ursdp(
        &mut self,
        frame: &UrsdpFrame,
        now: Instant,
    ) -> Result<usize, AdapterError> {
        let sealed = seal_ursdp_frame(frame, &mut self.guest_sess, now)?;
        let msg_id = self.alloc_msg_id();
        self.guest_sock
            .send_xqf3_packet(self.relay_addr, msg_id, &self.guest_to_host_key, &sealed)
            .map_err(|err| AdapterError::MeshProtocol(err.to_string()))
    }

    fn host_recv_ursdp(&mut self, now: Instant) -> Result<UrsdpFrame, AdapterError> {
        let pkt = self.host_rx.recv_packet(&self.host_sock, now)?;
        open_ursdp_frame(&pkt, &mut self.host_sess, now).map_err(AdapterError::from)
    }
}

fn recv_reassembled_xqf2(
    sock: &MeshUdpSocket,
    reassembler: &mut Reassembler,
    now: Instant,
) -> Result<Vec<u8>, AdapterError> {
    loop {
        let (dgram, src) = sock
            .recv_from()
            .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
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

fn run_relayed_pq_handshake(
    host_sock: &MeshUdpSocket,
    guest_sock: &MeshUdpSocket,
    relay_addr: SocketAddr,
    host_kp: &AgilePeerKeypair,
    guest_kp: AgilePeerKeypair,
    now: Instant,
) -> Result<(EstablishedSession, EstablishedSession), AdapterError> {
    let initiator = InitiatorHandshake::new(guest_kp, [0xC3; 32]);
    let mut budget = AntiAmplificationGuard::new();
    let mut host_reasm = Reassembler::new();
    let mut guest_reasm = Reassembler::new();
    let relay_ep = relay_addr.to_string().into_bytes();

    let cookie = handshake_flights_1_2(
        (host_sock, guest_sock),
        relay_addr,
        &relay_ep,
        &initiator,
        host_kp,
        (&mut budget, &mut host_reasm, &mut guest_reasm),
        now,
    )?;

    handshake_flights_3_4(
        (host_sock, guest_sock),
        relay_addr,
        &relay_ep,
        &initiator,
        host_kp,
        cookie,
        (&mut budget, &mut host_reasm, &mut guest_reasm),
        now,
    )
}

fn handshake_flights_1_2(
    socks: (&MeshUdpSocket, &MeshUdpSocket),
    relay_addr: SocketAddr,
    relay_ep: &[u8],
    initiator: &InitiatorHandshake,
    host_kp: &AgilePeerKeypair,
    state: (
        &mut AntiAmplificationGuard,
        &mut Reassembler,
        &mut Reassembler,
    ),
    now: Instant,
) -> Result<RetryCookie, AdapterError> {
    let (host_sock, guest_sock) = socks;
    let (budget, host_reasm, guest_reasm) = state;

    let hello1 = initiator.build_client_hello(None, 0);
    let _ = guest_sock
        .send_xqf2_packet(relay_addr, 1, FRAG_COOKIES, &hello1)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let rx_hello1 = recv_reassembled_xqf2(host_sock, host_reasm, now)?;

    let ResponderHelloStep::SendRetry(retry_wire) = responder_process_client_hello(
        host_kp,
        &COOKIE_KEY,
        relay_ep,
        (10, 1),
        (&[0xE5; 32], &[0xF6; 32]),
        budget,
        &rx_hello1,
    )
    .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?
    else {
        return Err(AdapterError::MeshProtocol(
            "expected ServerRetry on initial ClientHello".to_string(),
        ));
    };

    let _ = host_sock
        .send_xqf2_packet(relay_addr, 2, FRAG_COOKIES, &retry_wire)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let rx_retry = recv_reassembled_xqf2(guest_sock, guest_reasm, now)?;
    let HandshakePacketV4::ServerRetry { cookie, .. } = HandshakePacketV4::decode(&rx_retry)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?
    else {
        return Err(AdapterError::MeshProtocol(
            "expected decoded ServerRetry".to_string(),
        ));
    };
    Ok(cookie)
}

#[allow(clippy::too_many_arguments)]
fn handshake_flights_3_4(
    socks: (&MeshUdpSocket, &MeshUdpSocket),
    relay_addr: SocketAddr,
    relay_ep: &[u8],
    initiator: &InitiatorHandshake,
    host_kp: &AgilePeerKeypair,
    cookie: RetryCookie,
    state: (
        &mut AntiAmplificationGuard,
        &mut Reassembler,
        &mut Reassembler,
    ),
    now: Instant,
) -> Result<(EstablishedSession, EstablishedSession), AdapterError> {
    let (host_sock, guest_sock) = socks;
    let (budget, host_reasm, guest_reasm) = state;

    let hello2 = initiator.build_client_hello(Some(cookie), 0);
    let _ = guest_sock
        .send_xqf2_packet(relay_addr, 3, FRAG_COOKIES, &hello2)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let rx_hello2 = recv_reassembled_xqf2(host_sock, host_reasm, now)?;

    let ResponderHelloStep::SendResponse {
        wire: resp_wire,
        pending,
    } = responder_process_client_hello(
        host_kp,
        &COOKIE_KEY,
        relay_ep,
        (10, 1),
        (&[0xE5; 32], &[0xF6; 32]),
        budget,
        &rx_hello2,
    )
    .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?
    else {
        return Err(AdapterError::MeshProtocol(
            "expected ServerResponse after valid RetryCookie".to_string(),
        ));
    };

    let _ = host_sock
        .send_xqf2_packet(relay_addr, 4, FRAG_COOKIES, &resp_wire)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let rx_resp = recv_reassembled_xqf2(guest_sock, guest_reasm, now)?;

    let (auth_wire, guest_est) = initiator
        .handle_server_response(&rx_resp, &[0x55; 32])
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let _ = guest_sock
        .send_xqf2_packet(relay_addr, 5, FRAG_COOKIES, &auth_wire)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let rx_auth = recv_reassembled_xqf2(host_sock, host_reasm, now)?;
    let host_est = pending
        .finalize_client_auth(&rx_auth)
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;

    if host_est.transcript_hash != guest_est.transcript_hash {
        return Err(AdapterError::MeshProtocol(
            "PQ handshake transcript hash mismatch".to_string(),
        ));
    }
    Ok((host_est, guest_est))
}

fn prewarm_ascii_atlas(atlas: &mut FontAtlas, font_size_px: f32) {
    for b in 33u8..=126 {
        let _ = atlas.get_or_pack_5x7(char::from(b), font_size_px, true);
    }
}

fn build_demo_scene(engine: &mut UiEngine, viewport: [u32; 2]) -> UiFrameOutput {
    engine.build_frame(viewport, 1.0, |ui| {
        ui.panel(
            "wan_root",
            Style::fill().bg(0x1819_26FF).pad(10.0).gap(8.0),
            |ui| {
                ui.row(
                    Style::fill_x()
                        .bg(0x2427_3AFF)
                        .radius(6.0)
                        .border(1.0, 0x494D_64FF)
                        .pad(6.0)
                        .gap(8.0),
                    |ui| {
                        ui.label("WAN Relay Live Share");
                        ui.spacer();
                        let _ = ui.button("PQ");
                    },
                );
                ui.panel(
                    "wan_card",
                    Style::card().fixed(180.0, 72.0).pad(8.0),
                    |ui| {
                        ui.label_styled("End-to-End Encrypted", 14.0, 0xA6DA_95FF);
                    },
                );
            },
        );
    })
}

fn exchange_scene_and_verify_parity(
    link: &mut RelayedPqLink,
    host: &mut HostShareController,
    guest: &mut GuestShareController,
    now: Instant,
) -> Result<(u64, u64), AdapterError> {
    let viewport = [256u32, 160u32];
    let mut host_engine = UiEngine::new();
    prewarm_ascii_atlas(host_engine.font_atlas_mut(), 14.0);
    let host_output = build_demo_scene(&mut host_engine, viewport);

    let mut host_surface = PersistentCpuSurface::new(viewport[0], viewport[1]);
    let _ = host_engine.rasterize_tier_c_persistent(&mut host_surface, &host_output);
    let host_frame_hash = golden_frame_fnv1a(host_surface.pixels_rgba8());

    let scene_frame = host.publish_scene_frame(viewport, &host_output);
    let _ = link.host_send_ursdp(&scene_frame, now)?;

    let rx_scene = link.guest_recv_ursdp(now)?;
    let mut guest_atlas = FontAtlas::new();
    prewarm_ascii_atlas(&mut guest_atlas, 14.0);
    let guest_slug = SlugScene::new();

    let GuestShareAction::RenderedScene { frame_hash, .. } =
        guest.apply_host_frame(rx_scene, &guest_atlas, &guest_slug)
    else {
        return Err(AdapterError::MeshProtocol(
            "guest did not render relayed scene frame".to_string(),
        ));
    };

    Ok((host_frame_hash, frame_hash))
}

fn exchange_crdt_and_model_twin(
    link: &mut RelayedPqLink,
    host: &mut HostShareController,
    guest: &GuestShareController,
    now: Instant,
) -> Result<String, AdapterError> {
    let mut host_crdt = CrdtModelTwinReplica::new(link.host_key_id);
    let mut guest_crdt = CrdtModelTwinReplica::new(link.guest_key_id);

    let buffer_id = "wan/shared_doc.rs";
    let host_stamp = host_crdt.local_edit(buffer_id, "host-initial-draft");
    let _ = guest_crdt.merge_delta(buffer_id, host_stamp, "host-initial-draft");
    let guest_stamp = guest_crdt.local_edit(buffer_id, "wan-relayed-crdt-converged");

    let edit_frame = guest.build_model_twin_edit(
        1,
        host.state().focus_epoch,
        buffer_id.to_string(),
        "wan-relayed-crdt-converged".to_string(),
    );
    let _ = link.guest_send_ursdp(&edit_frame, now)?;

    let rx_edit = link.host_recv_ursdp(now)?;
    let remote_principal = Principal::new(
        link.guest_key_id,
        2,
        InputOrigin::RemotePeer {
            peer_key_id: link.guest_key_id,
        },
        AgentGrantFlags::WRITE_FS,
    );

    let HostShareAction::AppliedBufferEdit { .. } =
        host.handle_remote_frame(remote_principal, rx_edit)
    else {
        return Err(AdapterError::MeshProtocol(
            "host rejected authorized remote ModelTwin edit".to_string(),
        ));
    };

    let converged_text = host
        .state()
        .buffers
        .get(buffer_id)
        .cloned()
        .unwrap_or_default();
    let _ = host_crdt.merge_delta(buffer_id, guest_stamp, converged_text.as_str());

    if host_crdt.buffers() != guest_crdt.buffers() {
        return Err(AdapterError::MeshProtocol(
            "CRDT replicas failed to converge across WAN relay".to_string(),
        ));
    }
    Ok(converged_text)
}

fn verify_relayed_kill_switch_cutoff(
    link: &mut RelayedPqLink,
    host: &mut HostShareController,
    guest: &mut GuestShareController,
    now: Instant,
) -> Result<(bool, bool), AdapterError> {
    let notice = host.trigger_esc_kill_switch();
    let _ = link.host_send_ursdp(&notice, now)?;

    let rx_notice = link.guest_recv_ursdp(now)?;
    let atlas = FontAtlas::new();
    let slug = SlugScene::new();
    let GuestShareAction::HostKillSwitchDisconnected { .. } =
        guest.apply_host_frame(rx_notice, &atlas, &slug)
    else {
        return Err(AdapterError::MeshProtocol(
            "guest did not disconnect on KillSwitchNotice".to_string(),
        ));
    };

    // Confirm post-revoke remote edit is unconditionally rejected on host.
    let blocked_edit = guest.build_model_twin_edit(
        2,
        host.state().focus_epoch,
        "wan/shared_doc.rs".to_string(),
        "post-kill-switch-edit".to_string(),
    );
    let _ = link.guest_send_ursdp(&blocked_edit, now)?;
    let rx_blocked = link.host_recv_ursdp(now)?;
    let remote_principal = Principal::new(
        link.guest_key_id,
        2,
        InputOrigin::RemotePeer {
            peer_key_id: link.guest_key_id,
        },
        AgentGrantFlags::WRITE_FS,
    );
    let outcome = host.handle_remote_frame(remote_principal, rx_blocked);
    if outcome != HostShareAction::RejectedByKillSwitch {
        return Err(AdapterError::MeshProtocol(
            "host failed to reject post-kill-switch remote edit".to_string(),
        ));
    }

    Ok((host.kill_switch().is_revoked(), guest.is_disconnected()))
}

/// Runs a complete loopback WAN-relayed post-quantum URSDP live-sharing session.
///
/// Validates `ticket`, spawns a blind [`WanRelayBroker`] on `127.0.0.1:0`, executes the
/// 4-flight PQ handshake over `XQF2`, transfers retained UI scenes and CRDT `ModelTwin`
/// edits over `XQF3` with bit-exact pixel parity, and verifies `Esc` [`HostKillSwitch`]
/// remote cutoff.
pub fn run_wan_relayed_dual_place_session(
    ticket: &WanRelayTicket,
) -> Result<WanShareReceipt, AdapterError> {
    let encoded_ticket = ticket.encode_ticket();
    let _validated = WanRelayTicket::parse_ticket(&encoded_ticket)?;

    let host_sock = MeshUdpSocket::bind_dual_stack(SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let guest_sock = MeshUdpSocket::bind_dual_stack(SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let host_addr = host_sock
        .local_addr()
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;
    let guest_addr = guest_sock
        .local_addr()
        .map_err(|err| AdapterError::MeshProtocol(err.to_string()))?;

    let mut broker = WanRelayBroker::bind()?;
    broker.register_peer(host_addr);
    broker.register_peer(guest_addr);
    let relay_addr = broker.local_addr();
    broker.start()?;

    let now = Instant::now();
    let mut link = RelayedPqLink::establish(host_sock, guest_sock, relay_addr, now)?;
    let mut host = HostShareController::new(TRANSFER_SECRET);
    let mut guest = GuestShareController::new(link.guest_key_id, 256, 160);

    let (host_frame_hash, guest_frame_hash) =
        exchange_scene_and_verify_parity(&mut link, &mut host, &mut guest, now)?;
    let crdt_converged_text = exchange_crdt_and_model_twin(&mut link, &mut host, &guest, now)?;
    let (kill_switch_revoked, guest_disconnected) =
        verify_relayed_kill_switch_cutoff(&mut link, &mut host, &mut guest, now)?;

    let unencrypted_seen = broker.unencrypted_ursdp_seen();
    let relayed_datagrams = broker.stop();
    if unencrypted_seen != 0 {
        return Err(AdapterError::MeshProtocol(
            "relay broker observed unencrypted URSDP magic bytes".to_string(),
        ));
    }

    Ok(WanShareReceipt {
        ticket: encoded_ticket,
        relayed_datagrams,
        host_frame_hash,
        guest_frame_hash,
        pixel_parity: host_frame_hash == guest_frame_hash,
        crdt_converged_text,
        kill_switch_revoked,
        guest_disconnected,
    })
}
