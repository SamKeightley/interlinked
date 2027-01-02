//! Grand end-to-end dual-place URSDP live-sharing integration test:
//! 1. Real 4-flight post-quantum `HandshakePacketV4` over loopback `MeshUdpSocket::bind_dual_stack`
//!    + `XQF2` fragments + `Reassembler` -> live `Session` on both Host and Remote Peer.
//! 2. Host builds a multi-primitive retained UI frame (`UiEngine`), renders to its local
//!    `PersistentCpuSurface`, seals `RetainedScene` + `Presence` over PQ `XQF3` UDP, and Remote
//!    Peer renders onto its own independent `PersistentCpuSurface` with **bit-exact**
//!    `golden_frame_fnv1a` pixel equality.
//! 3. Remote Peer sends `ModelTwin` over PQ `XQF3` UDP -> Host enforces `HostKillSwitch` +
//!    `PolicyGate` (admitting authorized buffer mutation while rejecting hardware-local-only
//!    command execution from `RemotePeer`).
//! 4. Host mints a `FocusEpoch`-bound single-use `TransferCapability` (redeem once OK, replay
//!    rejected) and fires `trigger_esc_kill_switch()` -> immediately blocking subsequent remote
//!    `ModelTwin` & `TransferCapability` actions while preserving `HardwareLocal`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use drongo_mesh::{
    FragReplayWindow, FragmentCookies, MeshUdpSocket, Reassembler, ReassemblyTier,
    derive_xqf3_directional_keys, parse_fragment, verify_authenticated_fragment,
};
use interlinked_crypto::AgilePeerKeypair;
use interlinked_dispatch::{
    AgentGrantFlags, AuthorizedIntent, DispatchError, DispatchState, ExecuteCommandCap,
    InputOrigin, MutateBufferCap, PolicyGate, Principal, reduce_intent,
};
use interlinked_mesh_auth::{
    AntiAmplificationGuard, EstablishedSession, HandshakePacketV4, InitiatorHandshake,
    ResponderHelloStep, RetryCookie, Session, responder_process_client_hello,
};
use interlinked_model::{FocusEpoch, NotifierMask};
use interlinked_surface_proto::{
    HostKillSwitch, ModelTwinDelta, PresenceUpdate, RetainedSceneMirror, SurfaceProtoError,
    TransferAuthority, UrsdpFrame, open_ursdp_frame, seal_ursdp_frame,
};
use mia_ui::{
    FontAtlas, PersistentCpuSurface, SlugScene, Style, UiEngine, UiFrameOutput, golden_frame_fnv1a,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const COOKIE_KEY: [u8; 32] = [0xD4; 32];
const FRAG_COOKIES: FragmentCookies = FragmentCookies {
    echo: [0x1A; 8],
    ret: [0x2B; 8],
};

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

    fn recv_packet(&mut self, sock: &MeshUdpSocket, now: Instant) -> TestResult<Vec<u8>> {
        loop {
            let (dgram, src) = sock.recv_from()?;
            let Some(parsed) = parse_fragment(&dgram) else {
                return Ok(dgram);
            };
            if !verify_authenticated_fragment(&dgram, &self.frag_key) {
                return Err("XQF3 MAC verification failed".into());
            }
            if self.replay.is_replayed(parsed.message_id) {
                return Err("XQF3 message_id replayed".into());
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

struct LiveLink {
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
    peer_key_id: [u8; 32],
    next_msg_id: u64,
}

impl LiveLink {
    fn establish(now: Instant) -> TestResult<Self> {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let host_sock = MeshUdpSocket::bind_dual_stack(bind_addr)?;
        let peer_sock = MeshUdpSocket::bind_dual_stack(bind_addr)?;
        let host_addr = host_sock.local_addr()?;
        let peer_addr = peer_sock.local_addr()?;

        let (host_est, peer_est, peer_key_id) =
            run_pq_xqf2_handshake(&host_sock, &peer_sock, (host_addr, peer_addr), now)?;
        let transcript = host_est.transcript_hash;
        let host_sess = host_est.into_live_session(now);
        let peer_sess = peer_est.into_live_session(now);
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
            peer_key_id,
            next_msg_id: 100,
        })
    }

    fn alloc_msg_id(&mut self) -> u64 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        id
    }

    fn host_send_ursdp(&mut self, frame: &UrsdpFrame, now: Instant) -> TestResult<usize> {
        let sealed = seal_ursdp_frame(frame, &mut self.host_sess, now)?;
        let msg_id = self.alloc_msg_id();
        Ok(self.host_sock.send_xqf3_packet(
            self.peer_addr,
            msg_id,
            &self.host_to_peer_key,
            &sealed,
        )?)
    }

    fn peer_recv_ursdp(&mut self, now: Instant) -> TestResult<UrsdpFrame> {
        let pkt = self.peer_rx.recv_packet(&self.peer_sock, now)?;
        Ok(open_ursdp_frame(&pkt, &mut self.peer_sess, now)?)
    }

    fn peer_send_ursdp(&mut self, frame: &UrsdpFrame, now: Instant) -> TestResult<usize> {
        let sealed = seal_ursdp_frame(frame, &mut self.peer_sess, now)?;
        let msg_id = self.alloc_msg_id();
        Ok(self.peer_sock.send_xqf3_packet(
            self.host_addr,
            msg_id,
            &self.peer_to_host_key,
            &sealed,
        )?)
    }

    fn host_recv_ursdp(&mut self, now: Instant) -> TestResult<UrsdpFrame> {
        let pkt = self.host_rx.recv_packet(&self.host_sock, now)?;
        Ok(open_ursdp_frame(&pkt, &mut self.host_sess, now)?)
    }
}

fn recv_reassembled_xqf2(
    sock: &MeshUdpSocket,
    reassembler: &mut Reassembler,
    now: Instant,
) -> TestResult<Vec<u8>> {
    loop {
        let (dgram, src) = sock.recv_from()?;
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
) -> TestResult<RetryCookie> {
    let (host_sock, peer_sock) = socks;
    let (host_addr, peer_addr) = addrs;
    let (budget, host_reasm, peer_reasm) = state;
    let peer_ep = peer_addr.to_string().into_bytes();

    let hello1 = initiator.build_client_hello(None, 0);
    let _ = peer_sock.send_xqf2_packet(host_addr, 1, FRAG_COOKIES, &hello1)?;
    let rx_hello1 = recv_reassembled_xqf2(host_sock, host_reasm, now)?;

    let ResponderHelloStep::SendRetry(retry_wire) = responder_process_client_hello(
        host_kp,
        &COOKIE_KEY,
        &peer_ep,
        (10, 1),
        (&[0xE5; 32], &[0xF6; 32]),
        budget,
        &rx_hello1,
    )?
    else {
        return Err("expected ServerRetry on initial ClientHello".into());
    };
    let _ = host_sock.send_xqf2_packet(peer_addr, 2, FRAG_COOKIES, &retry_wire)?;
    let rx_retry = recv_reassembled_xqf2(peer_sock, peer_reasm, now)?;
    let HandshakePacketV4::ServerRetry { cookie, .. } = HandshakePacketV4::decode(&rx_retry)?
    else {
        return Err("expected decoded ServerRetry".into());
    };
    Ok(cookie)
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
) -> TestResult<(EstablishedSession, EstablishedSession)> {
    let (host_sock, peer_sock) = socks;
    let (host_addr, peer_addr) = addrs;
    let (budget, host_reasm, peer_reasm) = state;
    let peer_ep = peer_addr.to_string().into_bytes();

    let hello2 = initiator.build_client_hello(Some(cookie), 0);
    let _ = peer_sock.send_xqf2_packet(host_addr, 3, FRAG_COOKIES, &hello2)?;
    let rx_hello2 = recv_reassembled_xqf2(host_sock, host_reasm, now)?;

    let ResponderHelloStep::SendResponse {
        wire: resp_wire,
        pending,
    } = responder_process_client_hello(
        host_kp,
        &COOKIE_KEY,
        &peer_ep,
        (10, 1),
        (&[0xE5; 32], &[0xF6; 32]),
        budget,
        &rx_hello2,
    )?
    else {
        return Err("expected ServerResponse after valid RetryCookie".into());
    };
    let _ = host_sock.send_xqf2_packet(peer_addr, 4, FRAG_COOKIES, &resp_wire)?;
    let rx_resp = recv_reassembled_xqf2(peer_sock, peer_reasm, now)?;

    let (auth_wire, peer_est) = initiator.handle_server_response(&rx_resp, &[0x55; 32])?;
    let _ = peer_sock.send_xqf2_packet(host_addr, 5, FRAG_COOKIES, &auth_wire)?;
    let rx_auth = recv_reassembled_xqf2(host_sock, host_reasm, now)?;
    let host_est = pending.finalize_client_auth(&rx_auth)?;
    assert_eq!(host_est.transcript_hash, peer_est.transcript_hash);
    Ok((host_est, peer_est))
}

fn run_pq_xqf2_handshake(
    host_sock: &MeshUdpSocket,
    peer_sock: &MeshUdpSocket,
    addrs: (SocketAddr, SocketAddr),
    now: Instant,
) -> TestResult<(EstablishedSession, EstablishedSession, [u8; 32])> {
    let peer_kp = AgilePeerKeypair::from_seed(&[0xA1; 32]);
    let peer_key_id = peer_kp.identity().key_id;
    let host_kp = AgilePeerKeypair::from_seed(&[0xB2; 32]);
    let initiator = InitiatorHandshake::new(peer_kp, [0xC3; 32]);
    let mut budget = AntiAmplificationGuard::new();
    let mut host_reasm = Reassembler::new();
    let mut peer_reasm = Reassembler::new();

    let cookie = handshake_flights_1_2(
        (host_sock, peer_sock),
        addrs,
        &initiator,
        &host_kp,
        (&mut budget, &mut host_reasm, &mut peer_reasm),
        now,
    )?;
    let (host_est, peer_est) = handshake_flights_3_4(
        (host_sock, peer_sock),
        addrs,
        &initiator,
        &host_kp,
        cookie,
        (&mut budget, &mut host_reasm, &mut peer_reasm),
        now,
    )?;
    Ok((host_est, peer_est, peer_key_id))
}

fn prewarm_ascii_atlas(atlas: &mut FontAtlas, font_size_px: f32) {
    for b in 33u8..=126 {
        let _ = atlas.get_or_pack_5x7(char::from(b), font_size_px, true);
    }
}

fn build_host_demo_frame(engine: &mut UiEngine, viewport: [u32; 2]) -> UiFrameOutput {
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
                        let _ = ui.button("Sync");
                    },
                );
                ui.row(Style::fill().gap(10.0), |ui| {
                    ui.panel(
                        "left_card",
                        Style::card()
                            .fixed(136.0, 96.0)
                            .pad(10.0)
                            .shadow(6.0, 1.0, 0x0000_0077),
                        |ui| {
                            ui.label_styled("Host Twin", 14.0, 0xA6DA_95FF);
                            ui.panel(
                                "accent_bar",
                                Style::default()
                                    .fixed(96.0, 18.0)
                                    .bg(0x8AAD_F4FF)
                                    .radius(4.0),
                                |_| {},
                            );
                        },
                    );
                    ui.panel(
                        "right_card",
                        Style::card()
                            .fixed(136.0, 96.0)
                            .bg(0x1E20_30FF)
                            .border(2.0, 0xF5A9_7FFF)
                            .pad(10.0),
                        |ui| {
                            ui.label_styled("Peer Mirror", 14.0, 0xF5A9_7FFF);
                        },
                    );
                });
            },
        );
    })
}

fn verify_scene_and_presence_parity(link: &mut LiveLink, now: Instant) -> TestResult {
    let viewport = [320u32, 200u32];
    let mut host_engine = UiEngine::new();
    prewarm_ascii_atlas(host_engine.font_atlas_mut(), 14.0);
    let host_output = build_host_demo_frame(&mut host_engine, viewport);
    assert!(!host_output.skipped_idle);
    assert!(!host_output.opaque_instances.is_empty());
    assert!(!host_output.alpha_instances.is_empty());

    let mut host_surface = PersistentCpuSurface::new(viewport[0], viewport[1]);
    let host_painted = host_engine.rasterize_tier_c_persistent(&mut host_surface, &host_output);
    assert!(!host_painted.is_empty());
    let host_hash = golden_frame_fnv1a(host_surface.pixels_rgba8());

    let mirror = RetainedSceneMirror::from_ui_frame(1, viewport, &host_output);
    let sent_dgrams = link.host_send_ursdp(&UrsdpFrame::RetainedScene(mirror), now)?;
    assert!(sent_dgrams >= 1);

    let presence = PresenceUpdate {
        peer_key_id: link.peer_key_id,
        cursor_px: [142.5, 68.0],
        focused_label: "left_card".to_string(),
        viewport_px: viewport,
    };
    let _ = link.host_send_ursdp(&UrsdpFrame::Presence(presence.clone()), now)?;

    let UrsdpFrame::RetainedScene(rx_scene) = link.peer_recv_ursdp(now)? else {
        return Err("expected RetainedScene frame on remote peer".into());
    };
    let UrsdpFrame::Presence(rx_presence) = link.peer_recv_ursdp(now)? else {
        return Err("expected Presence frame on remote peer".into());
    };
    assert_eq!(rx_presence, presence);

    let mut peer_surface =
        PersistentCpuSurface::new(rx_scene.viewport_px[0], rx_scene.viewport_px[1]);
    let mut peer_atlas = FontAtlas::new();
    prewarm_ascii_atlas(&mut peer_atlas, 14.0);
    let peer_slug = SlugScene::new();
    let peer_output = rx_scene.to_ui_frame_output();
    let peer_painted = peer_surface.render_frame(&peer_output, &peer_atlas, &peer_slug);
    assert!(!peer_painted.is_empty());

    let peer_hash = golden_frame_fnv1a(peer_surface.pixels_rgba8());
    assert_eq!(peer_hash, host_hash);
    assert_eq!(peer_surface.pixels_rgba8(), host_surface.pixels_rgba8());
    Ok(())
}

fn verify_remote_model_twin_and_policy(
    link: &mut LiveLink,
    dispatch_state: &mut DispatchState,
    kill_switch: &HostKillSwitch,
    now: Instant,
) -> TestResult {
    let remote_origin = InputOrigin::RemotePeer {
        peer_key_id: link.peer_key_id,
    };
    let delta = ModelTwinDelta {
        seq: 1,
        focus_epoch: dispatch_state.focus_epoch,
        buffer_id: "collab/scene.rs".to_string(),
        text: "pub const MIRRORED: bool = true;".to_string(),
        origin: remote_origin,
    };
    let _ = link.peer_send_ursdp(&UrsdpFrame::ModelTwin(delta), now)?;

    let UrsdpFrame::ModelTwin(rx_delta) = link.host_recv_ursdp(now)? else {
        return Err("expected ModelTwin frame on host".into());
    };
    kill_switch.check_remote_allowed(rx_delta.origin)?;

    let remote_principal = Principal::new(
        link.peer_key_id,
        3,
        rx_delta.origin,
        AgentGrantFlags::WRITE_FS | AgentGrantFlags::GUEST_EXEC,
    );
    let denied_cmd = PolicyGate::authorize_mutation_with_grants::<ExecuteCommandCap>(
        remote_principal,
        2,
        true,
        AgentGrantFlags::GUEST_EXEC,
    );
    assert_eq!(denied_cmd, Err(DispatchError::RemoteOriginForbidden));

    let buf_auth = PolicyGate::authorize_mutation::<MutateBufferCap>(remote_principal, 2, false)?;
    let (_, _, mask) = reduce_intent(
        dispatch_state,
        AuthorizedIntent::UpsertBufferText {
            auth: buf_auth,
            buffer_id: rx_delta.buffer_id,
            text: rx_delta.text,
        },
    )?;
    assert_eq!(mask, NotifierMask::ND_BUFFER);
    assert_eq!(
        dispatch_state
            .buffers
            .get("collab/scene.rs")
            .map(String::as_str),
        Some("pub const MIRRORED: bool = true;")
    );
    Ok(())
}

fn verify_transfer_cap_and_kill_switch(
    link: &mut LiveLink,
    focus_epoch: FocusEpoch,
    kill_switch: &mut HostKillSwitch,
    now: Instant,
) -> TestResult {
    let mut authority = TransferAuthority::new([0x7E; 32]);
    let cap_1 = authority.mint(focus_epoch, 4_096);
    authority.redeem_once(&cap_1, focus_epoch, 1_024, kill_switch)?;
    assert_eq!(
        authority.redeem_once(&cap_1, focus_epoch, 1_024, kill_switch),
        Err(SurfaceProtoError::TransferAlreadyRedeemed)
    );

    let cap_2 = authority.mint(focus_epoch, 4_096);
    let revoked_at = kill_switch.trigger_esc_kill_switch();
    let notice = UrsdpFrame::KillSwitchNotice {
        revoked_at_epoch: revoked_at,
    };
    let _ = link.host_send_ursdp(&notice, now)?;
    assert_eq!(link.peer_recv_ursdp(now)?, notice);

    let blocked_delta = ModelTwinDelta {
        seq: 2,
        focus_epoch,
        buffer_id: "collab/scene.rs".to_string(),
        text: "unauthorized post-revoke edit".to_string(),
        origin: InputOrigin::RemotePeer {
            peer_key_id: link.peer_key_id,
        },
    };
    let _ = link.peer_send_ursdp(&UrsdpFrame::ModelTwin(blocked_delta), now)?;
    let UrsdpFrame::ModelTwin(rx_blocked) = link.host_recv_ursdp(now)? else {
        return Err("expected post-revoke ModelTwin frame on host".into());
    };

    assert_eq!(
        kill_switch.check_remote_allowed(rx_blocked.origin),
        Err(SurfaceProtoError::KillSwitchActive)
    );
    assert_eq!(
        authority.redeem_once(&cap_2, focus_epoch, 256, kill_switch),
        Err(SurfaceProtoError::KillSwitchActive)
    );
    kill_switch.check_remote_allowed(InputOrigin::HardwareLocal)?;
    Ok(())
}

#[test]
fn dual_place_live_sharing_end_to_end_pq_udp_pixel_parity_and_kill_switch() -> TestResult {
    let now = Instant::now();
    let mut link = LiveLink::establish(now)?;

    verify_scene_and_presence_parity(&mut link, now)?;

    let mut kill_switch = HostKillSwitch::new();
    let mut dispatch_state = DispatchState::new();
    dispatch_state.focus_epoch = FocusEpoch::new(5);

    verify_remote_model_twin_and_policy(&mut link, &mut dispatch_state, &kill_switch, now)?;
    verify_transfer_cap_and_kill_switch(
        &mut link,
        dispatch_state.focus_epoch,
        &mut kill_switch,
        now,
    )?;
    Ok(())
}
