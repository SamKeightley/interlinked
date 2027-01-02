//! Live loopback dual-stack UDP integration test for PQ-authenticated collaborative chat and
//! chunked BLAKE3 file transfers:
//! 1. Real 4-flight post-quantum `HandshakePacketV4` over `MeshUdpSocket::bind_dual_stack`
//!    (`127.0.0.1:0`) + `XQF2` fragments -> live `Session` + `XQF3` directional AEAD UDP channels.
//! 2. Bidirectional encrypted `CollabFrame::Chat` exchange recorded in bounded `CollabSessionState`.
//! 3. Multi-chunk (~6 KiB across 6 chunks) capability-authorized file transfer over PQ `XQF3` UDP:
//!    - Tampered chunk is rejected with `SurfaceProtoError::ChunkHashMismatch`.
//!    - Valid chunks + receiver `FileAck` flow complete with bit-exact reassembly & BLAKE3 root match.
//! 4. `Esc` `HostKillSwitch` activation instantaneously blocks post-revoke chat and file offers.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use drongo_mesh::{
    FragReplayWindow, FragmentCookies, MeshUdpSocket, Reassembler, ReassemblyTier,
    derive_xqf3_directional_keys, parse_fragment, verify_authenticated_fragment,
};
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

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const COOKIE_KEY: [u8; 32] = [0xC9; 32];
const FRAG_COOKIES: FragmentCookies = FragmentCookies {
    echo: [0x31; 8],
    ret: [0x42; 8],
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
}

impl CollabLiveLink {
    fn establish(now: Instant) -> TestResult<Self> {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let host_sock = MeshUdpSocket::bind_dual_stack(bind_addr)?;
        let peer_sock = MeshUdpSocket::bind_dual_stack(bind_addr)?;
        let host_addr = host_sock.local_addr()?;
        let peer_addr = peer_sock.local_addr()?;

        let (host_est, peer_est, host_key_id, peer_key_id) =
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
            host_key_id,
            peer_key_id,
            next_msg_id: 200,
        })
    }

    fn alloc_msg_id(&mut self) -> u64 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        id
    }

    fn host_send_collab(&mut self, frame: &CollabFrame, now: Instant) -> TestResult<usize> {
        let sealed = seal_collab_frame(frame, &mut self.host_sess, now)?;
        let msg_id = self.alloc_msg_id();
        Ok(self.host_sock.send_xqf3_packet(
            self.peer_addr,
            msg_id,
            &self.host_to_peer_key,
            &sealed,
        )?)
    }

    fn peer_recv_collab(&mut self, now: Instant) -> TestResult<CollabFrame> {
        let pkt = self.peer_rx.recv_packet(&self.peer_sock, now)?;
        Ok(open_collab_frame(&pkt, &mut self.peer_sess, now)?)
    }

    fn peer_send_collab(&mut self, frame: &CollabFrame, now: Instant) -> TestResult<usize> {
        let sealed = seal_collab_frame(frame, &mut self.peer_sess, now)?;
        let msg_id = self.alloc_msg_id();
        Ok(self.peer_sock.send_xqf3_packet(
            self.host_addr,
            msg_id,
            &self.peer_to_host_key,
            &sealed,
        )?)
    }

    fn host_recv_collab(&mut self, now: Instant) -> TestResult<CollabFrame> {
        let pkt = self.host_rx.recv_packet(&self.host_sock, now)?;
        Ok(open_collab_frame(&pkt, &mut self.host_sess, now)?)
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
        (20, 1),
        (&[0xD1; 32], &[0xE2; 32]),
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
        (20, 1),
        (&[0xD1; 32], &[0xE2; 32]),
        budget,
        &rx_hello2,
    )?
    else {
        return Err("expected ServerResponse after valid RetryCookie".into());
    };
    let _ = host_sock.send_xqf2_packet(peer_addr, 4, FRAG_COOKIES, &resp_wire)?;
    let rx_resp = recv_reassembled_xqf2(peer_sock, peer_reasm, now)?;

    let (auth_wire, peer_est) = initiator.handle_server_response(&rx_resp, &[0x66; 32])?;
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
) -> TestResult<(EstablishedSession, EstablishedSession, [u8; 32], [u8; 32])> {
    let peer_kp = AgilePeerKeypair::from_seed(&[0x51; 32]);
    let peer_key_id = peer_kp.identity().key_id;
    let host_kp = AgilePeerKeypair::from_seed(&[0x62; 32]);
    let host_key_id = host_kp.identity().key_id;
    let initiator = InitiatorHandshake::new(peer_kp, [0x73; 32]);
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
    Ok((host_est, peer_est, host_key_id, peer_key_id))
}

fn verify_bidirectional_chat(
    link: &mut CollabLiveLink,
    host_state: &mut CollabSessionState,
    peer_state: &mut CollabSessionState,
    focus_epoch: FocusEpoch,
    kill_switch: &HostKillSwitch,
    now: Instant,
) -> TestResult {
    let peer_msg = CollabChatMessage {
        seq: 1,
        sender_key_id: link.peer_key_id,
        timestamp_ms: 1_710_000_000_001,
        channel: "pair-review".to_string(),
        body: "Uploading architecture notes over PQ UDP".to_string(),
    };
    let _ = link.peer_send_collab(&CollabFrame::Chat(peer_msg.clone()), now)?;
    let rx_on_host = link.host_recv_collab(now)?;
    assert_eq!(
        host_state.ingest_remote_frame(rx_on_host, focus_epoch, kill_switch)?,
        CollabEvent::ChatRecorded {
            seq: 1,
            channel: "pair-review".to_string(),
        }
    );
    assert_eq!(host_state.chat_history().back(), Some(&peer_msg));

    let host_reply = CollabChatMessage {
        seq: 2,
        sender_key_id: link.host_key_id,
        timestamp_ms: 1_710_000_000_050,
        channel: "pair-review".to_string(),
        body: "Capability minted; ready for 6 KiB transfer".to_string(),
    };
    let _ = link.host_send_collab(&CollabFrame::Chat(host_reply.clone()), now)?;
    let rx_on_peer = link.peer_recv_collab(now)?;
    let peer_ks = HostKillSwitch::new();
    assert_eq!(
        peer_state.ingest_remote_frame(rx_on_peer, focus_epoch, &peer_ks)?,
        CollabEvent::ChatRecorded {
            seq: 2,
            channel: "pair-review".to_string(),
        }
    );
    assert_eq!(peer_state.chat_history().back(), Some(&host_reply));
    Ok(())
}

fn verify_chunked_file_transfer_and_tamper_rejection(
    link: &mut CollabLiveLink,
    host_state: &mut CollabSessionState,
    peer_state: &mut CollabSessionState,
    focus_epoch: FocusEpoch,
    kill_switch: &HostKillSwitch,
    now: Instant,
) -> TestResult {
    let payload: Vec<u8> = (0..6_000u32)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
        .collect();
    let root_blake3 = blake3_hash(&payload);
    let transfer_id = 77u64;
    let chunk_size = 1_024usize;
    let chunks = build_file_chunks(transfer_id, &payload, chunk_size)?;
    assert_eq!(chunks.len(), 6);

    let cap = host_state.mint_transfer_cap(focus_epoch, 8_192);
    let offer = FileOffer {
        transfer_id,
        filename: "release_notes_v3.bin".to_string(),
        total_bytes: payload.len() as u64,
        chunk_size: chunk_size as u32,
        root_blake3,
        cap,
    };

    let _ = link.peer_send_collab(&CollabFrame::FileOffer(offer), now)?;
    let rx_offer = link.host_recv_collab(now)?;
    assert_eq!(
        host_state.ingest_remote_frame(rx_offer, focus_epoch, kill_switch)?,
        CollabEvent::FileAccepted {
            transfer_id,
            filename: "release_notes_v3.bin".to_string(),
        }
    );

    // Send a tampered copy of chunk 2 over live encrypted UDP and confirm host rejects it.
    let mut tampered_chunk = chunks[2].clone();
    tampered_chunk.data[17] ^= 0xA5;
    let _ = link.peer_send_collab(&CollabFrame::FileChunk(tampered_chunk), now)?;
    let rx_tampered = link.host_recv_collab(now)?;
    assert_eq!(
        host_state.ingest_remote_frame(rx_tampered, focus_epoch, kill_switch),
        Err(SurfaceProtoError::ChunkHashMismatch {
            transfer_id,
            chunk_index: 2,
        })
    );

    // Stream all 6 authentic chunks over live PQ XQF3 UDP and exchange FileAck frames.
    let peer_ks = HostKillSwitch::new();
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let _ = link.peer_send_collab(&CollabFrame::FileChunk(chunk), now)?;
        let rx_chunk = link.host_recv_collab(now)?;
        let event = host_state.ingest_remote_frame(rx_chunk, focus_epoch, kill_switch)?;

        let ack = match event {
            CollabEvent::FileChunkAccepted {
                transfer_id: tid,
                next_chunk_index,
            } => {
                assert_eq!(tid, transfer_id);
                assert_eq!(next_chunk_index, (idx + 1) as u32);
                FileAck {
                    transfer_id: tid,
                    next_chunk_index,
                    verified_root: false,
                }
            }
            CollabEvent::FileCompleted {
                transfer_id: tid,
                filename,
                total_bytes,
                root_blake3: verified_hash,
            } => {
                assert_eq!(idx, 5);
                assert_eq!(tid, transfer_id);
                assert_eq!(filename, "release_notes_v3.bin");
                assert_eq!(total_bytes, payload.len());
                assert_eq!(verified_hash, root_blake3);
                FileAck {
                    transfer_id: tid,
                    next_chunk_index: 6,
                    verified_root: true,
                }
            }
            other => return Err(format!("unexpected chunk event: {other:?}").into()),
        };

        let _ = link.host_send_collab(&CollabFrame::FileAck(ack), now)?;
        let rx_ack = link.peer_recv_collab(now)?;
        assert_eq!(
            peer_state.ingest_remote_frame(rx_ack, focus_epoch, &peer_ks)?,
            CollabEvent::FileAckReceived(ack)
        );
    }

    let completed = host_state
        .completed_file(transfer_id)
        .ok_or("completed file missing on host")?;
    assert_eq!(completed.filename, "release_notes_v3.bin");
    assert_eq!(completed.root_blake3, root_blake3);
    assert_eq!(completed.bytes, payload);
    assert!(host_state.incoming_transfers().is_empty());
    Ok(())
}

fn verify_kill_switch_instant_cutoff(
    link: &mut CollabLiveLink,
    host_state: &mut CollabSessionState,
    focus_epoch: FocusEpoch,
    kill_switch: &mut HostKillSwitch,
    now: Instant,
) -> TestResult {
    let cap_post = host_state.mint_transfer_cap(focus_epoch, 2_048);
    let chat_count_before = host_state.chat_history().len();
    let revoked_epoch = kill_switch.trigger_esc_kill_switch();
    assert_eq!(revoked_epoch, 1);

    let post_chat = CollabFrame::Chat(CollabChatMessage {
        seq: 99,
        sender_key_id: link.peer_key_id,
        timestamp_ms: 1_710_000_009_999,
        channel: "pair-review".to_string(),
        body: "should be blocked by Esc kill-switch".to_string(),
    });
    let _ = link.peer_send_collab(&post_chat, now)?;
    let rx_post_chat = link.host_recv_collab(now)?;
    assert_eq!(
        host_state.ingest_remote_frame(rx_post_chat, focus_epoch, kill_switch)?,
        CollabEvent::RejectedByKillSwitch
    );
    assert_eq!(host_state.chat_history().len(), chat_count_before);

    let post_offer = CollabFrame::FileOffer(FileOffer {
        transfer_id: 88,
        filename: "blocked_after_esc.bin".to_string(),
        total_bytes: 64,
        chunk_size: 64,
        root_blake3: blake3_hash(&[0xBB; 64]),
        cap: cap_post,
    });
    let _ = link.peer_send_collab(&post_offer, now)?;
    let rx_post_offer = link.host_recv_collab(now)?;
    assert_eq!(
        host_state.ingest_remote_frame(rx_post_offer, focus_epoch, kill_switch)?,
        CollabEvent::RejectedByKillSwitch
    );
    assert!(host_state.incoming_transfers().is_empty());
    Ok(())
}

#[test]
fn collab_chat_and_chunked_blake3_file_transfer_over_live_pq_udp() -> TestResult {
    let now = Instant::now();
    let mut link = CollabLiveLink::establish(now)?;
    let focus_epoch = FocusEpoch::new(7);
    let mut kill_switch = HostKillSwitch::new();
    let mut host_state = CollabSessionState::new([0x9A; 32]);
    let mut peer_state = CollabSessionState::new([0x8B; 32]);

    verify_bidirectional_chat(
        &mut link,
        &mut host_state,
        &mut peer_state,
        focus_epoch,
        &kill_switch,
        now,
    )?;
    verify_chunked_file_transfer_and_tamper_rejection(
        &mut link,
        &mut host_state,
        &mut peer_state,
        focus_epoch,
        &kill_switch,
        now,
    )?;
    verify_kill_switch_instant_cutoff(
        &mut link,
        &mut host_state,
        focus_epoch,
        &mut kill_switch,
        now,
    )?;
    Ok(())
}
