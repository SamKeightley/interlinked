//! Live UDP datagram transport for Drongo Mesh `WireFrame`, `XQF2`/`XQF3` fragmented packets,
//! dual-stack socket binding, LAN beacons, STUN probes, and `HandshakePacketV4` exchange.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use interlinked_crypto::AgilePeerKeypair;
use interlinked_mesh_auth::InitiatorHandshake;
use interlinked_sandbox::dual_stack_udp::bind_dual_stack_udp;

use crate::MeshError;
use crate::fragments::{
    FragmentCookies, fragment_packet_xqf2, fragment_packet_xqf3, wire_peer_addr,
};
use crate::stun_dht::{
    DEFAULT_STUN_ENDPOINT, LanBeacon, build_stun_binding_request, parse_stun_binding_response,
};
use crate::wire::WireFrame;

const DEFAULT_IO_TIMEOUT: Duration = Duration::from_millis(750);
const MAX_DATAGRAM: usize = 65_507;

/// Bound UDP socket used for loopback tests, LAN beacons, STUN probes, and fragmented mesh I/O.
pub struct MeshUdpSocket {
    socket: UdpSocket,
    is_ipv6: bool,
}

impl MeshUdpSocket {
    /// Binds an ephemeral IPv4 loopback socket with a short read timeout.
    pub fn bind_loopback() -> Result<Self, MeshError> {
        Self::bind("127.0.0.1:0")
    }

    /// Binds `addr` and applies the default mesh I/O timeout.
    pub fn bind(addr: &str) -> Result<Self, MeshError> {
        let socket = UdpSocket::bind(addr).map_err(|e| MeshError::Io(e.to_string()))?;
        Self::configure_socket(socket)
    }

    /// Binds `addr` using dual-stack IPv6 (`IPV6_V6ONLY = 0` when IPv6) with best-effort
    /// `16 MiB -> 8 MiB -> 4 MiB -> 1 MiB` kernel socket buffer sizing.
    pub fn bind_dual_stack(addr: SocketAddr) -> Result<Self, MeshError> {
        let socket = bind_dual_stack_udp(addr).map_err(|e| MeshError::Io(e.to_string()))?;
        Self::configure_socket(socket)
    }

    fn configure_socket(socket: UdpSocket) -> Result<Self, MeshError> {
        socket
            .set_read_timeout(Some(DEFAULT_IO_TIMEOUT))
            .map_err(|e| MeshError::Io(e.to_string()))?;
        socket
            .set_write_timeout(Some(DEFAULT_IO_TIMEOUT))
            .map_err(|e| MeshError::Io(e.to_string()))?;
        let is_ipv6 = socket
            .local_addr()
            .map_err(|e| MeshError::Io(e.to_string()))?
            .is_ipv6();
        Ok(Self { socket, is_ipv6 })
    }

    /// Returns the local socket address after bind.
    pub fn local_addr(&self) -> Result<SocketAddr, MeshError> {
        self.socket
            .local_addr()
            .map_err(|e| MeshError::Io(e.to_string()))
    }

    /// Sends raw datagram bytes to `dest` (mapping IPv4 peers for dual-stack IPv6 sockets).
    pub fn send_to(&self, dest: SocketAddr, bytes: &[u8]) -> Result<usize, MeshError> {
        let wire_dest = wire_peer_addr(self.is_ipv6, dest);
        self.socket
            .send_to(bytes, wire_dest)
            .map_err(|e| MeshError::Io(e.to_string()))
    }

    /// Receives one datagram, returning payload bytes and the sender address.
    pub fn recv_from(&self) -> Result<(Vec<u8>, SocketAddr), MeshError> {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let (n, src) = self
            .socket
            .recv_from(&mut buf)
            .map_err(|e| MeshError::Io(e.to_string()))?;
        buf.truncate(n);
        Ok((buf, src))
    }

    /// Fragments (when `packet.len() > 1,200 B`) and transmits `packet` as `XQF2` cookie-bearing
    /// UDP datagrams, returning the number of datagrams sent.
    pub fn send_xqf2_packet(
        &self,
        dest: SocketAddr,
        message_id: u64,
        cookies: FragmentCookies,
        packet: &[u8],
    ) -> Result<usize, MeshError> {
        let datagrams = fragment_packet_xqf2(message_id, cookies, packet)?;
        let count = datagrams.len();
        for dgram in &datagrams {
            let _ = self.send_to(dest, dgram)?;
        }
        Ok(count)
    }

    /// Fragments (when `packet.len() > 1,200 B`) and transmits `packet` as `XQF3` MAC-authenticated
    /// UDP datagrams, returning the number of datagrams sent.
    pub fn send_xqf3_packet(
        &self,
        dest: SocketAddr,
        message_id: u64,
        frag_key: &[u8; 32],
        packet: &[u8],
    ) -> Result<usize, MeshError> {
        let datagrams = fragment_packet_xqf3(message_id, frag_key, packet)?;
        let count = datagrams.len();
        for dgram in &datagrams {
            let _ = self.send_to(dest, dgram)?;
        }
        Ok(count)
    }

    /// Encodes and sends a [`WireFrame`].
    pub fn send_frame(&self, dest: SocketAddr, frame: &WireFrame) -> Result<(), MeshError> {
        self.send_to(dest, &frame.encode()).map(|_| ())
    }

    /// Receives and decodes one [`WireFrame`] datagram.
    pub fn recv_frame(&self) -> Result<(WireFrame, SocketAddr), MeshError> {
        let (bytes, src) = self.recv_from()?;
        Ok((WireFrame::decode(&bytes)?, src))
    }

    /// Sends a signed LAN beacon datagram.
    pub fn send_beacon(&self, dest: SocketAddr, beacon: &LanBeacon) -> Result<(), MeshError> {
        self.send_to(dest, &beacon.encode()).map(|_| ())
    }

    /// Sends an RFC 5389 STUN Binding Request and parses the mapped address.
    pub fn probe_stun(&self, endpoint: &str, tx_id: &[u8; 12]) -> Result<SocketAddr, MeshError> {
        let req = build_stun_binding_request(tx_id);
        self.socket
            .send_to(&req, endpoint)
            .map_err(|e| MeshError::Io(e.to_string()))?;
        let (bytes, _) = self.recv_from()?;
        parse_stun_binding_response(&bytes, tx_id)
    }
}

/// Loopback-exchanges one `WireFrame` and one `HandshakePacketV4` ClientHello.
pub fn loopback_mesh_roundtrip() -> Result<(WireFrame, Vec<u8>), MeshError> {
    let left = MeshUdpSocket::bind_loopback()?;
    let right = MeshUdpSocket::bind_loopback()?;
    let left_addr = left.local_addr()?;
    let right_addr = right.local_addr()?;

    let frame = WireFrame::new(crate::ChannelTag::SketchSync, 1, b"mesh-live".to_vec());
    left.send_frame(right_addr, &frame)?;
    let (got, _) = right.recv_frame()?;
    if got != frame {
        return Err(MeshError::MalformedFrame("loopback WireFrame mismatch"));
    }

    let kp = AgilePeerKeypair::from_seed(&[0x4du8; 32]);
    let hello = InitiatorHandshake::new(kp, [0x11u8; 32]).build_client_hello(None, 0);
    right.send_to(left_addr, &hello)?;
    let (hello_got, _) = left.recv_from()?;
    if hello_got != hello {
        return Err(MeshError::MalformedFrame("loopback handshake mismatch"));
    }
    Ok((got, hello_got))
}

/// Best-effort STUN Binding probe against [`DEFAULT_STUN_ENDPOINT`].
pub fn probe_default_stun() -> Result<SocketAddr, MeshError> {
    let sock = MeshUdpSocket::bind_loopback()?;
    sock.probe_stun(DEFAULT_STUN_ENDPOINT, &[0x5au8; 12])
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    use interlinked_crypto::{
        SLH_DSA_256S_SEED_BYTES, SLH_DSA_SHAKE_256S_SIG_BYTES, SlhDsa256sSecretKey,
    };
    use interlinked_mesh_auth::{
        AntiAmplificationGuard, EstablishedSession, HandshakePacketV4, ResponderHelloStep,
        SESSION_REKEY_GRACE_MS, SESSION_REPLAY_WINDOW_PACKETS, Session,
        responder_process_client_hello,
    };

    use super::*;
    use crate::ChannelTag;
    use crate::fragments::{
        FragReplayWindow, MAX_DATAGRAM_BYTES, Reassembler, ReassemblyTier,
        derive_xqf3_directional_keys, parse_fragment, verify_authenticated_fragment,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn recv_reassembled_xqf2(
        sock: &MeshUdpSocket,
        reassembler: &mut Reassembler,
        now: Instant,
    ) -> TestResult<(Vec<u8>, SocketAddr)> {
        loop {
            let (dgram, src) = sock.recv_from()?;
            if parse_fragment(&dgram).is_none() {
                return Ok((dgram, src));
            }
            if let Some(pkt) =
                reassembler.absorb_tiered(src, ReassemblyTier::Unauthenticated, &dgram, now)
            {
                return Ok((pkt, src));
            }
        }
    }

    fn recv_reassembled_xqf3(
        sock: &MeshUdpSocket,
        reassembler: &mut Reassembler,
        replay: &mut FragReplayWindow,
        frag_rx_key: &[u8; 32],
        epoch: u64,
        now: Instant,
    ) -> TestResult<Vec<u8>> {
        loop {
            let (dgram, src) = sock.recv_from()?;
            let Some(parsed) = parse_fragment(&dgram) else {
                return Ok(dgram);
            };
            if !verify_authenticated_fragment(&dgram, frag_rx_key) {
                return Err("XQF3 MAC verification failed".into());
            }
            if replay.is_replayed(parsed.message_id) {
                return Err("XQF3 message_id replayed".into());
            }
            let msg_id = parsed.message_id;
            if let Some(pkt) = reassembler.absorb_tiered_with_epoch(
                src,
                ReassemblyTier::Established,
                &dgram,
                epoch,
                now,
            ) {
                replay.mark_completed(msg_id);
                return Ok(pkt);
            }
        }
    }

    fn run_four_flight_xqf2_handshake(
        client_sock: &MeshUdpSocket,
        server_sock: &MeshUdpSocket,
        now: Instant,
    ) -> TestResult<(EstablishedSession, EstablishedSession)> {
        let client_addr = client_sock.local_addr()?;
        let server_addr = server_sock.local_addr()?;
        let cookies = FragmentCookies {
            echo: [0x12; 8],
            ret: [0x34; 8],
        };
        let client_kp = AgilePeerKeypair::from_seed(&[0xa1; 32]);
        let server_kp = AgilePeerKeypair::from_seed(&[0xb2; 32]);
        let initiator = InitiatorHandshake::new(client_kp, [0xc3; 32]);
        let cookie_key = [0xd4; 32];
        let peer_ep = client_addr.to_string().into_bytes();
        let mut budget = AntiAmplificationGuard::new();
        let mut client_reasm = Reassembler::new();
        let mut server_reasm = Reassembler::new();

        // Flight 1: ClientHello (> 3.2 KB) fragmented over XQF2.
        let hello1 = initiator.build_client_hello(None, 0);
        assert!(hello1.len() > 3_200);
        let f1_dgrams = client_sock.send_xqf2_packet(server_addr, 1, cookies, &hello1)?;
        assert!(f1_dgrams >= 3);
        let (rx_hello1, _) = recv_reassembled_xqf2(server_sock, &mut server_reasm, now)?;
        assert_eq!(rx_hello1, hello1);

        // Flight 2: ServerRetry (fits single datagram).
        let ResponderHelloStep::SendRetry(retry_wire) = responder_process_client_hello(
            &server_kp,
            &cookie_key,
            &peer_ep,
            (10, 1),
            (&[0xe5; 32], &[0xf6; 32]),
            &mut budget,
            &rx_hello1,
        )?
        else {
            return Err("expected ServerRetry on initial ClientHello".into());
        };
        let _ = server_sock.send_xqf2_packet(client_addr, 2, cookies, &retry_wire)?;
        let (rx_retry, _) = recv_reassembled_xqf2(client_sock, &mut client_reasm, now)?;
        let HandshakePacketV4::ServerRetry { cookie, .. } = HandshakePacketV4::decode(&rx_retry)?
        else {
            return Err("expected decoded ServerRetry".into());
        };

        // Flight 3: Cookie-bearing ClientHello -> ServerResponse (> 6.6 KB) over XQF2.
        let hello2 = initiator.build_client_hello(Some(cookie), 0);
        let _ = client_sock.send_xqf2_packet(server_addr, 3, cookies, &hello2)?;
        let (rx_hello2, _) = recv_reassembled_xqf2(server_sock, &mut server_reasm, now)?;
        let ResponderHelloStep::SendResponse {
            wire: resp_wire,
            pending,
        } = responder_process_client_hello(
            &server_kp,
            &cookie_key,
            &peer_ep,
            (10, 1),
            (&[0xe5; 32], &[0xf6; 32]),
            &mut budget,
            &rx_hello2,
        )?
        else {
            return Err("expected ServerResponse after valid RetryCookie".into());
        };
        assert!(resp_wire.len() > 6_600);
        let f3_dgrams = server_sock.send_xqf2_packet(client_addr, 4, cookies, &resp_wire)?;
        assert!(f3_dgrams >= 6);
        let (rx_resp, _) = recv_reassembled_xqf2(client_sock, &mut client_reasm, now)?;
        assert_eq!(rx_resp, resp_wire);

        // Flight 4: ClientAuth (> 4.5 KB) over XQF2 -> both sides derive matching sessions.
        let (auth_wire, client_est) = initiator.handle_server_response(&rx_resp, &[0x55; 32])?;
        assert!(auth_wire.len() > 4_500);
        let f4_dgrams = client_sock.send_xqf2_packet(server_addr, 5, cookies, &auth_wire)?;
        assert!(f4_dgrams >= 4);
        let (rx_auth, _) = recv_reassembled_xqf2(server_sock, &mut server_reasm, now)?;
        let server_est = pending.finalize_client_auth(&rx_auth)?;
        assert_eq!(client_est.transcript_hash, server_est.transcript_hash);
        Ok((client_est, server_est))
    }

    fn verify_xqf3_bulk_and_slh_dsa_revocation(
        client_sock: &MeshUdpSocket,
        server_sock: &MeshUdpSocket,
        client_sess: &mut Session,
        server_sess: &mut Session,
        now: Instant,
    ) -> TestResult {
        let server_addr = server_sock.local_addr()?;
        let (c2s_frag_key, _s2c_frag_key) =
            derive_xqf3_directional_keys(&[0x99; 32], client_sess.session_id());
        let mut server_reasm = Reassembler::new();
        let mut server_replay = FragReplayWindow::new();

        // 1. > 64 KiB BulkCas payload over XQF3 + live Session AEAD.
        let bulk_payload: Vec<u8> = (0..70_000usize).map(|i| ((i * 7) % 251) as u8).collect();
        let bulk_frame = WireFrame::new(ChannelTag::BulkCas, 1, bulk_payload.clone());
        let sealed_bulk = bulk_frame.seal_session(client_sess, now)?;
        let sent_bulk =
            client_sock.send_xqf3_packet(server_addr, 10, &c2s_frag_key, &sealed_bulk)?;
        assert!(sent_bulk >= 60);
        let rx_bulk_pkt = recv_reassembled_xqf3(
            server_sock,
            &mut server_reasm,
            &mut server_replay,
            &c2s_frag_key,
            0,
            now,
        )?;
        let opened_bulk = WireFrame::open_session(&rx_bulk_pkt, server_sess, now)?;
        assert_eq!(opened_bulk.channel, ChannelTag::BulkCas);
        assert_eq!(opened_bulk.payload, bulk_payload);

        // 2. Real 29,792 B SLH-DSA-256s cold-root revocation certificate over XQF3.
        let cold_sk = SlhDsa256sSecretKey::keygen_from_seed([0x42u8; SLH_DSA_256S_SEED_BYTES]);
        let cold_pk = cold_sk.public_key();
        let revoke_msg = b"drongo-cold-root-revocation:device-compromised";
        let revoke_ctx = b"interlinked.cold_root.revoke.v1";
        let slh_sig = cold_sk.sign(revoke_msg, revoke_ctx, None)?;
        assert_eq!(slh_sig.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);

        let revoke_frame = WireFrame::new(ChannelTag::IntentLease, 2, slh_sig);
        let sealed_revoke = revoke_frame.seal_session(client_sess, now)?;
        let sent_rev =
            client_sock.send_xqf3_packet(server_addr, 11, &c2s_frag_key, &sealed_revoke)?;
        assert!(sent_rev >= 26);
        let rx_rev_pkt = recv_reassembled_xqf3(
            server_sock,
            &mut server_reasm,
            &mut server_replay,
            &c2s_frag_key,
            0,
            now,
        )?;
        let opened_rev = WireFrame::open_session(&rx_rev_pkt, server_sess, now)?;
        assert_eq!(opened_rev.payload.len(), SLH_DSA_SHAKE_256S_SIG_BYTES);
        assert!(cold_pk.verify(revoke_msg, revoke_ctx, &opened_rev.payload));
        Ok(())
    }

    fn verify_1024_reversed_burst_and_overlap_rekey(
        client_sess: &mut Session,
        server_sess: &mut Session,
        t0: Instant,
    ) -> TestResult {
        // 1,024-packet reversed burst delivery within the sliding replay window.
        let burst_len = SESSION_REPLAY_WINDOW_PACKETS as usize;
        let mut sealed_burst = Vec::with_capacity(burst_len);
        for i in 0..burst_len {
            let frame = WireFrame::new(
                ChannelTag::ShadowStream,
                i as u64 + 100,
                (i as u32).to_le_bytes().to_vec(),
            );
            let pkt = frame.seal_session(client_sess, t0)?;
            assert!(pkt.len() <= MAX_DATAGRAM_BYTES);
            sealed_burst.push(pkt);
        }
        for (rev_idx, pkt) in sealed_burst.iter().rev().enumerate() {
            let orig_idx = burst_len - 1 - rev_idx;
            let opened = WireFrame::open_session(pkt, server_sess, t0)?;
            assert_eq!(opened.sequence, orig_idx as u64 + 100);
        }
        // Duplicate of oldest packet in burst is rejected.
        assert!(WireFrame::open_session(&sealed_burst[0], server_sess, t0).is_err());

        // Prepare two late epoch-0 packets before rekeying.
        let late_a = WireFrame::new(ChannelTag::SketchSync, 9001, b"late-epoch0-a".to_vec())
            .seal_session(client_sess, t0)?;
        let late_b = WireFrame::new(ChannelTag::SketchSync, 9002, b"late-epoch0-b".to_vec())
            .seal_session(client_sess, t0)?;

        // Perform synchronized live rekey on both peers.
        let t_rekey = t0 + Duration::from_secs(1);
        let rekey_secret = [0x7eu8; 32];
        let c_nonce = [0x11u8; 32];
        let s_nonce = [0x22u8; 32];
        client_sess.complete_rekey_with_secret(&rekey_secret, &c_nonce, &s_nonce, true, t_rekey)?;
        server_sess.complete_rekey_with_secret(
            &rekey_secret,
            &c_nonce,
            &s_nonce,
            false,
            t_rekey,
        )?;

        // t < 5s: late epoch-0 packet accepted once, then replay-rejected.
        let t_grace = t_rekey + Duration::from_millis(SESSION_REKEY_GRACE_MS - 1);
        let opened_late = WireFrame::open_session(&late_a, server_sess, t_grace)?;
        assert_eq!(opened_late.payload, b"late-epoch0-a");
        assert!(WireFrame::open_session(&late_a, server_sess, t_grace).is_err());

        // t >= 5s: prev_cipher is dropped & zeroized; epoch-0 packet is rejected.
        let t_after = t_rekey + Duration::from_millis(SESSION_REKEY_GRACE_MS);
        assert!(WireFrame::open_session(&late_b, server_sess, t_after).is_err());
        assert!(!server_sess.has_grace_prev_cipher());

        // Epoch-1 packet continues to succeed cleanly after grace expiry.
        let epoch1_pkt = WireFrame::new(ChannelTag::SketchSync, 9003, b"epoch1-live".to_vec())
            .seal_session(client_sess, t_after)?;
        let opened_e1 = WireFrame::open_session(&epoch1_pkt, server_sess, t_after)?;
        assert_eq!(opened_e1.payload, b"epoch1-live");
        Ok(())
    }

    #[test]
    fn loopback_wire_frame_and_handshake_roundtrip() -> TestResult {
        let (frame, hello) = loopback_mesh_roundtrip()?;
        assert_eq!(frame.channel, ChannelTag::SketchSync);
        assert_eq!(frame.payload, b"mesh-live");
        assert!(hello.len() > 32);
        Ok(())
    }

    #[test]
    fn loopback_lan_beacon_roundtrip() -> TestResult {
        let tx = MeshUdpSocket::bind_loopback()?;
        let rx = MeshUdpSocket::bind_loopback()?;
        let dest = rx.local_addr()?;
        let kp = AgilePeerKeypair::from_seed(&[0x21u8; 32]);
        let beacon = LanBeacon::sign([0xaau8; 32], dest.port(), 50_000, (1, 2), &kp);
        tx.send_beacon(dest, &beacon)?;
        let (bytes, _) = rx.recv_from()?;
        let decoded = LanBeacon::decode_and_verify(&bytes, 50_100, 5_000)?;
        assert_eq!(decoded.repo_id, beacon.repo_id);
        Ok(())
    }

    #[test]
    fn full_loopback_xqf2_handshake_xqf3_bulk_slh_dsa_and_overlap_rekey() -> TestResult {
        let now = Instant::now();
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let client_sock = MeshUdpSocket::bind_dual_stack(bind_addr)?;
        let server_sock = MeshUdpSocket::bind_dual_stack(bind_addr)?;

        let (client_est, server_est) =
            run_four_flight_xqf2_handshake(&client_sock, &server_sock, now)?;
        let mut client_sess = client_est.into_live_session(now);
        let mut server_sess = server_est.into_live_session(now);

        verify_xqf3_bulk_and_slh_dsa_revocation(
            &client_sock,
            &server_sock,
            &mut client_sess,
            &mut server_sess,
            now,
        )?;
        verify_1024_reversed_burst_and_overlap_rekey(&mut client_sess, &mut server_sess, now)?;
        Ok(())
    }
}
