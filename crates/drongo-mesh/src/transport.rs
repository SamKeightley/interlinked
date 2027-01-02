//! Live UDP datagram transport for Drongo Mesh `WireFrame`, LAN beacons, STUN probes,
//! and `HandshakePacketV4` ClientHello exchange.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use interlinked_crypto::AgilePeerKeypair;
use interlinked_mesh_auth::InitiatorHandshake;

use crate::MeshError;
use crate::stun_dht::{
    DEFAULT_STUN_ENDPOINT, LanBeacon, build_stun_binding_request, parse_stun_binding_response,
};
use crate::wire::WireFrame;

const DEFAULT_IO_TIMEOUT: Duration = Duration::from_millis(750);
const MAX_DATAGRAM: usize = 65_507;

/// Bound UDP socket used for loopback tests, LAN beacons, STUN probes, and handshake datagrams.
pub struct MeshUdpSocket {
    socket: UdpSocket,
}

impl MeshUdpSocket {
    /// Binds an ephemeral IPv4 loopback socket with a short read timeout.
    pub fn bind_loopback() -> Result<Self, MeshError> {
        Self::bind("127.0.0.1:0")
    }

    /// Binds `addr` and applies the default mesh I/O timeout.
    pub fn bind(addr: &str) -> Result<Self, MeshError> {
        let socket = UdpSocket::bind(addr).map_err(|e| MeshError::Io(e.to_string()))?;
        socket
            .set_read_timeout(Some(DEFAULT_IO_TIMEOUT))
            .map_err(|e| MeshError::Io(e.to_string()))?;
        socket
            .set_write_timeout(Some(DEFAULT_IO_TIMEOUT))
            .map_err(|e| MeshError::Io(e.to_string()))?;
        Ok(Self { socket })
    }

    /// Returns the local socket address after bind.
    pub fn local_addr(&self) -> Result<SocketAddr, MeshError> {
        self.socket
            .local_addr()
            .map_err(|e| MeshError::Io(e.to_string()))
    }

    /// Sends raw datagram bytes to `dest`.
    pub fn send_to(&self, dest: SocketAddr, bytes: &[u8]) -> Result<usize, MeshError> {
        self.socket
            .send_to(bytes, dest)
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
    use super::*;
    use crate::ChannelTag;

    #[test]
    fn loopback_wire_frame_and_handshake_roundtrip() {
        let (frame, hello) = loopback_mesh_roundtrip().expect("loopback mesh");
        assert_eq!(frame.channel, ChannelTag::SketchSync);
        assert_eq!(frame.payload, b"mesh-live");
        assert!(hello.len() > 32);
    }

    #[test]
    fn loopback_lan_beacon_roundtrip() {
        let tx = MeshUdpSocket::bind_loopback().unwrap();
        let rx = MeshUdpSocket::bind_loopback().unwrap();
        let dest = rx.local_addr().unwrap();
        let kp = AgilePeerKeypair::from_seed(&[0x21u8; 32]);
        let beacon = LanBeacon::sign([0xaau8; 32], dest.port(), 50_000, (1, 2), &kp);
        tx.send_beacon(dest, &beacon).unwrap();
        let (bytes, _) = rx.recv_from().unwrap();
        let decoded = LanBeacon::decode_and_verify(&bytes, 50_100, 5_000).unwrap();
        assert_eq!(decoded.repo_id, beacon.repo_id);
    }
}
