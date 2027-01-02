//! Zero-dependency dual-stack UDP binding and kernel socket buffer sizing.
//!
//! Provides:
//! - [`UDP_BUFFER_CASCADE_BYTES`]: `16 MiB -> 8 MiB -> 4 MiB -> 1 MiB` best-effort cascade
//! - [`configure_udp_buffers`]: raises `SO_RCVBUF` and `SO_SNDBUF` via OS `setsockopt` FFI
//! - [`bind_dual_stack_udp`]: binds IPv4 directly or IPv6 with `IPV6_V6ONLY = 0` (falling back
//!   cleanly to `std::net::UdpSocket::bind` when dual-stack is unavailable), then configures
//!   socket buffers.

use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Best-effort kernel UDP `SO_RCVBUF` / `SO_SNDBUF` sizing cascade
/// (`16 MiB -> 8 MiB -> 4 MiB -> 1 MiB`) so burst datagrams do not silently overflow
/// small OS defaults.
pub const UDP_BUFFER_CASCADE_BYTES: [usize; 4] = [
    16 * 1024 * 1024,
    8 * 1024 * 1024,
    4 * 1024 * 1024,
    1024 * 1024,
];

/// Best-effort raises `SO_RCVBUF` and `SO_SNDBUF` on `sock`, walking
/// [`UDP_BUFFER_CASCADE_BYTES`] from `16 MiB` down to `1 MiB`.
///
/// Returns `(applied_rcvbuf_bytes, applied_sndbuf_bytes)`, where each entry is the largest
/// cascade step accepted by the OS (or `0` if every step was rejected or unsupported on the
/// current target).
pub fn configure_udp_buffers(sock: &UdpSocket) -> (usize, usize) {
    imp::configure_buffers(sock)
}

/// Binds a UDP socket at `addr` and applies [`configure_udp_buffers`].
///
/// - For IPv4 addresses, binds directly with [`UdpSocket::bind`].
/// - For IPv6 addresses, attempts to create an `AF_INET6` UDP socket with `IPV6_V6ONLY = 0`
///   prior to `bind` so dual-stack IPv4-mapped + native IPv6 traffic is accepted, falling back
///   cleanly to [`UdpSocket::bind`] if dual-stack binding is unavailable on the host.
pub fn bind_dual_stack_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let sock = match addr {
        SocketAddr::V4(_) => UdpSocket::bind(addr)?,
        SocketAddr::V6(v6) => imp::bind_v6_dual_stack(v6).or_else(|_| UdpSocket::bind(addr))?,
    };
    let _ = configure_udp_buffers(&sock);
    Ok(sock)
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::net::{SocketAddrV6, UdpSocket};
    use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket, RawSocket};
    use std::sync::Mutex;

    const WINSOCK_VERSION_2_2: u16 = 0x0202;
    const AF_INET6: i32 = 23;
    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    const WSA_FLAG_OVERLAPPED: u32 = 0x01;
    const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
    const INVALID_SOCKET: usize = usize::MAX;

    const WSADESCRIPTION_LEN: usize = 256;
    const WSASYS_STATUS_LEN: usize = 128;

    #[cfg(target_pointer_width = "64")]
    #[repr(C)]
    struct WsaData {
        w_version: u16,
        w_high_version: u16,
        i_max_sockets: u16,
        i_max_udp_dg: u16,
        lp_vendor_info: *mut u8,
        sz_description: [u8; WSADESCRIPTION_LEN + 1],
        sz_system_status: [u8; WSASYS_STATUS_LEN + 1],
    }

    #[cfg(not(target_pointer_width = "64"))]
    #[repr(C)]
    struct WsaData {
        w_version: u16,
        w_high_version: u16,
        sz_description: [u8; WSADESCRIPTION_LEN + 1],
        sz_system_status: [u8; WSASYS_STATUS_LEN + 1],
        i_max_sockets: u16,
        i_max_udp_dg: u16,
        lp_vendor_info: *mut u8,
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    // SAFETY: Signatures match Windows `winsock2.h` / `ws2_32.dll` ABI.
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAStartup(version_requested: u16, wsa_data: *mut WsaData) -> i32;
        fn WSAGetLastError() -> i32;
        fn WSASocketW(
            af: i32,
            socket_type: i32,
            protocol: i32,
            protocol_info: *const c_void,
            group: u32,
            flags: u32,
        ) -> usize;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn bind(s: usize, name: *const c_void, namelen: i32) -> i32;
    }

    fn wsa_last_error() -> io::Error {
        // SAFETY: `WSAGetLastError` reads the calling thread's last Winsock error code with
        // no pointer arguments or preconditions.
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    fn ensure_winsock() -> io::Result<()> {
        static INIT: Mutex<bool> = Mutex::new(false);
        let mut ready = INIT.lock().unwrap_or_else(|e| e.into_inner());
        if *ready {
            return Ok(());
        }
        let mut data = core::mem::MaybeUninit::<WsaData>::zeroed();
        // SAFETY: `data` points to writable, properly aligned storage for `WSADATA`;
        // `WSAStartup` returns 0 on success or a Winsock error code on failure.
        let rc = unsafe { WSAStartup(WINSOCK_VERSION_2_2, data.as_mut_ptr()) };
        if rc == 0 {
            *ready = true;
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(rc))
        }
    }

    fn set_buffer_cascade(raw: usize, optname: i32) -> usize {
        for &size in &super::UDP_BUFFER_CASCADE_BYTES {
            let Ok(val) = i32::try_from(size) else {
                continue;
            };
            // SAFETY: `raw` is a live Winsock handle owned by the caller's `UdpSocket`, and
            // `val` is a valid 4-byte `int` (`DWORD`) option value.
            let rc = unsafe {
                setsockopt(
                    raw,
                    SOL_SOCKET,
                    optname,
                    (&raw const val).cast::<u8>(),
                    core::mem::size_of::<i32>() as i32,
                )
            };
            if rc == 0 {
                return size;
            }
        }
        0
    }

    pub(super) fn configure_buffers(sock: &UdpSocket) -> (usize, usize) {
        let raw = sock.as_raw_socket() as usize;
        let rcv = set_buffer_cascade(raw, SO_RCVBUF);
        let snd = set_buffer_cascade(raw, SO_SNDBUF);
        (rcv, snd)
    }

    pub(super) fn bind_v6_dual_stack(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        ensure_winsock()?;
        // SAFETY: Winsock 2.2 is initialized above; null `protocol_info` and group 0 create
        // a standard overlapped, non-inheritable UDP/IPv6 socket matching `std`.
        let raw_sock = unsafe {
            WSASocketW(
                AF_INET6,
                SOCK_DGRAM,
                IPPROTO_UDP,
                core::ptr::null(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if raw_sock == INVALID_SOCKET {
            return Err(wsa_last_error());
        }
        // SAFETY: `raw_sock` was just created by `WSASocketW` and is owned exclusively here;
        // wrapping in `OwnedSocket` ensures `closesocket` runs on any early error return.
        let owned = unsafe { OwnedSocket::from_raw_socket(raw_sock as RawSocket) };

        let zero: i32 = 0;
        // SAFETY: `raw_sock` is live via `owned`, and `zero` is a valid 4-byte `DWORD` (`FALSE`).
        let opt_rc = unsafe {
            setsockopt(
                raw_sock,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const zero).cast::<u8>(),
                core::mem::size_of::<i32>() as i32,
            )
        };
        if opt_rc != 0 {
            return Err(wsa_last_error());
        }

        let addr = SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        };
        // SAFETY: `raw_sock` is live via `owned`, and `addr` is a valid 28-byte `SOCKADDR_IN6`.
        let bind_rc = unsafe {
            bind(
                raw_sock,
                (&raw const addr).cast::<c_void>(),
                core::mem::size_of::<SockAddrIn6>() as i32,
            )
        };
        if bind_rc != 0 {
            return Err(wsa_last_error());
        }

        Ok(UdpSocket::from(owned))
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::net::{SocketAddrV6, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const AF_INET6: i32 = 10;
    const SOCK_DGRAM: i32 = 2;
    const SOCK_CLOEXEC: i32 = 0o2_000_000;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 26;
    const SOL_SOCKET: i32 = 1;
    const SO_SNDBUF: i32 = 7;
    const SO_RCVBUF: i32 = 8;

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    // SAFETY: Signatures match POSIX / Linux `sys/socket.h` C ABI.
    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32)
        -> i32;
        fn bind(fd: i32, addr: *const SockAddrIn6, addrlen: u32) -> i32;
    }

    fn set_buffer_cascade(fd: i32, optname: i32) -> usize {
        for &size in &super::UDP_BUFFER_CASCADE_BYTES {
            let Ok(val) = i32::try_from(size) else {
                continue;
            };
            // SAFETY: `fd` is a live socket descriptor owned by `sock`, and `val` is a 4-byte `int`.
            let rc = unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    optname,
                    (&raw const val).cast::<c_void>(),
                    core::mem::size_of::<i32>() as u32,
                )
            };
            if rc == 0 {
                return size;
            }
        }
        0
    }

    pub(super) fn configure_buffers(sock: &UdpSocket) -> (usize, usize) {
        let fd = sock.as_raw_fd();
        let rcv = set_buffer_cascade(fd, SO_RCVBUF);
        let snd = set_buffer_cascade(fd, SO_SNDBUF);
        (rcv, snd)
    }

    pub(super) fn bind_v6_dual_stack(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        // SAFETY: Standard Linux/Android `socket` syscall with atomic `SOCK_CLOEXEC`.
        let fd = unsafe { socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just created by `socket` and is owned exclusively here; `OwnedFd`
        // closes it automatically on any early error return.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let zero: i32 = 0;
        // SAFETY: `fd` is live via `owned` and `zero` is a valid 4-byte `int`.
        let opt_rc = unsafe {
            setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const zero).cast::<c_void>(),
                core::mem::size_of::<i32>() as u32,
            )
        };
        if opt_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let addr = SockAddrIn6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        };
        // SAFETY: `fd` is live via `owned` and `addr` is a valid 28-byte `sockaddr_in6`.
        let bind_rc = unsafe {
            bind(
                fd,
                &raw const addr,
                core::mem::size_of::<SockAddrIn6>() as u32,
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(UdpSocket::from(owned))
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "freebsd"
))]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use std::net::{SocketAddrV6, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    #[cfg(not(target_os = "freebsd"))]
    const AF_INET6: i32 = 30;
    #[cfg(target_os = "freebsd")]
    const AF_INET6: i32 = 28;
    #[cfg(target_os = "freebsd")]
    const SOCK_CLOEXEC: i32 = 0x1000_0000;

    const SOCK_DGRAM: i32 = 2;
    const IPPROTO_UDP: i32 = 17;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    const SOL_SOCKET: i32 = 0xffff;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    #[cfg(not(target_os = "freebsd"))]
    const F_SETFD: i32 = 2;
    #[cfg(not(target_os = "freebsd"))]
    const FD_CLOEXEC: i32 = 1;

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_len: u8,
        sin6_family: u8,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    // SAFETY: Signatures match Darwin / FreeBSD `sys/socket.h` and `fcntl.h` C ABI.
    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        #[cfg(not(target_os = "freebsd"))]
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32)
        -> i32;
        fn bind(fd: i32, addr: *const SockAddrIn6, addrlen: u32) -> i32;
    }

    fn set_buffer_cascade(fd: i32, optname: i32) -> usize {
        for &size in &super::UDP_BUFFER_CASCADE_BYTES {
            let Ok(val) = i32::try_from(size) else {
                continue;
            };
            // SAFETY: `fd` is a live socket descriptor owned by `sock`, and `val` is a 4-byte `int`.
            let rc = unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    optname,
                    (&raw const val).cast::<c_void>(),
                    core::mem::size_of::<i32>() as u32,
                )
            };
            if rc == 0 {
                return size;
            }
        }
        0
    }

    pub(super) fn configure_buffers(sock: &UdpSocket) -> (usize, usize) {
        let fd = sock.as_raw_fd();
        let rcv = set_buffer_cascade(fd, SO_RCVBUF);
        let snd = set_buffer_cascade(fd, SO_SNDBUF);
        (rcv, snd)
    }

    pub(super) fn bind_v6_dual_stack(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        #[cfg(target_os = "freebsd")]
        let sock_type = SOCK_DGRAM | SOCK_CLOEXEC;
        #[cfg(not(target_os = "freebsd"))]
        let sock_type = SOCK_DGRAM;
        // SAFETY: Standard Darwin/BSD `socket` syscall.
        let fd = unsafe { socket(AF_INET6, sock_type, IPPROTO_UDP) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just created by `socket` and is owned exclusively here; `OwnedFd`
        // closes it automatically on any early error return.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        #[cfg(not(target_os = "freebsd"))]
        {
            // SAFETY: `fd` is live via `owned`; sets close-on-exec matching `std`.
            if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } == -1 {
                return Err(io::Error::last_os_error());
            }
        }

        let zero: i32 = 0;
        // SAFETY: `fd` is live via `owned` and `zero` is a valid 4-byte `int`.
        let opt_rc = unsafe {
            setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&raw const zero).cast::<c_void>(),
                core::mem::size_of::<i32>() as u32,
            )
        };
        if opt_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        let addr = SockAddrIn6 {
            sin6_len: core::mem::size_of::<SockAddrIn6>() as u8,
            sin6_family: AF_INET6 as u8,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        };
        // SAFETY: `fd` is live via `owned` and `addr` is a valid 28-byte Darwin/BSD `sockaddr_in6`.
        let bind_rc = unsafe {
            bind(
                fd,
                &raw const addr,
                core::mem::size_of::<SockAddrIn6>() as u32,
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(UdpSocket::from(owned))
    }
}

#[cfg(not(any(
    windows,
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ),
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "freebsd"
)))]
mod imp {
    use std::io;
    use std::net::{SocketAddr, SocketAddrV6, UdpSocket};

    pub(super) fn configure_buffers(_sock: &UdpSocket) -> (usize, usize) {
        (0, 0)
    }

    pub(super) fn bind_v6_dual_stack(v6: SocketAddrV6) -> io::Result<UdpSocket> {
        UdpSocket::bind(SocketAddr::V6(v6))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    #[test]
    fn buffer_cascade_is_strictly_descending() {
        assert_eq!(
            UDP_BUFFER_CASCADE_BYTES,
            [
                16 * 1024 * 1024,
                8 * 1024 * 1024,
                4 * 1024 * 1024,
                1024 * 1024,
            ]
        );
        for pair in UDP_BUFFER_CASCADE_BYTES.windows(2) {
            assert!(pair[0] > pair[1]);
        }
    }

    #[test]
    fn ipv4_loopback_bind_buffer_config_and_roundtrip() -> io::Result<()> {
        let server = bind_dual_stack_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let client = bind_dual_stack_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;

        server.set_read_timeout(Some(Duration::from_secs(2)))?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;

        let (rcv, snd) = configure_udp_buffers(&server);
        assert!(
            UDP_BUFFER_CASCADE_BYTES.contains(&rcv),
            "expected rcv buffer in cascade, got {rcv}"
        );
        assert!(
            UDP_BUFFER_CASCADE_BYTES.contains(&snd),
            "expected snd buffer in cascade, got {snd}"
        );

        let server_addr = server.local_addr()?;
        let payload = b"interlinked-dual-stack-udp-v4";
        let sent = client.send_to(payload, server_addr)?;
        assert_eq!(sent, payload.len());

        let mut buf = [0u8; 64];
        let (n, peer) = server.recv_from(&mut buf)?;
        assert_eq!(&buf[..n], payload);
        assert_eq!(peer, client.local_addr()?);
        Ok(())
    }

    #[test]
    fn ipv6_loopback_bind_and_roundtrip_when_supported() -> io::Result<()> {
        let Ok(server) = bind_dual_stack_udp(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))) else {
            // Host environment has IPv6 disabled; skip cleanly.
            return Ok(());
        };
        let client = bind_dual_stack_udp(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)))?;

        server.set_read_timeout(Some(Duration::from_secs(2)))?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;

        let (rcv, snd) = configure_udp_buffers(&server);
        assert!(
            UDP_BUFFER_CASCADE_BYTES.contains(&rcv),
            "expected IPv6 rcv buffer in cascade, got {rcv}"
        );
        assert!(
            UDP_BUFFER_CASCADE_BYTES.contains(&snd),
            "expected IPv6 snd buffer in cascade, got {snd}"
        );

        let server_addr = server.local_addr()?;
        let payload = b"interlinked-dual-stack-udp-v6";
        let sent = client.send_to(payload, server_addr)?;
        assert_eq!(sent, payload.len());

        let mut buf = [0u8; 64];
        let (n, peer) = server.recv_from(&mut buf)?;
        assert_eq!(&buf[..n], payload);
        assert_eq!(peer, client.local_addr()?);
        Ok(())
    }
}
