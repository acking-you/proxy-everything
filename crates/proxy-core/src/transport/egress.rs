//! Bind only the proxy's own carrier sockets to Windows TUN's physical egress.
//! Per-socket binding covers newly edited graphs and refreshed DNS answers
//! without exempting other applications that happen to use the same IP.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::TcpStream;
#[cfg(windows)]
pub use windows::WindowsEndpointEgress;
#[cfg(all(test, windows))]
pub(crate) use windows::bind;

/// Copy once per dial. An in-flight race and its QUIC pool key must agree even
/// when TUN starts, stops or changes adapter midway through the handshake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Egress {
    #[cfg(windows)]
    indices: Option<(u32, u32)>,
}

impl Egress {
    pub(crate) fn snapshot() -> Self {
        Self {
            #[cfg(windows)]
            indices: windows::current(),
        }
    }

    pub(super) async fn connect(self, address: SocketAddr) -> io::Result<TcpStream> {
        #[cfg(windows)]
        if let Some(indices) = self.indices
            && !address.ip().is_loopback()
        {
            let socket = if address.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            windows::bind(&socket, address.is_ipv4(), indices)?;
            return socket.connect(address).await;
        }
        TcpStream::connect(address).await
    }

    pub(crate) fn quic_client(self, address: SocketAddr) -> io::Result<quinn::Endpoint> {
        let local = if address.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        #[cfg(windows)]
        if let Some(indices) = self.indices
            && !address.ip().is_loopback()
        {
            let socket = std::net::UdpSocket::bind(local)?;
            windows::bind(&socket, address.is_ipv4(), indices)?;
            socket.set_nonblocking(true)?;
            return quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                socket,
                std::sync::Arc::new(quinn::TokioRuntime),
            );
        }
        quinn::Endpoint::client(local)
    }
}

#[cfg(windows)]
mod windows {
    use std::io;
    use std::os::windows::io::AsRawSocket;
    use std::sync::Arc;

    use arc_swap::ArcSwapOption;
    use tokio::sync::watch;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR,
        WSAGetLastError, setsockopt,
    };

    type Indices = Option<(u32, u32)>;
    static ACTIVE: ArcSwapOption<watch::Receiver<Indices>> = ArcSwapOption::const_empty();

    /// Keep the physical interface selection scoped to a single Windows TUN
    /// lifetime. A delayed update from an old worker can only reach its channel.
    #[must_use = "keep this guard until the Windows capture routes are removed"]
    pub struct WindowsEndpointEgress(Arc<watch::Receiver<Indices>>);

    impl WindowsEndpointEgress {
        /// The TUN owner publishes the physical IPv4 and IPv6 interface indices
        /// before installing capture routes and on every interface change.
        pub fn begin() -> io::Result<(Self, watch::Sender<Indices>)> {
            let (sender, receiver) = watch::channel(None);
            let receiver = Arc::new(receiver);
            let previous = ACTIVE.compare_and_swap(&None::<Arc<_>>, Some(Arc::clone(&receiver)));
            if previous.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Windows TUN egress already active",
                ));
            }
            Ok((Self(receiver), sender))
        }
    }

    impl Drop for WindowsEndpointEgress {
        fn drop(&mut self) {
            ACTIVE.compare_and_swap(&self.0, None);
        }
    }

    pub(super) fn current() -> Indices {
        ACTIVE.load().as_ref().and_then(|rx| *rx.borrow())
    }

    pub(crate) fn bind(
        socket: &impl AsRawSocket,
        ipv4: bool,
        (v4, v6): (u32, u32),
    ) -> io::Result<()> {
        let (level, option, value) = if ipv4 {
            (IPPROTO_IP, IP_UNICAST_IF, v4.to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, v6)
        };
        if value == 0 {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no physical interface for this address family",
            ));
        }
        // SAFETY: the socket is borrowed and the option value is a live DWORD.
        // Winsock takes the IPv4 index in network order and IPv6 in host order.
        let result = unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                level,
                option,
                (&value as *const u32).cast(),
                size_of::<u32>() as i32,
            )
        };
        if result == SOCKET_ERROR {
            // SAFETY: no intervening Winsock call has changed this thread's error.
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }
}

#[cfg(all(windows, test))]
#[test]
fn only_the_current_tun_owns_new_dials_and_old_snapshots_stay_pinned() {
    let (guard, sender) = WindowsEndpointEgress::begin().unwrap();
    let initial = Egress::snapshot();
    assert_eq!(initial, Egress::default());
    sender.send_replace(Some((10, 11)));
    let first = Egress::snapshot();
    assert_ne!(initial, first);
    assert!(WindowsEndpointEgress::begin().is_err());
    sender.send_replace(Some((12, 13)));
    assert_ne!(first, Egress::snapshot());
    assert_eq!(first.indices, Some((10, 11)));
    drop(guard);
    let (_next_guard, next) = WindowsEndpointEgress::begin().unwrap();
    sender.send_replace(Some((14, 15)));
    assert_eq!(Egress::snapshot(), initial);
    next.send_replace(Some((16, 17)));
    assert_eq!(Egress::snapshot().indices, Some((16, 17)));
}
