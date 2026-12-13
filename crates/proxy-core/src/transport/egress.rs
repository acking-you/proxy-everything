//! Keep proxy carriers off Windows TUN. A socket option cannot follow a local
//! redirector's second socket. In that case the route owner must first confirm
//! an exact host route and keep it through the physical carrier's lifetime.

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
    #[cfg(windows)]
    generation: u64,
    #[cfg(windows)]
    routes: bool,
}

/// Zero-sized outside Windows. The owner of the socket, not an individual
/// stream in the QUIC pool, holds the route until the last use.
#[derive(Debug, Default)]
pub struct EndpointRoute {
    #[cfg(windows)]
    _token: Option<std::sync::Arc<()>>,
}

impl Egress {
    pub(crate) fn snapshot() -> Self {
        #[cfg(windows)]
        return windows::current();
        #[cfg(not(windows))]
        Self {}
    }

    #[cfg(windows)]
    pub(super) fn needs_tcp_route(self, address: SocketAddr, error: &io::Error) -> bool {
        use windows_sys::Win32::Networking::WinSock::WSAEADDRNOTAVAIL;
        self.routes && !address.ip().is_loopback() && error.raw_os_error() == Some(WSAEADDRNOTAVAIL)
    }

    pub(crate) async fn endpoint_route(self, _address: SocketAddr) -> io::Result<EndpointRoute> {
        #[cfg(windows)]
        if self.routes && !_address.ip().is_loopback() {
            let token = windows::request(self, _address.ip()).await?;
            return Ok(EndpointRoute {
                _token: Some(token),
            });
        }
        Ok(EndpointRoute::default())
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
    use std::net::IpAddr;
    use std::os::windows::io::AsRawSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use arc_swap::ArcSwapOption;
    use tokio::sync::{oneshot, watch};
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR,
        WSAGetLastError, setsockopt,
    };

    use super::Egress;

    type Indices = Option<(u32, u32)>;
    type Reply = oneshot::Sender<io::Result<Arc<()>>>;
    type Request = dyn Fn(IpAddr, Reply) -> io::Result<()> + Send + Sync;
    static ACTIVE: ArcSwapOption<Session> = ArcSwapOption::const_empty();
    static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

    struct Session {
        generation: u64,
        indices: watch::Receiver<Indices>,
        request: Option<Box<Request>>,
    }

    /// Keep the physical interface selection scoped to a single Windows TUN
    /// lifetime. A delayed update from an old worker can only reach its channel.
    #[must_use = "keep this guard until the Windows capture routes are removed"]
    pub struct WindowsEndpointEgress(Arc<Session>);

    impl WindowsEndpointEgress {
        /// The TUN owner publishes the physical IPv4 and IPv6 interface indices
        /// before installing capture routes and on every interface change.
        pub fn begin() -> io::Result<(Self, watch::Sender<Indices>)> {
            Self::install(None)
        }

        /// As with `begin`, with a bounded host-route request submitted to
        /// the same TUN owner for redirected connections.
        pub fn begin_with_routes(
            request: impl Fn(IpAddr, Reply) -> io::Result<()> + Send + Sync + 'static,
        ) -> io::Result<(Self, watch::Sender<Indices>)> {
            Self::install(Some(Box::new(request)))
        }

        fn install(request: Option<Box<Request>>) -> io::Result<(Self, watch::Sender<Indices>)> {
            let (sender, indices) = watch::channel(None);
            let session = Arc::new(Session {
                generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
                indices,
                request,
            });
            let previous = ACTIVE.compare_and_swap(&None::<Arc<_>>, Some(Arc::clone(&session)));
            if previous.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Windows TUN egress already active",
                ));
            }
            Ok((Self(session), sender))
        }
    }

    impl Drop for WindowsEndpointEgress {
        fn drop(&mut self) {
            ACTIVE.compare_and_swap(&self.0, None);
        }
    }

    pub(super) fn current() -> Egress {
        let active = ACTIVE.load();
        if let Some(session) = active.as_ref()
            && let Some(indices) = *session.indices.borrow()
        {
            return Egress {
                indices: Some(indices),
                generation: session.generation,
                routes: session.request.is_some(),
            };
        }
        Egress::default()
    }

    pub(super) async fn request(snapshot: Egress, address: IpAddr) -> io::Result<Arc<()>> {
        let changed = || {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "Windows TUN egress changed during dial",
            )
        };
        let (reply, ready) = oneshot::channel();
        {
            let active = ACTIVE.load();
            let session = active.as_ref().ok_or_else(changed)?;
            if snapshot.generation != session.generation
                || snapshot.indices != *session.indices.borrow()
            {
                return Err(changed());
            }
            let request = session.request.as_ref().ok_or_else(changed)?;
            request(address, reply)?;
        }
        let token = tokio::time::timeout(Duration::from_secs(5), ready)
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "Windows endpoint route timed out")
            })?
            .map_err(|_| changed())??;
        if current() != snapshot {
            return Err(changed());
        }
        Ok(token)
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
#[tokio::test(start_paused = true)]
async fn only_the_current_tun_can_authorize_a_carrier_route() {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let peer: SocketAddr = "192.0.2.7:1081".parse().unwrap();
    let loopback: SocketAddr = "127.0.0.1:1081".parse().unwrap();
    let token = Arc::new(());
    let owner = Arc::clone(&token);
    let (guard, sender) = WindowsEndpointEgress::begin_with_routes(move |ip, reply| {
        assert_eq!(ip, peer.ip());
        reply.send(Ok(Arc::clone(&owner))).unwrap();
        Ok(())
    })
    .unwrap();
    let initial = Egress::snapshot();
    assert_eq!(initial, Egress::default());
    sender.send_replace(Some((10, 11)));
    let first = Egress::snapshot();
    assert_ne!(initial, first);
    assert!(WindowsEndpointEgress::begin().is_err());
    let unavailable = io::Error::from_raw_os_error(10049);
    assert!(!initial.needs_tcp_route(peer, &unavailable));
    assert!(!first.needs_tcp_route(loopback, &unavailable));
    assert!(!first.needs_tcp_route(peer, &io::Error::from_raw_os_error(10061)));
    assert!(first.needs_tcp_route(peer, &unavailable));
    let route = first.endpoint_route(peer).await.unwrap();
    assert_eq!(Arc::strong_count(&token), 3);
    sender.send_replace(Some((12, 13)));
    assert_ne!(first, Egress::snapshot());
    assert!(first.endpoint_route(peer).await.is_err());
    drop(guard);
    assert_eq!(Arc::strong_count(&token), 2);
    // A FIN on the write half must leave the return path alive.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let carrier = crate::upstream::CarrierStream::RoutedTcp(client, route);
    let (mut reader, mut writer) = tokio::io::split(carrier);
    writer.shutdown().await.unwrap();
    drop(writer);
    assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    server.write_u8(42).await.unwrap();
    assert_eq!(reader.read_u8().await.unwrap(), 42);
    assert_eq!(Arc::strong_count(&token), 2);
    drop(reader);
    assert_eq!(Arc::strong_count(&token), 1);
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let (_next_guard, next) = WindowsEndpointEgress::begin_with_routes(move |_, reply| {
        tx.try_send(reply).unwrap();
        Ok(())
    })
    .unwrap();
    sender.send_replace(Some((14, 15)));
    assert_eq!(Egress::snapshot(), initial);
    next.send_replace(Some((10, 11)));
    let current = Egress::snapshot();
    assert_ne!(first, current, "QUIC pool must not cross TUN lifetimes");
    assert!(first.endpoint_route(peer).await.is_err());
    assert_eq!(
        current.endpoint_route(peer).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(rx.try_recv().unwrap().is_closed());
    let request = current.endpoint_route(peer);
    let change = async {
        let reply = rx.recv().await.unwrap();
        next.send_replace(Some((16, 17)));
        reply.send(Ok(Arc::clone(&token))).unwrap();
    };
    let (late, ()) = tokio::join!(request, change);
    assert_eq!(late.unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert_eq!(Arc::strong_count(&token), 1);
}
