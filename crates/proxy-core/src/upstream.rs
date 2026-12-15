//! The carrier to a native proxy, independent of the destination's TCP/UDP protocol.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use proxy_wire::bare_host;
pub use proxy_wire::{AddressError, Carrier, UpstreamAddress};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Preserve the historical error kind at the transport boundary.
pub fn address_error(source: AddressError) -> io::Error {
    let kind = match source {
        AddressError::Url { .. } => io::ErrorKind::Other,
        AddressError::MissingPort
        | AddressError::ZeroPort
        | AddressError::Port { .. }
        | AddressError::MissingHost
        | AddressError::InvalidHost
        | AddressError::Scheme
        | AddressError::Components => io::ErrorKind::InvalidInput,
    };
    io::Error::new(kind, source)
}

/// Native transport operations for a parsed endpoint. The carrier is fixed
/// before entering either future. Neither operation retries another carrier.
pub trait UpstreamIo {
    fn connect(&self) -> impl Future<Output = io::Result<CarrierStream>> + Send;

    /// Confirm the carrier reaches its peer without opening a proxy session.
    fn probe(&self) -> impl Future<Output = io::Result<()>> + Send;
}

impl UpstreamIo for UpstreamAddress {
    async fn connect(&self) -> io::Result<CarrierStream> {
        match self.carrier {
            Carrier::Tcp => crate::transport::connect_tcp_carrier(&self.host, self.port).await,
            Carrier::Quic => crate::quic::connect(&self.host, self.port)
                .await
                .map(|stream| CarrierStream::Quic(Box::new(stream))),
        }
    }

    async fn probe(&self) -> io::Result<()> {
        match self.carrier {
            Carrier::Tcp => crate::transport::connect_tcp_carrier(&self.host, self.port)
                .await
                .map(drop),
            Carrier::Quic => crate::quic::probe(&self.host, self.port).await,
        }
    }
}

/// Connect to a host that may carry a `tcp://` or `quic://` scheme. A bare host,
/// the common case, connects over TCP without allocating an [`UpstreamAddress`].
pub async fn connect_host(host: &str, port: u16) -> io::Result<CarrierStream> {
    let host = host.trim();
    if host.contains("://") {
        return UpstreamAddress::from_host(host, port)
            .map_err(address_error)?
            .connect()
            .await;
    }
    crate::transport::connect_tcp_carrier(bare_host(host).map_err(address_error)?, port).await
}

/// An ordered byte stream. FIN closes only the write half on both carriers.
pub enum CarrierStream {
    Tcp(TcpStream),
    /// A native TCP socket whose physical route must survive the handshake.
    #[cfg(windows)]
    RoutedTcp(TcpStream, crate::transport::egress::EndpointRoute),
    Quic(Box<crate::quic::QuicStream>),
}

impl From<TcpStream> for CarrierStream {
    fn from(stream: TcpStream) -> Self {
        Self::Tcp(stream)
    }
}

impl CarrierStream {
    pub fn quic_connection(&self) -> Option<crate::quic::ConnectionRef> {
        if let Self::Quic(link) = self {
            Some(link.connection_ref())
        } else {
            None
        }
    }

    pub fn carrier(&self) -> Carrier {
        match self {
            Self::Tcp(_) => Carrier::Tcp,
            #[cfg(windows)]
            Self::RoutedTcp(_, _) => Carrier::Tcp,
            Self::Quic(_) => Carrier::Quic,
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(s) => s.local_addr(),
            #[cfg(windows)]
            Self::RoutedTcp(s, _) => s.local_addr(),
            Self::Quic(s) => s.local_addr(),
        }
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(s) => s.peer_addr(),
            #[cfg(windows)]
            Self::RoutedTcp(s, _) => s.peer_addr(),
            Self::Quic(s) => Ok(s.peer_addr()),
        }
    }

    pub fn record_diagnostics(&self, observation: &'static str) {
        match self {
            Self::Tcp(s) => crate::diagnostics::record_socket(observation, s),
            #[cfg(windows)]
            Self::RoutedTcp(s, _) => crate::diagnostics::record_socket(observation, s),
            Self::Quic(s) => s.record_diagnostics(observation),
        }
    }
}

impl AsyncRead for CarrierStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::RoutedTcp(s, _) => Pin::new(s).poll_read(cx, buf),
            Self::Quic(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}
impl AsyncWrite for CarrierStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            Self::RoutedTcp(s, _) => Pin::new(s).poll_write(cx, buf),
            Self::Quic(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::RoutedTcp(s, _) => Pin::new(s).poll_flush(cx),
            Self::Quic(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::RoutedTcp(s, _) => Pin::new(s).poll_shutdown(cx),
            Self::Quic(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}
