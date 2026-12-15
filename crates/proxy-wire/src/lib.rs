//! Shared data types for a native proxy endpoint and its wire protocols.
//! Parsing is independent of listener settings, resolution and transport I/O.
mod endpoint;

pub use endpoint::{AddressError, Carrier, UpstreamAddress, bare_host};
use serde::{Deserialize, Serialize};
use snafu::Snafu;

/// Transport carried by a proxy connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyTransport {
    /// A byte-stream TCP connection.
    #[default]
    Tcp,
    /// A SOCKS5 UDP association whose datagrams are framed over the TCP tunnel.
    UdpAssociate,
    /// ICMP Echo requests to `host`; `port` selects IPv4 (4) or IPv6 (6).
    IcmpEcho,
}

impl ProxyTransport {
    /// Returns whether this is the original TCP transport.
    ///
    /// TCP is omitted from serialized headers so a current client emits the
    /// same JSON shape as clients released before transport negotiation was
    /// introduced. UDP associations must always carry an explicit value.
    pub const fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp)
    }
}

/// One service advertised for an exact carrier and wire version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Control,
    Tcp,
    UdpAssociate,
    IcmpEcho,
}

/// An explicitly selected connection protocol. Legacy is the compatibility
/// default. Authentication failures never trigger fallback.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireProtocol {
    Legacy,
    V3,
}

#[derive(Debug, Snafu)]
#[snafu(display("unsupported wire protocol"))]
pub struct InvalidWireVersion;

impl WireProtocol {
    /// Parse a stable FFI wire version without changing process configuration.
    pub fn from_version(version: i32) -> Result<Self, InvalidWireVersion> {
        match version {
            0 => Ok(Self::Legacy),
            3 => Ok(Self::V3),
            _ => Err(InvalidWireVersion),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_versions_are_explicit() {
        assert_eq!(WireProtocol::from_version(0).unwrap(), WireProtocol::Legacy);
        assert_eq!(WireProtocol::from_version(3).unwrap(), WireProtocol::V3);
        for version in [-1, 1, 2, 4] {
            assert!(WireProtocol::from_version(version).is_err());
        }
    }
}
