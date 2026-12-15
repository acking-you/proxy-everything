use snafu::Snafu;

#[derive(Debug, Snafu)]
pub enum AddressError {
    #[snafu(display("upstream requires host:port"))]
    MissingPort,
    #[snafu(display("upstream requires a nonzero port"))]
    ZeroPort,
    #[snafu(display("invalid upstream port"))]
    Port { source: std::num::ParseIntError },
    #[snafu(display("missing upstream host"))]
    MissingHost,
    #[snafu(display("invalid upstream host"))]
    InvalidHost,
    #[snafu(display("native upstream scheme must be tcp or quic"))]
    Scheme,
    #[snafu(display("native upstream accepts only scheme, host and port"))]
    Components,
    #[snafu(display("invalid upstream URL"))]
    Url { source: url::ParseError },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Carrier {
    #[default]
    Tcp,
    Quic,
}

/// Immutable, per-dial choice. Bare addresses keep their historical TCP meaning.
///
/// Serialized as `{"host", "port", "transport"}`, the spelling the local
/// controller API and saved website rules share. Decoding validates the host
/// and port as [`Self::parse`] does.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "EndpointFields")]
pub struct UpstreamAddress {
    pub host: String,
    pub port: u16,
    #[serde(default, rename = "transport")]
    pub carrier: Carrier,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(serde::Deserialize)]
struct EndpointFields {
    host: String,
    port: u16,
    #[serde(default)]
    transport: Carrier,
}

impl TryFrom<EndpointFields> for UpstreamAddress {
    type Error = AddressError;

    fn try_from(fields: EndpointFields) -> Result<Self, AddressError> {
        if fields.port == 0 {
            return Err(AddressError::ZeroPort);
        }
        let host = bare_host(&fields.host)?;
        let host = if host.len() == fields.host.len() {
            fields.host
        } else {
            host.to_owned()
        };
        Ok(Self {
            host,
            port: fields.port,
            carrier: fields.transport,
        })
    }
}

impl UpstreamAddress {
    pub fn from_host(host: &str, port: u16) -> Result<Self, AddressError> {
        let host = host.trim();
        if !host.contains("://") {
            return Ok(Self {
                host: bare_host(host)?.to_owned(),
                port,
                carrier: Carrier::Tcp,
            });
        }
        let url = url::Url::parse(host).map_err(|source| AddressError::Url { source })?;
        let carrier = match url.scheme() {
            "tcp" => Carrier::Tcp,
            "quic" => Carrier::Quic,
            _ => return Err(AddressError::Scheme),
        };
        if !url.username().is_empty()
            || url.password().is_some()
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(AddressError::Components);
        }
        let host = url.host_str().ok_or(AddressError::MissingHost)?;
        // tcp:// and quic:// are not special schemes, so their host stays opaque:
        // percent-encoded, case-preserved and not IDNA-mapped. Parse it the way an
        // http host is parsed, so DNS and the TLS name see the same name as TCP.
        let host = percent_encoding::percent_decode_str(host)
            .decode_utf8()
            .map_err(|_| AddressError::InvalidHost)?;
        let host = match url::Host::parse(&host).map_err(|_| AddressError::InvalidHost)? {
            url::Host::Domain(domain) => domain,
            url::Host::Ipv4(address) => address.to_string(),
            url::Host::Ipv6(address) => address.to_string(),
        };
        Ok(Self {
            host,
            port: url.port().unwrap_or(port),
            carrier,
        })
    }

    pub fn parse(addr: &str) -> Result<Self, AddressError> {
        if addr.contains("://") {
            let endpoint = Self::from_host(addr, 0)?;
            return if endpoint.port == 0 {
                Err(AddressError::ZeroPort)
            } else {
                Ok(endpoint)
            };
        }
        let (host, port) = addr.rsplit_once(':').ok_or(AddressError::MissingPort)?;
        let port = port
            .parse::<u16>()
            .map_err(|source| AddressError::Port { source })?;
        if port == 0 {
            return Err(AddressError::ZeroPort);
        }
        Self::from_host(host, port)
    }

    /// Preserve the carrier through older host/port APIs without changing their ABI.
    pub fn qualified_host(&self) -> String {
        match self.carrier {
            Carrier::Tcp => self.host.clone(),
            Carrier::Quic if self.host.contains(':') => format!("quic://[{}]", self.host),
            Carrier::Quic => format!("quic://{}", self.host),
        }
    }
}

/// Validate a host without a scheme and strip IPv6 brackets.
pub fn bare_host(host: &str) -> Result<&str, AddressError> {
    if host.is_empty()
        || host.contains(['/', '?', '#', '@'])
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AddressError::InvalidHost);
    }
    Ok(host.trim_start_matches('[').trim_end_matches(']'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_is_explicit_and_legacy_addresses_remain_tcp() {
        let tcp = UpstreamAddress::parse("[::1]:1081").unwrap();
        assert_eq!(tcp.carrier, Carrier::Tcp);
        assert_eq!(tcp.host, "::1");
        let old = serde_json::json!({"host":"[::1]", "port":1081});
        assert_eq!(serde_json::from_value::<UpstreamAddress>(old).unwrap(), tcp);
        let explicit = serde_json::json!({"host":"::1", "port":1081, "transport":"tcp"});
        assert_eq!(serde_json::to_value(&tcp).unwrap(), explicit);
        let invalid_port = serde_json::json!({"host":"edge.example", "port":0});
        assert!(serde_json::from_value::<UpstreamAddress>(invalid_port).is_err());
        let quic = UpstreamAddress::parse("quic://[::1]:10811").unwrap();
        assert_eq!(quic.carrier, Carrier::Quic);
        let encoded = serde_json::to_string(&quic).unwrap();
        assert_eq!(encoded, r#"{"host":"::1","port":10811,"transport":"quic"}"#);
        assert_eq!(
            serde_json::from_str::<UpstreamAddress>(&encoded).unwrap(),
            quic
        );
        assert_eq!(UpstreamAddress::parse("QUIC://[::1]:10811").unwrap(), quic);
        assert_eq!(
            UpstreamAddress::from_host(&quic.qualified_host(), quic.port).unwrap(),
            quic
        );
        assert!(UpstreamAddress::parse("quic://host").is_err());
        assert!(UpstreamAddress::parse("quic://user:password@host:10811").is_err());
        assert!(UpstreamAddress::parse("https://host:10811").is_err());
    }

    #[test]
    fn scheme_hosts_are_normalized_like_bare_hosts() {
        let idn = UpstreamAddress::parse("quic://B\u{fc}cher.Example:10811").unwrap();
        assert_eq!(idn.host, "xn--bcher-kva.example");
        assert_eq!(
            UpstreamAddress::parse("tcp://127.0.0.1:1081").unwrap(),
            UpstreamAddress::parse("127.0.0.1:1081").unwrap()
        );
        assert!(UpstreamAddress::parse("quic://bad%20host:10811").is_err());
        assert_eq!(bare_host("[2001:db8::1]").unwrap(), "2001:db8::1");
        assert!(bare_host("host/path").is_err());
    }
}
