//! Relay configuration and load balancing.
//!
//! This module provides dynamic relay configuration for the proxy server,
//! allowing runtime switching between proxy and relay modes.

mod balancer;

pub use balancer::{
    Balancer, LeastConnBalancer, LoadBalancer, RandomBalancer, RoundRobinBalancer, TargetLease,
    WeightedBalancer, create_balancer,
};
use serde::{Deserialize, Serialize};
use snafu::{ResultExt, Snafu};
use url::Url;

/// Load balancing algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalanceAlgo {
    #[default]
    RoundRobin,
    Random,
    Weighted,
    LeastConn,
}

/// Upstream target specification.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UpstreamTarget {
    /// Direct address with optional weight.
    Node { addr: String, weight: u32 },
    /// Reference to a node by ID.
    NodeRef { node_id: String, weight: u32 },
    /// Reference to a node group.
    GroupRef { group_id: String },
    /// External SOCKS5/HTTP proxy URL.
    ExternalProxy { proxy_url: String, weight: u32 },
}

impl std::fmt::Debug for UpstreamTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Node { addr, weight } => f
                .debug_struct("Node")
                .field("addr", addr)
                .field("weight", weight)
                .finish(),
            Self::NodeRef { node_id, weight } => f
                .debug_struct("NodeRef")
                .field("node_id", node_id)
                .field("weight", weight)
                .finish(),
            Self::GroupRef { group_id } => f
                .debug_struct("GroupRef")
                .field("group_id", group_id)
                .finish(),
            Self::ExternalProxy { weight, .. } => f
                .debug_struct("ExternalProxy")
                .field("weight", weight)
                .finish_non_exhaustive(),
        }
    }
}

impl UpstreamTarget {
    pub fn node(addr: impl Into<String>) -> Self {
        Self::Node {
            addr: addr.into(),
            weight: 1,
        }
    }

    pub fn node_weighted(addr: impl Into<String>, weight: u32) -> Self {
        Self::Node {
            addr: addr.into(),
            weight,
        }
    }

    pub fn node_ref(node_id: impl Into<String>) -> Self {
        Self::NodeRef {
            node_id: node_id.into(),
            weight: 1,
        }
    }

    pub fn group_ref(group_id: impl Into<String>) -> Self {
        Self::GroupRef {
            group_id: group_id.into(),
        }
    }

    pub fn external_proxy(proxy_url: impl Into<String>, weight: u32) -> Self {
        Self::ExternalProxy {
            proxy_url: proxy_url.into(),
            weight,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalProxyKind {
    Socks5,
    Http,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExternalProxyTarget {
    pub kind: ExternalProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub remote_dns: bool,
}

impl std::fmt::Debug for ExternalProxyTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalProxyTarget")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("authenticated", &self.username.is_some())
            .field("remote_dns", &self.remote_dns)
            .finish()
    }
}

#[derive(Debug, Snafu)]
pub enum ExternalProxyError {
    #[snafu(display("Invalid proxy URL"))]
    InvalidUrl { source: url::ParseError },
    #[snafu(display("Proxy URL must include a host"))]
    MissingHost,
    #[snafu(display("Unsupported proxy scheme. Use socks5, socks5h, or http"))]
    UnsupportedScheme,
    #[snafu(display("Proxy URL must include an explicit port"))]
    MissingPort,
    #[snafu(display("Proxy URL password requires a username"))]
    MissingUsername,
}

impl ExternalProxyTarget {
    pub fn parse(proxy_url: &str) -> Result<Self, ExternalProxyError> {
        let url = Url::parse(proxy_url).context(InvalidUrlSnafu)?;
        if url.cannot_be_a_base() {
            return MissingHostSnafu.fail();
        }

        let (kind, remote_dns) = match url.scheme() {
            "socks5" => (ExternalProxyKind::Socks5, false),
            "socks5h" => (ExternalProxyKind::Socks5, true),
            "http" => (ExternalProxyKind::Http, false),
            _ => return UnsupportedSchemeSnafu.fail(),
        };

        let host = url
            .host_str()
            .ok_or(ExternalProxyError::MissingHost)?
            .to_owned();
        let port = url.port().ok_or(ExternalProxyError::MissingPort)?;
        let username = match url.username() {
            "" => None,
            value => Some(value.to_string()),
        };
        let password = url.password().map(ToString::to_string);
        if password.is_some() && username.is_none() {
            return MissingUsernameSnafu.fail();
        }

        Ok(Self {
            kind,
            host,
            port,
            username,
            password,
            remote_dns,
        })
    }

    pub fn display_url(&self) -> String {
        let scheme = match (self.kind, self.remote_dns) {
            (ExternalProxyKind::Socks5, true) => "socks5h",
            (ExternalProxyKind::Socks5, false) => "socks5",
            (ExternalProxyKind::Http, _) => "http",
        };
        match &self.username {
            Some(username) => format!("{scheme}://{username}@{}:{}", self.host, self.port),
            None => format!("{scheme}://{}:{}", self.host, self.port),
        }
    }

    pub fn stable_id(&self) -> String {
        self.display_url()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayRoute {
    ProxyServer { addr: String },
    ExternalProxy(ExternalProxyTarget),
}

impl RelayRoute {
    pub fn stable_id(&self) -> String {
        match self {
            Self::ProxyServer { addr } => addr.clone(),
            Self::ExternalProxy(proxy) => proxy.stable_id(),
        }
    }

    pub fn display_addr(&self) -> String {
        match self {
            Self::ProxyServer { addr } => addr.clone(),
            Self::ExternalProxy(proxy) => proxy.display_url(),
        }
    }
}

/// Resolved target with address and weight.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub id: String,
    pub addr: String,
    pub route: RelayRoute,
    pub weight: u32,
    pub healthy: bool,
}

/// Relay configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayConfig {
    pub enabled: bool,
    pub targets: Vec<UpstreamTarget>,
    pub algo: LoadBalanceAlgo,
    #[serde(default = "default_health_check_interval")]
    pub health_check_interval_secs: u64,
}

fn default_health_check_interval() -> u64 {
    30
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            targets: Vec::new(),
            algo: LoadBalanceAlgo::RoundRobin,
            health_check_interval_secs: default_health_check_interval(),
        }
    }
}

impl RelayConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_target(mut self, target: UpstreamTarget) -> Self {
        self.targets.push(target);
        self
    }

    pub fn with_algo(mut self, algo: LoadBalanceAlgo) -> Self {
        self.algo = algo;
        self
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Relay status for monitoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayStatus {
    pub enabled: bool,
    pub algo: LoadBalanceAlgo,
    pub targets: Vec<TargetStatus>,
}

/// Individual target status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetStatus {
    pub addr: String,
    pub healthy: bool,
    pub weight: u32,
    pub connections: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_targets_round_trip_without_printing_proxy_credentials() {
        let url = "socks5://private-user:private-password@localhost:1080";
        let config = RelayConfig::new()
            .with_target(UpstreamTarget::node_weighted("127.0.0.1:1081", 2))
            .with_target(UpstreamTarget::node_ref("one"))
            .with_target(UpstreamTarget::group_ref("two"))
            .with_target(UpstreamTarget::external_proxy(url, 3))
            .with_algo(LoadBalanceAlgo::Weighted)
            .enabled(true);
        let wire = serde_json::to_string(&config).unwrap();
        assert!(wire.contains(r#""type":"external_proxy""#));
        let parsed: RelayConfig = serde_json::from_str(&wire).unwrap();
        assert_eq!(parsed.targets, config.targets);
        assert_eq!(parsed.algo, config.algo);
        let endpoint = ExternalProxyTarget::parse(url).unwrap();
        assert_eq!(
            endpoint.display_url(),
            "socks5://private-user@localhost:1080"
        );
        let debug = format!("{parsed:?} {endpoint:?}");
        assert!(!debug.contains("private-user"));
        assert!(!debug.contains("private-password"));
    }
}
