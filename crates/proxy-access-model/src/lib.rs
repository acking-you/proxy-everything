//! Shared, serializable access policy, exact route pins and listener status.
//! Reading the contract needs neither a routing runtime nor an HTTP server.
use proxy_path_quality::Snapshot;
use proxy_route_policy::{GraphId, NodeId, WireChoice};
use proxy_wire::{ProxyTransport, Service, UpstreamAddress, WireProtocol};
use serde::{Deserialize, Serialize};

/// Pinned during editing. A later catalogue refresh cannot reroute traffic.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Hop {
    pub node_id: NodeId,
    #[serde(flatten)]
    pub endpoint: UpstreamAddress,
}

impl Hop {
    /// Compare socket identities, independently of catalogue IDs.
    pub fn same_endpoint(&self, b: &UpstreamAddress) -> bool {
        let a = &self.endpoint;
        a.port == b.port
            && a.carrier == b.carrier
            && a.host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(b.host.trim_end_matches('.'))
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Graph {
    pub id: GraphId,
    pub name: String,
    pub chain: Vec<Hop>,
    pub connect_timeout_ms: u64,
}

pub const MAX_GRAPHS: usize = 64;
pub const MAX_HOPS: usize = 8;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Control,
    Tcp,
    Dns,
    Udp,
    Icmp,
}

impl Class {
    pub fn service(self) -> Service {
        match self {
            Self::Control => Service::Control,
            Self::Tcp | Self::Dns => Service::Tcp,
            Self::Udp => Service::UdpAssociate,
            Self::Icmp => Service::IcmpEcho,
        }
    }

    pub fn transport(self) -> ProxyTransport {
        match self {
            Self::Control | Self::Tcp | Self::Dns => ProxyTransport::Tcp,
            Self::Udp => ProxyTransport::UdpAssociate,
            Self::Icmp => ProxyTransport::IcmpEcho,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Fixed,
    Auto,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPolicy {
    pub mode: Mode,
    pub node_id: NodeId,
    pub endpoints: Vec<UpstreamAddress>,
    /// Select just this saved endpoint for a manual connection. The other
    /// addresses, compatibility grants and discovery settings stay intact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_endpoint: Option<usize>,
    #[serde(default)]
    pub allow_advertised_ports: bool,
    /// Explicit operator assertion for v3/TCP discovery. The built-in key
    /// can never grant the right to add a new port.
    #[serde(default)]
    pub dedicated_key: bool,
    pub wire: WireChoice,
    pub min_wire: WireProtocol,
    #[serde(default)]
    pub legacy_baseline: Vec<usize>,
    pub setup_budget_ms: u64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPolicy {
    pub id: GraphId,
    #[serde(default)]
    pub quality_failover: bool,
    #[serde(default)]
    pub tiers: Vec<Vec<usize>>,
    #[serde(default)]
    pub wire: Option<WireChoice>,
    #[serde(default)]
    pub min_wire: Option<WireProtocol>,
    #[serde(default)]
    pub legacy_baseline: Vec<usize>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSource {
    pub url: String,
    pub sha256: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub version: u16,
    #[serde(default)]
    pub upstream: Option<UpstreamPolicy>,
    /// Exact, locally approved catalogue nodes. Only the node bound to the
    /// configured endpoint is active. A manual upstream keeps its own pins.
    #[serde(default)]
    pub auto_nodes: Vec<UpstreamPolicy>,
    #[serde(default)]
    pub graphs: Vec<GraphPolicy>,
    #[serde(default)]
    pub test_source: Option<TestSource>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            upstream: None,
            auto_nodes: Vec::new(),
            graphs: Vec::new(),
            test_source: None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Apply {
    pub expected_generation: u64,
    pub policy: Policy,
    /// Optional optimistic check of exact chains, in policy order. Required
    /// when rebinding an index to a changed graph.
    #[serde(default)]
    pub expected_chains: Option<Vec<Vec<Hop>>>,
    /// Downgrades require an explicit re-registration of a specific node.
    #[serde(default)]
    pub reset_minimum: Vec<NodeId>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    SavedOrder,
    HigherVersion,
    PreferredQuic,
    AlternativeIsolated,
    AlternativeUnavailable,
    BindingChanged,
    AlternativeDegraded,
    FasterResponse,
    NoCandidate,
    ManagementBinding,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
pub struct ActiveStreams {
    pub v3: u64,
    pub legacy: u64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FixedStreams {
    pub endpoint: UpstreamAddress,
    pub active: ActiveStreams,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardingCheck {
    Pending,
    Confirmed,
    NoReply,
    NoExit,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CandidateStatus {
    pub hop: Hop,
    pub tier: usize,
    pub wire: Option<WireProtocol>,
    pub control_wire: Option<WireProtocol>,
    /// The advertised or verified data service, independent of active sessions.
    /// Unknown while the downstream or its capabilities are unverified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v3_supported: Option<bool>,
    /// Per-service exit check or a verified report of no reachable relay target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarding_check: Option<ForwardingCheck>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub service_unavailable: bool,
    /// This service has already used v3 and cannot be downgraded.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub legacy_locked: bool,
    /// Open ordinary TCP or DNS streams. Graphs report their own HopFlow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<ActiveStreams>,
    pub reachable: Option<bool>,
    pub identity_failure: bool,
    pub advertised: bool,
    pub downlink: bool,
    pub checked_ago_ms: Option<u64>,
    pub expires_in_ms: Option<u64>,
    #[serde(flatten)]
    pub quality: Snapshot,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize, Serialize)]
pub struct Selection {
    pub graph_id: Option<GraphId>,
    pub service: Class,
    pub bound: bool,
    pub selected: Option<usize>,
    pub reason: Reason,
    pub candidates: Vec<CandidateStatus>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize, Serialize)]
pub struct Status {
    pub generation: u64,
    pub sample_seq: u64,
    pub running: bool,
    pub observations_skipped: u64,
    pub locked_nodes: Vec<NodeId>,
    /// Fixed streams and streams outside the current ordinary policy, by exact endpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_streams: Vec<FixedStreams>,
    pub policy: Policy,
    pub selections: Vec<Selection>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Reachable,
    Timeout,
    ConnectionFailed,
}
