//! Typed operations shared by REST and MCP. Remote inputs name catalogue
//! entries, never arbitrary sockets. Only the trusted app pins addresses.
use proxy_core::upstream::Carrier;
use proxy_routing::{
    Graph, GraphActivity, GraphId, Health, Hop, NodeId, ProbeError, ProbeEvent, ProbePolicy,
    ProbeReceipt, ProbeRequest, RoutePreview, SchedulerStatus, Site, SiteRules,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{ApiError, Host, Node, Shared};

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct NodeRef {
    node_id: NodeId,
    transport: Carrier,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct GraphInput {
    /// Stable ID of the graph. Letters, digits, underscores or hyphens.
    pub id: GraphId,
    name: String,
    /// Highest priority first. Choose 1–8 endpoints from get_proxy_state.
    chain: Vec<NodeRef>,
    /// Per candidate. Defaults to 3000 and accepts 100–10000.
    #[serde(default = "default_timeout")]
    connect_timeout_ms: u64,
    /// Atomically make this the default for unmatched destinations.
    #[serde(default)]
    make_default: bool,
}

fn default_timeout() -> u64 {
    3000
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct GraphKey {
    pub id: GraphId,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct PromoteInput {
    pub id: GraphId,
    node: NodeRef,
    /// Also resume all saved graph bindings in the same update.
    #[serde(default)]
    resume: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct PauseInput {
    /// Use the ordinary upstream for graph destinations until resumed.
    paused: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
// Required property, nullable value. A field-level schemars(required)
// would remove null from the advertised schema and break clearing via MCP.
#[schemars(extend("required" = ["graph_id"]))]
pub(super) struct DefaultInput {
    /// Restore the previous routing mode by sending an explicit null.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub graph_id: Option<GraphId>,
}

#[derive(Serialize, JsonSchema)]
pub(super) struct RouteList {
    graphs: Vec<Graph>,
    default_graph: Option<GraphId>,
    graphs_paused: bool,
    activity: Vec<GraphActivity>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Destination {
    /// Full HTTP(S) URL. Only its host and effective port are matched.
    url: Option<String>,
    /// Alternatively provide a concrete host and optional port.
    host: Option<String>,
    port: Option<u16>,
}

impl Destination {
    pub fn resolve(self, rules: &SiteRules) -> Result<RoutePreview, ApiError> {
        let invalid = ApiError::InvalidRule;
        let site: Site = match (self.url, self.host, self.port) {
            (Some(url), None, None) => url.parse().map_err(|_| invalid)?,
            (None, Some(host), port) if !host.contains(['/', '@', '?', '#']) => {
                let mut host = if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
                    format!("[{ip}]")
                } else {
                    host
                };
                if let Some(port) = port {
                    host.push(':');
                    host.push_str(&port.to_string());
                }
                host.parse().map_err(|_| invalid)?
            }
            _ => return Err(invalid),
        };
        rules.preview(&site).map_err(|_| invalid)
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Scope {
    Active,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ProbeInput {
    /// Check the active set, a whole graph or one node with its transport.
    /// Include graph_id with a node to check the saved address in that graph.
    scope: Option<Scope>,
    graph_id: Option<GraphId>,
    node_id: Option<NodeId>,
    transport: Option<Carrier>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct EventInput {
    pub limit: Option<usize>,
}

#[derive(Serialize, JsonSchema)]
pub(super) struct Events {
    pub events: Vec<ProbeEvent>,
}

#[derive(Serialize, JsonSchema)]
pub(super) struct NodeHealth {
    pub nodes: Vec<Health>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct SchedulerPatch {
    /// Native Ping with the profile key, or transport-only checks for independent control keys.
    mode: Option<proxy_routing::ProbeMode>,
    /// Pause periodic probes without interrupting in-flight work.
    enabled: Option<bool>,
    /// 5–3600 seconds.
    interval_s: Option<u64>,
    /// 1 second to interval_s.
    recheck_s: Option<u64>,
    /// 0–30 seconds.
    jitter_s: Option<u64>,
    /// Concurrent scheduled and manual checks combined, 1–16.
    max_concurrency: Option<usize>,
    /// How long to monitor idle graphs, 1–86400 seconds.
    idle_grace_s: Option<u64>,
}

impl SchedulerPatch {
    fn merge(self, policy: &mut ProbePolicy) {
        policy.mode = self.mode.unwrap_or(policy.mode);
        policy.enabled = self.enabled.unwrap_or(policy.enabled);
        policy.interval_s = self.interval_s.unwrap_or(policy.interval_s);
        policy.recheck_s = self.recheck_s.unwrap_or(policy.recheck_s);
        policy.jitter_s = self.jitter_s.unwrap_or(policy.jitter_s);
        policy.max_concurrency = self.max_concurrency.unwrap_or(policy.max_concurrency);
        policy.idle_grace_s = self.idle_grace_s.unwrap_or(policy.idle_grace_s);
    }
}

impl From<ProbeError> for ApiError {
    fn from(error: ProbeError) -> Self {
        match error {
            ProbeError::Busy => Self::Busy,
            ProbeError::UnknownGraph => Self::UnknownGraph,
            ProbeError::UnknownNode => Self::UnknownNode,
            ProbeError::NotRunning => Self::NotRunning,
        }
    }
}

fn pin(nodes: &[Node], key: NodeRef) -> Result<Hop, ApiError> {
    let node = nodes
        .iter()
        .find(|n| n.id == key.node_id)
        .ok_or(ApiError::UnknownNode)?;
    let endpoint = node
        .endpoint(key.transport)
        .ok_or(ApiError::UnsupportedTransport)?;
    Ok(Hop {
        node_id: key.node_id,
        endpoint: endpoint.clone(),
    })
}

impl<H: Host> Shared<H> {
    pub(super) fn routes(&self) -> RouteList {
        let (config, status) = self.rules.inspect();
        RouteList {
            graphs: config.graphs().to_vec(),
            default_graph: config.default_graph().cloned(),
            graphs_paused: config.graphs_paused(),
            activity: status.graphs,
        }
    }

    pub(super) async fn set_graph(&self, input: GraphInput) -> Result<RouteList, ApiError> {
        if !(1..=proxy_routing::MAX_HOPS).contains(&input.chain.len()) {
            return Err(ApiError::InvalidGraph);
        }
        let nodes = self.host.nodes().await?;
        let graph = Graph {
            id: input.id,
            name: input.name.trim().to_owned(),
            connect_timeout_ms: input.connect_timeout_ms,
            chain: input
                .chain
                .into_iter()
                .map(|key| pin(&nodes, key))
                .collect::<Result<_, _>>()?,
        };
        self.edit_rules(move |rules| rules.set_graph(graph, input.make_default))
            .await?;
        Ok(self.routes())
    }

    pub(super) async fn delete_graph(&self, id: GraphId) -> Result<RouteList, ApiError> {
        self.edit_rules(move |rules| rules.delete_graph(&id))
            .await?;
        Ok(self.routes())
    }

    pub(super) async fn promote(&self, input: PromoteInput) -> Result<RouteList, ApiError> {
        let node = pin(&self.host.nodes().await?, input.node)?;
        self.edit_rules(move |rules| rules.promote_graph_node(&input.id, node, input.resume))
            .await?;
        Ok(self.routes())
    }

    pub(super) async fn pause_graphs(&self, input: PauseInput) -> Result<RouteList, ApiError> {
        self.edit_rules(move |rules| rules.set_graphs_paused(input.paused))
            .await?;
        Ok(self.routes())
    }

    pub(super) async fn set_default(&self, input: DefaultInput) -> Result<RouteList, ApiError> {
        self.edit_rules(move |rules| rules.set_default(input.graph_id))
            .await?;
        Ok(self.routes())
    }

    pub(super) async fn patch_scheduler(
        &self,
        input: SchedulerPatch,
    ) -> Result<SchedulerStatus, ApiError> {
        self.edit_rules(move |rules| rules.update_scheduler(|p| input.merge(p)))
            .await?;
        Ok(self.rules.status())
    }

    pub(super) fn health(&self) -> NodeHealth {
        NodeHealth {
            nodes: self.rules.status().nodes,
        }
    }

    pub(super) fn events(&self, limit: Option<usize>) -> Result<Events, ApiError> {
        let limit = limit.unwrap_or(20);
        if !(1..=128).contains(&limit) {
            return Err(ApiError::InvalidRequest);
        }
        Ok(Events {
            events: self.rules.events(limit),
        })
    }

    pub(super) async fn probe(&self, input: ProbeInput) -> Result<ProbeReceipt, ApiError> {
        let request = match (input.scope, input.graph_id, input.node_id, input.transport) {
            (Some(Scope::Active), None, None, None) => ProbeRequest::Active,
            (None, Some(id), None, None) => ProbeRequest::Graph(id),
            (None, Some(id), Some(node_id), Some(transport)) => {
                let config = self.rules.snapshot();
                let graph = config
                    .graphs()
                    .iter()
                    .find(|graph| graph.id == id)
                    .ok_or(ApiError::UnknownGraph)?;
                let mut matches = graph
                    .chain
                    .iter()
                    .filter(|hop| hop.node_id == node_id && hop.endpoint.carrier == transport);
                let hop = matches.next().ok_or(ApiError::UnknownNode)?;
                if matches.next().is_some() {
                    return Err(ApiError::InvalidRequest);
                }
                ProbeRequest::Pinned(hop.clone())
            }
            (None, None, Some(node_id), Some(transport)) => ProbeRequest::Node(pin(
                &self.host.nodes().await?,
                NodeRef { node_id, transport },
            )?),
            _ => return Err(ApiError::InvalidRequest),
        };
        self.rules.request_probe(request).map_err(Into::into)
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct RefreshAccess {
    node_id: NodeId,
}

#[derive(Serialize, JsonSchema)]
pub(super) struct AccessReceipt {
    queued: usize,
}

impl From<proxy_routing::access::PolicyError> for ApiError {
    fn from(error: proxy_routing::access::PolicyError) -> Self {
        use proxy_routing::access::PolicyError;
        match error {
            PolicyError::Invalid { .. } => Self::InvalidAccess,
            PolicyError::Conflict => Self::AccessConflict,
            PolicyError::Minimum => Self::WireMinimum,
            PolicyError::UnknownNode => Self::UnknownNode,
            PolicyError::Offline => Self::Unavailable,
            PolicyError::Storage { .. } | PolicyError::Worker { .. } => {
                tracing::warn!(error=%proxy_core::util::error_report(&error), "access policy operation failed");
                Self::Unavailable
            }
        }
    }
}

impl<H: Host> Shared<H> {
    pub(super) async fn set_access(
        &self,
        input: proxy_routing::access::Apply,
    ) -> Result<proxy_routing::access::Status, ApiError> {
        let _ordered = self.edits.lock().await;
        let (generation, previous) = self.rules.access_policy();
        if generation != input.expected_generation {
            return Err(ApiError::AccessConflict);
        }
        // The controller cannot grant itself the right to contact an arbitrary
        // test server or expand a catalogue with a server-chosen port.
        if input.policy.test_source.is_some() && input.policy.test_source != previous.test_source {
            return Err(ApiError::InvalidAccess);
        }
        if let Some(up) = &input.policy.upstream {
            let authorized = previous.upstream.as_ref().is_some_and(|old| {
                old.node_id == up.node_id
                    && old.endpoints == up.endpoints
                    && (old.dedicated_key || !up.dedicated_key)
                    && (old.allow_advertised_ports || !up.allow_advertised_ports)
            });
            if !authorized {
                if up.allow_advertised_ports || up.dedicated_key {
                    return Err(ApiError::InvalidAccess);
                }
                let nodes = self.host.nodes().await?;
                let node = nodes
                    .iter()
                    .find(|n| n.id == up.node_id)
                    .ok_or(ApiError::UnknownNode)?;
                if !up.endpoints.iter().all(|e| node.endpoints.contains(e)) {
                    return Err(ApiError::UnsupportedTransport);
                }
            }
        }
        let rules = self.rules.clone();
        tokio::task::spawn_blocking(move || rules.apply_access(input))
            .await
            .map_err(|_| ApiError::Unavailable)??;
        Ok(self.rules.access_status())
    }

    pub(super) fn refresh_access(&self, request: RefreshAccess) -> Result<AccessReceipt, ApiError> {
        let queued = self.rules.refresh_access(&request.node_id)?;
        Ok(AccessReceipt { queued })
    }
}
