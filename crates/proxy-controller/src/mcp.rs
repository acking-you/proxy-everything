//! The controller's operations as Model Context Protocol tools, served over
//! Streamable HTTP at [`PATH`] behind the controller's bearer token.
//!
//! Schemas and execution share the same pinned endpoints and route policy as REST.
use std::sync::Arc;

use proxy_core::upstream::{Carrier, UpstreamAddress};
use proxy_routing::{
    NodeId, ProbeReceipt, RoutePreview, Rule, RuleSet, SchedulerStatus, Site, Target,
};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{Json, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::routes::{
    DefaultInput, Destination, EventInput, Events, GraphInput, GraphKey, NodeHealth, PauseInput,
    ProbeInput, PromoteInput, RouteList, SchedulerPatch,
};
use super::{ApiError, Host, Node, Selection, Shared, Status};

pub(super) const PATH: &str = "/mcp";
const MAX_BODY_BYTES: usize = 64 * 1024;
const INSTRUCTIONS: &str =
    "CipherRelay is the local encrypted proxy on this computer. get_proxy_state reads the \
     listener, the ordinary upstream, the default graph, available nodes and website rules. \
     switch_node changes the ordinary upstream. set_route_graphs_paused can route graph \
     destinations through it without deleting bindings. set_website_rule sends one website \
     directly, through a node or through a saved route graph. Website host patterns use * as a \
     glob, for example *media*. list_route_graphs and resolve_route explain new connections. \
     get_probe_scheduler shows health checks. get_access_status separates Ping from forwarding \
     quality. Changes apply to new connections. Only switch_node can also close open ones.";

pub(super) type Service<H> = StreamableHttpService<Tools<H>, NeverSessionManager>;

/// Stateless, with plain JSON responses: every tool answers in one reply.
pub(super) fn service<H: Host>(shared: Arc<Shared<H>>, stop: CancellationToken) -> Service<H> {
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_max_request_body_bytes(MAX_BODY_BYTES)
        .with_cancellation_token(stop);
    StreamableHttpService::new(
        move || Ok(Tools::new(shared.clone())),
        Arc::default(),
        config,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(super) enum Transport {
    Tcp,
    Quic,
}

impl From<Carrier> for Transport {
    fn from(carrier: Carrier) -> Self {
        match carrier {
            Carrier::Tcp => Self::Tcp,
            Carrier::Quic => Self::Quic,
        }
    }
}

impl From<Transport> for Carrier {
    fn from(transport: Transport) -> Self {
        match transport {
            Transport::Tcp => Self::Tcp,
            Transport::Quic => Self::Quic,
        }
    }
}

/// Where a node is reached.
#[derive(Serialize, JsonSchema)]
pub(super) struct Endpoint {
    host: String,
    port: u16,
    transport: Transport,
}

impl From<&UpstreamAddress> for Endpoint {
    fn from(address: &UpstreamAddress) -> Self {
        Self {
            host: address.host.clone(),
            port: address.port,
            transport: address.carrier.into(),
        }
    }
}

#[derive(Serialize, JsonSchema)]
pub(super) struct NodeEntry {
    id: String,
    /// At most one per transport.
    endpoints: Vec<Endpoint>,
}

#[derive(Serialize, JsonSchema)]
pub(super) struct ActiveUpstream {
    /// Null when the endpoint is not in the node list.
    node_id: Option<String>,
    endpoint: Endpoint,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(super) enum RuleRoute {
    Direct,
    Node,
    Graph,
}

#[derive(Serialize, JsonSchema)]
pub(super) struct WebsiteRule {
    /// Canonical hostname, hostname glob, or IP address with an optional port.
    site: String,
    route: RuleRoute,
    #[serde(skip_serializing_if = "Option::is_none")]
    graph_id: Option<String>,
    /// Set when the route is `node`.
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<String>,
    /// The endpoint pinned when the rule was saved, for a `node` route.
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<Endpoint>,
}

/// State returned by the original listener, switching and website tools.
#[derive(Serialize, JsonSchema)]
pub(super) struct ProxyState {
    /// Whether the local proxy listener is running.
    running: bool,
    local_port: Option<u16>,
    /// Normal upstream when no website or default graph takes precedence. Null while stopped.
    active: Option<ActiveUpstream>,
    /// Graph used for unmatched websites, when configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    default_graph: Option<String>,
    /// The ordinary upstream replaces all graph routes until resumed.
    graphs_paused: bool,
    /// Selectable nodes, when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    nodes: Option<Vec<NodeEntry>>,
    /// Maximum number of website rules in this profile. Change it through REST at /v1/rules/limit.
    website_rule_limit: u32,
    /// Saved website rules, sorted by match class and site.
    website_rules: Vec<WebsiteRule>,
}

impl ProxyState {
    fn new(status: Status, nodes: Option<Vec<Node>>, rules: &RuleSet) -> Self {
        let Status {
            running,
            local_port,
            active,
        } = status;
        Self {
            running,
            local_port,
            active: active.map(|active| ActiveUpstream {
                node_id: active.node_id.map(String::from),
                endpoint: (&active.endpoint).into(),
            }),
            default_graph: rules.default_graph().map(|id| id.as_str().to_owned()),
            graphs_paused: rules.graphs_paused(),
            nodes: nodes.map(|nodes| {
                nodes
                    .into_iter()
                    .map(|node| NodeEntry {
                        endpoints: node.endpoints.iter().map(Endpoint::from).collect(),
                        id: node.id.into(),
                    })
                    .collect()
            }),
            website_rule_limit: rules.rule_limit().get(),
            website_rules: rules
                .rules()
                .iter()
                .map(|rule| match &rule.target {
                    Target::Direct => WebsiteRule {
                        site: rule.site.to_string(),
                        route: RuleRoute::Direct,
                        graph_id: None,
                        node_id: None,
                        endpoint: None,
                    },
                    Target::Graph { graph_id } => WebsiteRule {
                        site: rule.site.to_string(),
                        route: RuleRoute::Graph,
                        graph_id: Some(graph_id.as_str().to_owned()),
                        node_id: None,
                        endpoint: None,
                    },
                    Target::Node { node_id, endpoint } => WebsiteRule {
                        site: rule.site.to_string(),
                        route: RuleRoute::Node,
                        graph_id: None,
                        node_id: Some(node_id.to_string()),
                        endpoint: Some(endpoint.into()),
                    },
                })
                .collect(),
        }
    }
}

fn yes() -> bool {
    true
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct StateRequest {
    /// Include the node list. Leave it out of repeated reads to save tokens.
    #[serde(default = "yes")]
    include_nodes: bool,
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct SwitchRequest {
    /// A node ID from get_proxy_state.
    node_id: String,
    /// Defaults to TCP when the node offers it, otherwise its only transport.
    transport: Option<Transport>,
    /// Also close the connections already open through the local proxy.
    #[serde(default)]
    close_existing: bool,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(super) enum Route {
    /// Connect without a proxy.
    Direct,
    /// Always use `node_id`, over `transport`.
    Node,
    /// Use a saved graph in priority order.
    Graph,
    /// Delete the rule, so the website follows the normal routing again.
    Default,
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct RuleRequest {
    /// A host, `*.example.com` for subdomains, or a glob such as `*media*`.
    /// Use `:port` to restrict the match. HTTP(S) URLs keep their host and effective port.
    site: String,
    route: Route,
    /// Previous site when atomically renaming a saved rule.
    previous: Option<String>,
    /// Required for a graph route.
    graph_id: Option<String>,
    /// Required when `route` is `node`.
    node_id: Option<String>,
    /// For a `node` route. Defaults as in switch_node.
    transport: Option<Transport>,
}

pub(super) struct Tools<H> {
    shared: Arc<Shared<H>>,
    tool_router: ToolRouter<Self>,
}

impl<H> Clone for Tools<H> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            tool_router: self.tool_router.clone(),
        }
    }
}

#[tool_router]
impl<H: Host> Tools<H> {
    fn new(shared: Arc<Shared<H>>) -> Self {
        Self {
            shared,
            tool_router: Self::tool_router(),
        }
    }

    /// Read the access policy, verified wire versions and actual forwarding quality.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_access_status(&self) -> Result<Json<proxy_routing::access::Status>, String> {
        Ok(Json(self.shared.rules.access_status()))
    }

    /// Replace the policy for existing catalogue endpoints and graphs at the expected generation.
    /// Only the local app can authorize a new test source or advertised ports.
    #[tool(annotations(destructive_hint = true, open_world_hint = false))]
    async fn set_access_policy(
        &self,
        params: Parameters<proxy_routing::access::Apply>,
    ) -> Result<Json<proxy_routing::access::Status>, String> {
        self.shared
            .set_access(params.0)
            .await
            .map(Json)
            .map_err(failure)
    }

    /// Queue a coalesced capability refresh on a node already bound to this listener.
    #[tool(annotations(destructive_hint = false, open_world_hint = true))]
    async fn refresh_access(
        &self,
        params: Parameters<super::routes::RefreshAccess>,
    ) -> Result<Json<super::routes::AccessReceipt>, String> {
        self.shared
            .refresh_access(params.0)
            .map(Json)
            .map_err(failure)
    }

    /// Read ordered fallback graphs, the default ID and per-pin open streams and successful routes
    /// in the last 60 seconds.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_route_graphs(&self) -> Result<Json<RouteList>, String> {
        Ok(Json(self.shared.routes()))
    }

    /// Create or replace a graph using existing catalogue endpoints. No live streams move.
    #[tool(annotations(destructive_hint = false, open_world_hint = false))]
    async fn set_route_graph(
        &self,
        params: Parameters<GraphInput>,
    ) -> Result<Json<RouteList>, String> {
        self.shared
            .set_graph(params.0)
            .await
            .map(Json)
            .map_err(failure)
    }

    /// Add or move one catalogue endpoint to first priority, keeping the other fallbacks in order.
    #[tool(annotations(destructive_hint = false, open_world_hint = false))]
    async fn promote_route_node(
        &self,
        params: Parameters<PromoteInput>,
    ) -> Result<Json<RouteList>, String> {
        self.shared
            .promote(params.0)
            .await
            .map(Json)
            .map_err(failure)
    }

    /// Pause or resume default and website graphs. Direct and fixed node rules remain in force.
    #[tool(annotations(destructive_hint = false, open_world_hint = false))]
    async fn set_route_graphs_paused(
        &self,
        params: Parameters<PauseInput>,
    ) -> Result<Json<RouteList>, String> {
        self.shared
            .pause_graphs(params.0)
            .await
            .map(Json)
            .map_err(failure)
    }

    /// Delete an unreferenced graph. A default graph or a graph used by a rule cannot be deleted.
    #[tool(annotations(destructive_hint = true, open_world_hint = false))]
    async fn delete_route_graph(
        &self,
        params: Parameters<GraphKey>,
    ) -> Result<Json<RouteList>, String> {
        self.shared
            .delete_graph(params.0.id)
            .await
            .map(Json)
            .map_err(failure)
    }

    /// Choose the graph for unmatched websites. An explicit null restores regular routing.
    #[tool(annotations(destructive_hint = false, open_world_hint = false))]
    async fn set_default_route(
        &self,
        params: Parameters<DefaultInput>,
    ) -> Result<Json<RouteList>, String> {
        self.shared
            .set_default(params.0)
            .await
            .map(Json)
            .map_err(failure)
    }

    /// Preview a host or URL against website rules and node health without generating traffic.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn resolve_route(
        &self,
        params: Parameters<Destination>,
    ) -> Result<Json<RoutePreview>, String> {
        params
            .0
            .resolve(&self.shared.rules)
            .map(Json)
            .map_err(failure)
    }

    /// Read the last 30 local days of proxy payload bytes by successful upstream.
    /// Empty days are omitted. A null endpoint groups excess nodes.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_traffic_usage(&self) -> Result<Json<proxy_usage::Snapshot>, String> {
        self.shared.host.usage().await.map(Json).map_err(failure)
    }

    /// Read probe policy, graph flows, health and remaining time to the next probe.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_probe_scheduler(&self) -> Result<Json<SchedulerStatus>, String> {
        Ok(Json(self.shared.rules.status()))
    }

    /// Update supplied policy fields only. Set enabled to false to pause automatic probes.
    #[tool(annotations(destructive_hint = false, open_world_hint = false))]
    async fn set_probe_scheduler(
        &self,
        params: Parameters<SchedulerPatch>,
    ) -> Result<Json<SchedulerStatus>, String> {
        self.shared
            .patch_scheduler(params.0)
            .await
            .map(Json)
            .map_err(failure)
    }

    /// Read cached reachability, elapsed time and expiration for pinned endpoints.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_node_health(&self) -> Result<Json<NodeHealth>, String> {
        Ok(Json(self.shared.health()))
    }

    /// Queue checks for active graphs, one graph or a selected catalogue endpoint. Read health to
    /// see results.
    #[tool(annotations(destructive_hint = false, open_world_hint = true))]
    async fn run_node_probe(
        &self,
        params: Parameters<ProbeInput>,
    ) -> Result<Json<ProbeReceipt>, String> {
        self.shared.probe(params.0).await.map(Json).map_err(failure)
    }

    /// Read recent connection decisions and probe results, newest first. Limit is 1–128.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn list_probe_events(
        &self,
        params: Parameters<EventInput>,
    ) -> Result<Json<Events>, String> {
        self.shared
            .events(params.0.limit)
            .map(Json)
            .map_err(failure)
    }

    /// Read the proxy's state: listener, active upstream, nodes and website rules.
    #[tool(annotations(read_only_hint = true, open_world_hint = false))]
    async fn get_proxy_state(
        &self,
        params: Parameters<StateRequest>,
    ) -> Result<Json<ProxyState>, String> {
        let shared = &self.shared;
        let nodes = match params.0.include_nodes {
            true => Some(shared.host.nodes().await.map_err(failure)?),
            false => None,
        };
        let status = shared.host.status().await.map_err(failure)?;
        Ok(Json(ProxyState::new(
            status,
            nodes,
            &shared.rules.snapshot(),
        )))
    }

    /// Select the node and transport that new proxy connections use. The local
    /// listener keeps running; the proxy must already be started.
    #[tool(annotations(destructive_hint = false, open_world_hint = false))]
    async fn switch_node(
        &self,
        params: Parameters<SwitchRequest>,
    ) -> Result<Json<ProxyState>, String> {
        let SwitchRequest {
            node_id,
            transport,
            close_existing,
        } = params.0;
        let status = async {
            let node_id = node_id_from(node_id)?;
            let transport = match transport {
                Some(transport) => transport.into(),
                None => self.shared.resolve_endpoint(&node_id, None).await?.carrier,
            };
            self.shared
                .host
                .switch(Selection {
                    node_id,
                    transport,
                    close_existing,
                })
                .await
        }
        .await
        .map_err(failure)?;
        Ok(Json(ProxyState::new(
            status,
            None,
            &self.shared.rules.snapshot(),
        )))
    }

    /// Route one website directly, through a node or graph, or back to the
    /// default route. Exact hosts win over subdomain rules, followed by other
    /// globs. Within a class, more literal text wins, then a port qualifier.
    /// Remaining glob ties use alphabetical order. Saved rules persist.
    #[tool(annotations(destructive_hint = false, open_world_hint = false))]
    async fn set_website_rule(
        &self,
        params: Parameters<RuleRequest>,
    ) -> Result<Json<ProxyState>, String> {
        let RuleRequest {
            previous,
            site,
            route,
            graph_id,
            node_id,
            transport,
        } = params.0;
        let shared = &self.shared;
        let rules = async {
            let site: Site = site.parse().map_err(|_| ApiError::InvalidRule)?;
            let previous = previous
                .as_deref()
                .map(str::parse)
                .transpose()
                .map_err(|_| ApiError::InvalidRule)?;
            let target = match route {
                Route::Graph => Target::Graph {
                    graph_id: graph_id
                        .ok_or(ApiError::InvalidRule)?
                        .try_into()
                        .map_err(|_| ApiError::InvalidRule)?,
                },
                Route::Default if previous.is_some() => return Err(ApiError::InvalidRule),
                Route::Default => return shared.remove_rule(site).await,
                Route::Direct => Target::Direct,
                Route::Node => {
                    let node_id = node_id_from(node_id.ok_or(ApiError::InvalidRule)?)?;
                    shared
                        .node_target(node_id, transport.map(Carrier::from))
                        .await?
                }
            };
            shared.set_rule(previous, Rule { site, target }).await
        }
        .await
        .map_err(failure)?;
        let status = shared.host.status().await.map_err(failure)?;
        Ok(Json(ProxyState::new(status, None, &rules)))
    }
}

#[tool_handler]
impl<H: Host> ServerHandler for Tools<H> {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new("cipherrelay", env!("CARGO_PKG_VERSION"))
                    .with_title("CipherRelay"),
            )
            .with_instructions(INSTRUCTIONS)
    }
}

fn node_id_from(id: String) -> Result<NodeId, ApiError> {
    NodeId::try_from(id).map_err(|_| ApiError::UnknownNode)
}

/// A tool error the model can act on: the stable kind, then what to do.
fn failure(error: ApiError) -> String {
    match serde_json::to_value(error) {
        Ok(serde_json::Value::String(kind)) => format!("{kind}: {error}"),
        _ => error.to_string(),
    }
}
