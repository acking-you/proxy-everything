//! Runtime-only state. The connection path reads one published profile and
//! checks one atomic deadline per candidate. No network I/O holds a profile or status lock.
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
pub use proxy_access_model::Outcome;
use proxy_core::secure_transport::WireProtocol;
use serde::Serialize;
use snafu::Snafu;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::flow::{Flow, HopFlow};
use super::{GraphId, Hop, ProbePolicy, RuleSet, Site, SiteRules, Target};

const EVENT_LIMIT: usize = 128;
const EXTRA_LIMIT: usize = 32;
const QUEUE_LIMIT: usize = super::MAX_GRAPHS * super::MAX_HOPS + EXTRA_LIMIT;

#[derive(Debug)]
pub(crate) struct Profile {
    pub config: Arc<RuleSet>,
    pub graphs: HashMap<GraphId, Arc<LiveGraph>>,
    pub endpoints: HashMap<Hop, Arc<Endpoint>>,
}

impl Profile {
    pub fn new(config: Arc<RuleSet>, previous: Option<&Self>, extra: &[Arc<Endpoint>]) -> Self {
        let mut endpoints = HashMap::new();
        let mut graphs = HashMap::new();
        for spec in config.graphs() {
            let old = previous.and_then(|p| p.graphs.get(&spec.id));
            let usage = old.map(|g| g.usage.clone()).unwrap_or_default();
            let chain = spec
                .chain
                .iter()
                .map(|hop| {
                    let node = endpoints
                        .entry(hop.clone())
                        .or_insert_with(|| {
                            previous
                                .filter(|p| p.config.scheduler().mode == config.scheduler().mode)
                                .and_then(|p| p.endpoints.get(hop))
                                .or_else(|| extra.iter().find(|node| node.hop == *hop))
                                .cloned()
                                .unwrap_or_else(|| Arc::new(Endpoint::new(hop.clone())))
                        })
                        .clone();
                    let flow = old
                        .and_then(|g| g.chain.iter().find(|pin| pin.node.hop == *hop))
                        .map(|pin| pin.flow.clone())
                        .unwrap_or_default();
                    LiveHop { node, flow }
                })
                .collect();
            graphs.insert(
                spec.id.clone(),
                Arc::new(LiveGraph {
                    id: spec.id.clone(),
                    chain,
                    usage,
                    timeout: Duration::from_millis(spec.connect_timeout_ms),
                }),
            );
        }
        Self {
            config,
            graphs,
            endpoints,
        }
    }
}

#[derive(Debug, Default)]
struct Usage {
    last: AtomicU64,
    count: AtomicU64,
}

#[derive(Debug)]
struct LiveHop {
    node: Arc<Endpoint>,
    flow: Arc<Flow>,
}

#[derive(Debug)]
pub(crate) struct LiveGraph {
    pub id: GraphId,
    chain: Box<[LiveHop]>,
    usage: Arc<Usage>,
    timeout: Duration,
}

impl LiveGraph {
    pub(crate) fn nodes(&self) -> impl Iterator<Item = &Arc<Endpoint>> {
        self.chain.iter().map(|pin| &pin.node)
    }

    fn activity(&self, now: u64, running: bool, policy: ProbePolicy) -> GraphActivity {
        let last = self.usage.last.load(Ordering::Acquire);
        GraphActivity {
            graph_id: self.id.clone(),
            active: running && self.active(now, policy),
            connections: self.usage.count.load(Ordering::Acquire),
            last_use_ago_ms: (last != 0).then(|| now.saturating_sub(last)),
            flows: self
                .chain
                .iter()
                .filter_map(|pin| pin.flow.snapshot(&pin.node.hop, now))
                .collect(),
        }
    }

    pub fn expiry(&self, policy: ProbePolicy) -> Option<u64> {
        (self.usage.count.load(Ordering::Acquire) == 0)
            .then(|| self.usage.last.load(Ordering::Acquire) + policy.idle_grace_s * 1000)
    }

    pub fn active(&self, now: u64, policy: ProbePolicy) -> bool {
        let last = self.usage.last.load(Ordering::Acquire);
        self.usage.count.load(Ordering::Acquire) != 0
            || (last != 0 && now.saturating_sub(last) < policy.idle_grace_s * 1000)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reachability {
    #[default]
    Unknown,
    Reachable,
    Unreachable,
}

#[derive(Debug, Default)]
pub(crate) struct Status {
    sequence: u64,
    outcome: Option<Outcome>,
    elapsed_ms: u64,
    checked_ms: u64,
    expires_ms: u64,
    pub due_ms: Option<u64>,
    pub expedite: bool,
    pub pending: bool,
    pub probing: bool,
}

impl Status {
    fn state(&self, now: u64) -> Reachability {
        match self.outcome {
            _ if self.expires_ms <= now => Reachability::Unknown,
            Some(Outcome::Reachable) => Reachability::Reachable,
            Some(_) => Reachability::Unreachable,
            None => Reachability::Unknown,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Endpoint {
    pub id: u64,
    pub hop: Hop,
    blocked_until: AtomicU64,
    pub verification: super::check::Verification,
    pub passive: super::access::Passive,
    pub status: Mutex<Status>,
}

impl Endpoint {
    fn new(hop: Hop) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            hop,
            blocked_until: AtomicU64::new(0),
            verification: Default::default(),
            passive: Default::default(),
            status: Mutex::default(),
        }
    }

    pub fn blocked(&self, now: u64) -> bool {
        self.blocked_until.load(Ordering::Acquire) > now
    }

    pub fn reset(&self, sequence: u64) {
        let mut status = self.status.lock();
        *status = Status {
            sequence,
            ..Status::default()
        };
        self.blocked_until.store(0, Ordering::Release);
        self.verification.invalidate();
        self.passive.clear();
    }

    pub(crate) fn health(&self, now: u64) -> Health {
        let status = self.status.lock();
        Health {
            hop: self.hop.clone(),
            state: status.state(now),
            outcome: status.outcome,
            latency_ms: status.outcome.map(|_| status.elapsed_ms),
            checked_ago_ms: status
                .outcome
                .map(|_| now.saturating_sub(status.checked_ms)),
            expires_in_ms: status
                .outcome
                .map(|_| status.expires_ms.saturating_sub(now)),
            next_in_ms: status.due_ms.map(|t| t.saturating_sub(now)),
            queued: status.pending,
            probing: status.probing,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Control {
    pub running: bool,
    pub manual: VecDeque<Arc<Endpoint>>,
    // Catalogue probes outside any graph are intentionally short-lived.
    pub extra: VecDeque<Arc<Endpoint>>,
}

#[derive(Debug)]
pub(crate) struct Runtime {
    origin: Instant,
    pub changed: Notify,
    pub driver: tokio::sync::Mutex<()>,
    pub control: Mutex<Control>,
    events: Mutex<VecDeque<ProbeEvent>>,
    sequence: AtomicU64,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            changed: Notify::new(),
            driver: Default::default(),
            control: Mutex::default(),
            events: Mutex::default(),
            sequence: AtomicU64::new(1),
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Connection,
    Scheduled,
    Manual,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize)]
pub struct ProbeEvent {
    pub at_ms: u64,
    pub graph_id: Option<GraphId>,
    #[serde(flatten)]
    pub hop: Hop,
    pub source: Source,
    pub outcome: Outcome,
    pub latency_ms: u64,
    pub recovered: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Measurement {
    pub sequence: u64,
    pub started: u64,
    pub source: Source,
}

impl Runtime {
    pub fn now(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64 + 1
    }

    pub fn begin(&self, source: Source) -> Measurement {
        Measurement {
            sequence: self.sequence.fetch_add(1, Ordering::Relaxed),
            started: self.now(),
            source,
        }
    }

    pub fn report(
        &self,
        node: &Endpoint,
        graph_id: Option<&GraphId>,
        measurement: Measurement,
        outcome: Outcome,
        policy: ProbePolicy,
    ) {
        let now = self.now();
        let elapsed_ms = now.saturating_sub(measurement.started);
        let ok = outcome == Outcome::Reachable;
        let mut status = node.status.lock();
        // A slow scheduled check must not undo a newer connection result.
        if status.sequence >= measurement.sequence {
            return;
        }
        let old = status.state(now);
        let interval = if ok {
            policy.interval_s
        } else {
            policy.recheck_s
        };
        let expires = now + (2 * interval + policy.jitter_s + 3) * 1000;
        status.sequence = measurement.sequence;
        status.outcome = Some(outcome);
        status.elapsed_ms = elapsed_ms;
        status.checked_ms = now;
        status.expires_ms = expires;
        // Only a real connection failure can bring a periodic check forward.
        // A manual result changes reachability immediately but keeps its ticket.
        status.expedite = !ok && matches!(measurement.source, Source::Connection);
        if !ok {
            node.verification.invalidate();
        }
        node.blocked_until
            .store(if ok { 0 } else { expires }, Ordering::Release);
        let changed = old != status.state(now);
        drop(status);
        if !ok && matches!(measurement.source, Source::Connection) {
            self.changed.notify_one();
        }
        if changed || !matches!(measurement.source, Source::Connection) || !ok {
            let mut events = self.events.lock();
            if events.len() == EVENT_LIMIT {
                events.pop_front();
            }
            events.push_back(ProbeEvent {
                at_ms: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64,
                graph_id: graph_id.cloned(),
                hop: node.hop.clone(),
                source: measurement.source,
                outcome,
                latency_ms: elapsed_ms,
                recovered: ok && old == Reachability::Unreachable,
            });
        }
    }
}

/// One routing decision. A graph never implicitly degrades to Direct or Default.
pub enum Decision {
    Unavailable,
    Default,
    /// Replace a graph with the selected upstream, even in automatic mode.
    Upstream,
    Direct,
    Node(Hop),
    Graph(GraphSession),
}

/// Held by the local frontend for the complete stream, including cancellation.
pub struct GraphSession {
    selected: OnceLock<(usize, Option<WireProtocol>)>,
    graph: Arc<LiveGraph>,
    runtime: Arc<Runtime>,
    policy: ProbePolicy,
}

impl Drop for GraphSession {
    fn drop(&mut self) {
        if let Some(&(index, wire)) = self.selected.get() {
            self.graph.chain[index].flow.close(wire);
        }
        let usage = &self.graph.usage;
        usage.last.fetch_max(self.runtime.now(), Ordering::Release);
        if usage.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.runtime.changed.notify_one();
        }
    }
}

impl GraphSession {
    pub fn id(&self) -> &GraphId {
        &self.graph.id
    }

    pub fn timeout(&self) -> Duration {
        self.graph.timeout
    }

    pub(crate) fn pins(&self) -> impl Iterator<Item = &Hop> {
        self.graph.nodes().map(|node| &node.hop)
    }

    pub(crate) fn attempt(&self, index: usize) -> Option<Attempt<'_>> {
        let node = &self.graph.chain.get(index)?.node;
        (!node.blocked(self.runtime.now())).then(|| Attempt {
            session: self,
            node,
            index,
            measurement: self.runtime.begin(Source::Connection),
        })
    }

    /// Health is checked lazily before each dial, including after a timeout.
    pub fn candidates(&self) -> impl Iterator<Item = Attempt<'_>> {
        self.graph
            .chain
            .iter()
            .enumerate()
            .filter(|(_, pin)| !pin.node.blocked(self.runtime.now()))
            .map(|(index, pin)| Attempt {
                session: self,
                node: &pin.node,
                index,
                measurement: self.runtime.begin(Source::Connection),
            })
    }
}

pub struct Attempt<'a> {
    index: usize,
    session: &'a GraphSession,
    node: &'a Endpoint,
    measurement: Measurement,
}

impl Attempt<'_> {
    /// A plain TCP open can succeed while the proxy is unresponsive.
    /// Coalesce cold checks and never send a caller's payload to test a node.
    pub async fn check(&self) -> Result<(), super::CheckError> {
        self.node
            .verify(&self.session.runtime, self.session.policy, false)
            .await
    }

    pub(crate) fn endpoint(&self) -> &Endpoint {
        self.node
    }

    pub fn hop(&self) -> &Hop {
        &self.node.hop
    }

    /// Whether a later pin is eligible now. Selection rechecks health at dial time.
    pub fn has_fallback(&self) -> bool {
        let now = self.session.runtime.now();
        self.session
            .graph
            .nodes()
            .skip(self.index + 1)
            .any(|node| !node.blocked(now))
    }

    pub fn finish(self, outcome: Outcome) {
        self.finish_with_wire(outcome, None);
    }

    pub fn connected(self, wire: WireProtocol) {
        self.finish_with_wire(Outcome::Reachable, Some(wire));
    }

    pub(crate) fn finish_with_wire(self, outcome: Outcome, wire: Option<WireProtocol>) {
        // Count an established stream even if a newer measurement superseded
        // this attempt's health result. Checks themselves never call finish.
        if outcome == Outcome::Reachable && self.session.selected.set((self.index, wire)).is_ok() {
            self.session.graph.chain[self.index]
                .flow
                .open(self.session.runtime.now(), wire);
        }
        self.session.runtime.report(
            self.node,
            Some(&self.session.graph.id),
            self.measurement,
            outcome,
            self.session.policy,
        );
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize)]
pub struct Health {
    #[serde(flatten)]
    pub hop: Hop,
    pub state: Reachability,
    pub outcome: Option<Outcome>,
    pub latency_ms: Option<u64>,
    pub checked_ago_ms: Option<u64>,
    pub expires_in_ms: Option<u64>,
    pub next_in_ms: Option<u64>,
    pub queued: bool,
    pub probing: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize)]
pub struct GraphActivity {
    pub graph_id: GraphId,
    pub active: bool,
    pub connections: u64,
    pub last_use_ago_ms: Option<u64>,
    /// Only pins with open connections or recent successful routes.
    pub flows: Vec<HopFlow>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize)]
pub struct SchedulerStatus {
    pub running: bool,
    pub policy: ProbePolicy,
    pub graphs: Vec<GraphActivity>,
    pub nodes: Vec<Health>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize)]
pub struct RoutePreview {
    pub host: String,
    pub port: u16,
    pub matched_rule: Option<Site>,
    pub target: Option<Target>,
    pub chosen: Option<Hop>,
    pub skipped: Vec<Hop>,
    pub exhausted: bool,
    pub protected: bool,
    /// This destination would use a graph, but the user chose single-node mode.
    pub use_upstream: bool,
}

pub enum ProbeRequest {
    Active,
    Graph(GraphId),
    /// A saved endpoint must still exist at admission, even if the catalogue changed.
    Pinned(Hop),
    /// A trusted caller already resolved this endpoint from the live catalogue.
    Node(Hop),
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize)]
pub struct ProbeReceipt {
    pub queued: usize,
    pub coalesced: usize,
}

#[derive(Debug, Snafu)]
pub enum ProbeError {
    #[snafu(display("No running local proxy"))]
    NotRunning,
    #[snafu(display("Unknown route graph"))]
    UnknownGraph,
    #[snafu(display("Unknown pinned route endpoint"))]
    UnknownNode,
    #[snafu(display("Manual probe queue is full"))]
    Busy,
}

impl SiteRules {
    // Serialize catalogue promotion with manual queue admission. A pending
    // probe follows its exact endpoint into a graph, never a replacement pin.
    pub(crate) fn publish(&self, config: Arc<RuleSet>, previous: &Profile) {
        let mut control = self.runtime.control.lock();
        let Control { extra, manual, .. } = &mut *control;
        let old = previous.config.scheduler();
        let new = config.scheduler();
        if old.mode != new.mode {
            extra.clear();
        }
        if old.mode != new.mode || old.max_concurrency != new.max_concurrency {
            self.access.reset_checks(new.max_concurrency);
        }
        let profile = Profile::new(config, Some(previous), extra.make_contiguous());
        extra.retain(|node| !profile.endpoints.contains_key(&node.hop));
        manual.retain(|node| {
            let keep = profile
                .endpoints
                .get(&node.hop)
                .is_some_and(|pin| pin.id == node.id)
                || extra.iter().any(|entry| entry.id == node.id);
            if !keep {
                node.status.lock().pending = false;
            }
            keep
        });
        self.current.store(Arc::new(profile));
        self.runtime.changed.notify_one();
    }

    /// Protected DNS ignores website rules but participates in default graph
    /// failover. Without one, the listener keeps DNS on the ordinary upstream.
    pub fn decide(&self, host: &str, port: u16) -> Decision {
        let profile = self.current.load();
        let id = match profile.config.resolve(host, port) {
            Some(Target::Direct) => return Decision::Direct,
            Some(Target::Node { node_id, endpoint }) => {
                return Decision::Node(Hop {
                    node_id: node_id.clone(),
                    endpoint: endpoint.clone(),
                });
            }
            Some(Target::Graph { graph_id }) => graph_id,
            None => match profile.config.default_for_port(port) {
                Some(id) => id,
                None => return Decision::Default,
            },
        };
        if profile.config.graphs_paused() {
            return Decision::Upstream;
        }
        let Some(graph) = profile.graphs.get(id) else {
            // Config validation forbids dangling references. Fail closed if
            // an inconsistent snapshot ever reaches the runtime.
            return Decision::Unavailable;
        };
        let policy = profile.config.scheduler();
        let now = self.runtime.now();
        let idle = !graph.active(now, policy);
        graph.usage.count.fetch_add(1, Ordering::AcqRel);
        graph.usage.last.fetch_max(now, Ordering::Release);
        if idle {
            self.runtime.changed.notify_one();
        }
        Decision::Graph(GraphSession {
            selected: OnceLock::new(),
            graph: graph.clone(),
            runtime: self.runtime.clone(),
            policy,
        })
    }

    /// Read-only projection. No traffic, DNS resolution, activity or cache mutation.
    pub fn preview(&self, site: &Site) -> Result<RoutePreview, super::InvalidSite> {
        let (host, port) = site.destination()?;
        let profile = self.current.load();
        let protected = port == 53 || proxy_core::config::is_forced_direct_host(host);
        let rule = profile
            .config
            .matching_rule(host, port)
            .filter(|_| !protected);
        let target = if protected && port != 53 {
            None
        } else {
            rule.map(|r| r.target.clone()).or_else(|| {
                profile
                    .config
                    .default_for_port(port)
                    .cloned()
                    .map(|graph_id| Target::Graph { graph_id })
            })
        };
        let use_upstream =
            profile.config.graphs_paused() && matches!(target, Some(Target::Graph { .. }));
        let mut preview = RoutePreview {
            host: host.to_owned(),
            port,
            matched_rule: rule.map(|r| r.site.clone()),
            target: if use_upstream { None } else { target },
            chosen: None,
            skipped: Vec::new(),
            exhausted: false,
            protected,
            use_upstream,
        };
        match &preview.target {
            Some(Target::Graph { graph_id }) => {
                let now = self.runtime.now();
                if let Some(graph) = profile.graphs.get(graph_id) {
                    if let Some(order) = self.access.access_order(
                        graph_id,
                        graph.nodes().map(|node| &node.hop),
                        port,
                    ) {
                        let chosen = order
                            .into_iter()
                            .find(|&index| !graph.chain[index].node.blocked(now));
                        for (i, node) in graph.nodes().enumerate() {
                            if Some(i) == chosen {
                                preview.chosen = Some(node.hop.clone());
                                break;
                            }
                            preview.skipped.push(node.hop.clone());
                        }
                    } else {
                        for node in graph.nodes() {
                            if node.blocked(now) {
                                preview.skipped.push(node.hop.clone());
                            } else {
                                preview.chosen = Some(node.hop.clone());
                                break;
                            }
                        }
                    }
                }
                preview.exhausted = preview.chosen.is_none();
            }
            Some(Target::Node { node_id, endpoint }) => {
                preview.chosen = Some(Hop {
                    node_id: node_id.clone(),
                    endpoint: endpoint.clone(),
                })
            }
            _ => {}
        }
        Ok(preview)
    }

    pub fn events(&self, limit: usize) -> Vec<ProbeEvent> {
        self.runtime
            .events
            .lock()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn status(&self) -> SchedulerStatus {
        self.status_for(&self.current.load())
    }

    pub fn inspect(&self) -> (Arc<RuleSet>, SchedulerStatus) {
        let profile = self.current.load();
        (profile.config.clone(), self.status_for(&profile))
    }

    /// Small, read-only projection for visible flow monitors. No health
    /// locks, event log, rule serialization or activation of idle graphs.
    pub fn activity(&self) -> Vec<GraphActivity> {
        let profile = self.current.load();
        let running = self.runtime.control.lock().running;
        let now = self.runtime.now();
        let policy = profile.config.scheduler();
        profile
            .config
            .graphs()
            .iter()
            .filter_map(|spec| profile.graphs.get(&spec.id))
            .map(|graph| graph.activity(now, running, policy))
            .collect()
    }

    fn status_for(&self, profile: &Profile) -> SchedulerStatus {
        let now = self.runtime.now();
        let policy = profile.config.scheduler();
        let control = self.runtime.control.lock();
        let running = control.running;
        let mut nodes = Vec::with_capacity(profile.endpoints.len());
        let mut seen = HashSet::new();
        let mut graphs = Vec::new();
        for definition in profile.config.graphs() {
            let Some(graph) = profile.graphs.get(&definition.id) else {
                continue;
            };
            graphs.push(graph.activity(now, running, policy));
            for node in graph.nodes() {
                if seen.insert(node.id) {
                    nodes.push(node.health(now));
                }
            }
        }
        for node in &control.extra {
            if !profile.endpoints.contains_key(&node.hop) {
                nodes.push(node.health(now));
            }
        }
        SchedulerStatus {
            running,
            policy,
            nodes,
            graphs,
        }
    }

    /// Manual requests share the periodic queue and worker bound. A caller
    /// supplies only graph IDs or a previously resolved catalogue endpoint.
    pub fn request_probe(&self, request: ProbeRequest) -> Result<ProbeReceipt, ProbeError> {
        let mut control = self.runtime.control.lock();
        let profile = self.current.load();
        if !control.running {
            return Err(ProbeError::NotRunning);
        }
        let mut targets = Vec::new();
        match request {
            ProbeRequest::Graph(id) => {
                let graph = profile.graphs.get(&id).ok_or(ProbeError::UnknownGraph)?;
                targets.extend(graph.nodes().cloned());
            }
            ProbeRequest::Active => {
                let now = self.runtime.now();
                let mut seen = HashSet::new();
                for graph in profile
                    .graphs
                    .values()
                    .filter(|g| g.active(now, profile.config.scheduler()))
                {
                    targets.extend(graph.nodes().filter(|n| seen.insert(n.id)).cloned());
                }
            }
            ProbeRequest::Pinned(hop) => {
                let pin = profile.endpoints.get(&hop).ok_or(ProbeError::UnknownNode)?;
                targets.push(pin.clone());
            }
            ProbeRequest::Node(hop) => {
                if let Some(node) = profile
                    .endpoints
                    .get(&hop)
                    .or_else(|| control.extra.iter().find(|n| n.hop == hop))
                {
                    targets.push(node.clone());
                } else {
                    if control.extra.len() >= EXTRA_LIMIT {
                        let available = control
                            .extra
                            .iter()
                            .position(|n| {
                                let status = n.status.lock();
                                !status.pending && !status.probing
                            })
                            .ok_or(ProbeError::Busy)?;
                        control.extra.remove(available);
                    }
                    let node = Arc::new(Endpoint::new(hop));
                    control.extra.push_back(node.clone());
                    targets.push(node);
                }
            }
        }
        let total = targets.len();
        targets.retain(|n| {
            let status = n.status.lock();
            !status.pending && !status.probing
        });
        if control.manual.len() + targets.len() > QUEUE_LIMIT {
            return Err(ProbeError::Busy);
        }
        let queued = targets.len();
        for node in targets {
            node.status.lock().pending = true;
            control.manual.push_back(node);
        }
        drop(control);
        if queued > 0 {
            self.runtime.changed.notify_one();
        }
        Ok(ProbeReceipt {
            queued,
            coalesced: total - queued,
        })
    }
}
