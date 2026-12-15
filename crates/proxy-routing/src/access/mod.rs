//! Per-listener adaptive native access. A policy can only narrow a selected
//! graph or choose among explicitly authorized endpoints of one upstream.
//! Original ordered graphs observe traffic without changing dispatch.
mod checks;
mod dial;
mod discovery;
mod management;
mod observation;
mod passive;
mod policy;
mod source;
mod worker;

#[cfg(test)]
mod tests;
use std::collections::HashMap;
use std::hash::RandomState;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arc_swap::ArcSwap;
pub use dial::{AccessError, Selected};
pub use observation::ObservationGuard;
use parking_lot::{Mutex, RwLock};
pub(crate) use passive::Passive;
pub use policy::{Apply, GraphPolicy, Mode, Policy, PolicyError, TestSource, UpstreamPolicy};
use policy::{Journal, Saved};
use proxy_core::ProxyTransport;
use proxy_core::control::access::Service;
use proxy_core::quic::ConnectionRef;
use proxy_core::secure_transport::WireProtocol;
use proxy_core::upstream::UpstreamAddress;
use proxy_path_quality::{Gate, Snapshot};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::{
    GraphId, Hop, MAX_GRAPHS, MAX_HOPS, NodeId, ProbeMode, RulesError, SiteRules, WireChoice,
};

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
    fn service(self) -> Service {
        match self {
            Self::Control => Service::Control,
            Self::Tcp | Self::Dns => Service::Tcp,
            Self::Udp => Service::UdpAssociate,
            Self::Icmp => Service::IcmpEcho,
        }
    }

    fn transport(self) -> ProxyTransport {
        match self {
            Self::Control | Self::Tcp | Self::Dns => ProxyTransport::Tcp,
            Self::Udp => ProxyTransport::UdpAssociate,
            Self::Icmp => ProxyTransport::IcmpEcho,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct Strategy {
    choice: Option<WireChoice>,
    minimum: Option<WireProtocol>,
    baseline: bool,
}

impl Strategy {
    fn fixed(self) -> std::io::Result<Option<WireProtocol>> {
        match self.choice {
            None => WireProtocol::configured().map(Some),
            Some(WireChoice::Auto) => Ok(None),
            Some(WireChoice::V3) => Ok(Some(WireProtocol::V3)),
            Some(WireChoice::Legacy) => Ok(Some(WireProtocol::Legacy)),
        }
    }
}

#[derive(Default)]
struct Info {
    proof: Option<Arc<discovery::Proof>>,
    unavailable_until: u64,
    udp_retry: u64,
    hard_failure: bool,
    rejection: u64,
    checked_ms: u64,
    last_sequence: u64,
    link: Option<ConnectionRef>,
    next_sample: u64,
    next_test: u64,
    next_check: u64,
    channels: HashMap<(Class, WireProtocol), ChannelState>,
}

impl Info {
    fn reject_identity(&mut self, now: u64) {
        self.hard_failure = true;
        self.rejection = self.rejection.wrapping_add(1);
        self.unavailable_until = now + 10_000;
        self.checked_ms = now;
        self.invalidate();
    }

    fn invalidate(&mut self) {
        self.proof = None;
        self.channels.clear();
        self.udp_retry = 0;
        self.link = None;
        self.last_sequence = 0;
    }
}

#[derive(Default)]
struct ChannelState {
    shared: Arc<Channel>,
    // One reference here, one per observation on the current physical
    // connection. Replacing the token detaches old streams without revoking
    // their service-level history or retaining the connection itself.
    link: Option<Arc<usize>>,
}

impl ChannelState {
    fn attach(&mut self, id: usize) -> Arc<usize> {
        self.link.get_or_insert_with(|| Arc::new(id)).clone()
    }

    fn detach(&mut self) {
        self.link = None;
        self.shared.gate.lock().reset_connection();
    }

    fn needs_sample(&self, now: u64) -> bool {
        self.link.as_ref().is_some_and(|token| {
            Arc::strong_count(token) > 1 || self.shared.gate.lock().awaiting_evidence(now)
        })
    }
}

#[derive(Default)]
struct Channel {
    gate: Mutex<Gate>,
    checks: Mutex<Gate>,
    active: AtomicU64,
}

struct Candidate {
    hop: Hop,
    strategy: Strategy,
    tier: usize,
    advertised_until: AtomicU64,
    info: Mutex<Info>,
    checking: tokio::sync::Mutex<()>,
    recheck: AtomicBool,
    manual: AtomicBool,
    busy: AtomicBool,
    last_use: AtomicU64,
}

impl Candidate {
    fn new(hop: Hop, strategy: Strategy, tier: usize) -> Self {
        Self {
            hop,
            strategy,
            tier,
            advertised_until: AtomicU64::new(u64::MAX),
            info: Mutex::default(),
            checking: tokio::sync::Mutex::new(()),
            recheck: AtomicBool::new(false),
            manual: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            last_use: AtomicU64::new(0),
        }
    }

    fn channel(&self, class: Class, wire: WireProtocol) -> Arc<Channel> {
        self.info
            .lock()
            .channels
            .entry((class, wire))
            .or_default()
            .shared
            .clone()
    }

    fn available(&self, now: u64) -> bool {
        self.advertised_until.load(Ordering::Acquire) > now
            && self.info.lock().unavailable_until <= now
    }

    fn observed_wire(&self, class: Class, now: u64) -> Option<WireProtocol> {
        let info = self.info.lock();
        info.proof
            .as_ref()
            .filter(|p| p.expires > now)
            .and_then(|p| p.wire(class))
    }

    fn snapshot(&self, class: Class, now: u64) -> CandidateStatus {
        let info = self.info.lock();
        let until = self.advertised_until.load(Ordering::Acquire);
        let proof = info.proof.as_ref().filter(|p| p.expires.min(until) > now);
        let wire = proof.and_then(|p| p.wire(class));
        let mut quality = wire
            .and_then(|w| info.channels.get(&(class, w)))
            .map_or_else(
                || Gate::default().snapshot(now),
                |c| c.shared.gate.lock().snapshot(now),
            );
        if class == Class::Udp && info.udp_retry > now {
            quality.retry_in_ms = Some(info.udp_retry - now);
        }
        CandidateStatus {
            hop: self.hop.clone(),
            wire,
            tier: self.tier,
            reachable: if info.unavailable_until > now {
                Some(false)
            } else {
                proof.map(|_| true)
            },
            checked_ago_ms: (info.checked_ms > 0).then(|| now.saturating_sub(info.checked_ms)),
            expires_in_ms: proof.map(|p| p.expires.min(until) - now),
            control_wire: proof.and_then(|p| p.control),
            downlink: proof.is_some_and(|p| p.downlink),
            advertised: until != u64::MAX,
            identity_failure: info.hard_failure,
            quality,
        }
    }
}

struct Group {
    id: Option<GraphId>,
    initial: Vec<Hop>,
    candidates: RwLock<Vec<Arc<Candidate>>>,
    failover: bool,
    advertise: bool,
    dedicated: bool,
    chosen: Mutex<HashMap<Class, dial::Choice>>,
}

impl Group {
    fn bound(&self, config: &crate::RuleSet) -> bool {
        self.id.as_ref().map_or_else(
            || {
                let selected = proxy_core::config::runtime::server_endpoint();
                UpstreamAddress::from_host(&selected.host, selected.port)
                    .ok()
                    .is_some_and(|ep| self.initial.first().is_some_and(|p| p.endpoint == ep))
            },
            |id| {
                config
                    .graphs()
                    .iter()
                    .any(|g| &g.id == id && g.chain == self.initial)
            },
        )
    }

    fn new(
        id: Option<GraphId>,
        pins: Vec<Hop>,
        policy: &Policy,
        graph: Option<&GraphPolicy>,
    ) -> Self {
        let upstream = policy.upstream.as_ref().filter(|_| id.is_none());
        let candidates = pins
            .iter()
            .enumerate()
            .map(|(index, pin)| {
                let (strategy, tier) = if let Some(g) = graph {
                    (
                        Strategy {
                            choice: g.wire,
                            minimum: g.min_wire,
                            baseline: g.legacy_baseline.contains(&index),
                        },
                        g.tiers
                            .iter()
                            .position(|t| t.contains(&index))
                            .unwrap_or(index),
                    )
                } else {
                    (
                        Strategy {
                            choice: upstream.map(|up| up.wire),
                            minimum: upstream.map(|up| up.min_wire),
                            baseline: upstream
                                .is_some_and(|up| up.legacy_baseline.contains(&index)),
                        },
                        0,
                    )
                };
                Arc::new(Candidate::new(pin.clone(), strategy, tier))
            })
            .collect();
        Self {
            id,
            initial: pins,
            candidates: RwLock::new(candidates),
            failover: graph.is_some_and(|g| g.quality_failover)
                || upstream.is_some_and(|up| up.mode == Mode::Auto),
            advertise: upstream.is_some_and(|up| up.allow_advertised_ports),
            dedicated: upstream.is_some_and(|up| up.dedicated_key),
            chosen: Mutex::default(),
        }
    }

    fn announce(&self, via: &Candidate, ports: &[UpstreamAddress], until: u64, now: u64) {
        if !self.advertise || self.initial.first() != Some(&via.hop) {
            return;
        }
        let mut candidates = self.candidates.write();
        let len = candidates.len();
        candidates.retain(|c| {
            let expires = c.advertised_until.load(Ordering::Acquire);
            let retain = expires == u64::MAX || expires > now && ports.contains(&c.hop.endpoint);
            if !retain {
                c.advertised_until.store(0, Ordering::Release);
            }
            retain
        });
        if candidates.len() != len {
            self.chosen.lock().clear();
        }
        for endpoint in ports {
            let hop = Hop {
                node_id: via.hop.node_id.clone(),
                endpoint: endpoint.clone(),
            };
            if let Some(c) = candidates.iter().find(|c| c.hop.same_endpoint(&hop)) {
                if c.advertised_until.load(Ordering::Acquire) != u64::MAX {
                    c.advertised_until.store(until, Ordering::Release);
                }
            } else if candidates.len() < MAX_HOPS {
                let c = Candidate::new(
                    hop,
                    Strategy {
                        baseline: false,
                        ..via.strategy
                    },
                    0,
                );
                c.advertised_until.store(until, Ordering::Release);
                c.last_use
                    .store(via.last_use.load(Ordering::Acquire), Ordering::Release);
                candidates.push(Arc::new(c));
            }
        }
    }
}

struct Plan {
    checks: checks::Checks,
    generation: u64,
    epoch: u64,
    policy: Policy,
    ordinary: Option<Arc<Group>>,
    graphs: HashMap<GraphId, Arc<Group>>,
    source: Option<Arc<source::Source>>,
}

impl Plan {
    fn compile(saved: &Saved, limit: usize) -> Result<Self, PolicyError> {
        let policy = &saved.policy;
        let source = policy
            .test_source
            .as_ref()
            .map(source::Source::compile)
            .transpose()?;
        Ok(Self::new(
            saved.generation,
            policy,
            &saved.bindings,
            source.map(Arc::new),
            limit,
        ))
    }

    fn new(
        generation: u64,
        policy: &Policy,
        bindings: &[Vec<Hop>],
        source: Option<Arc<source::Source>>,
        limit: usize,
    ) -> Self {
        let ordinary = policy.upstream.as_ref().map(|up| {
            let pins = up
                .endpoints
                .iter()
                .map(|ep| Hop {
                    node_id: up.node_id.clone(),
                    endpoint: ep.clone(),
                })
                .collect();
            Arc::new(Group::new(None, pins, policy, None))
        });
        let graphs = policy
            .graphs
            .iter()
            .zip(bindings)
            .map(|(g, pins)| {
                (
                    g.id.clone(),
                    Arc::new(Group::new(
                        Some(g.id.clone()),
                        pins.clone(),
                        policy,
                        Some(g),
                    )),
                )
            })
            .collect();
        Self {
            checks: checks::Checks::new(policy, bindings, limit),
            generation,
            epoch: proxy_core::config::runtime::access_epoch(),
            policy: policy.clone(),
            ordinary,
            graphs,
            source,
        }
    }

    // Editing an unrelated graph must not make an isolated path eligible.
    // A changed source, trust context, minimum or binding always starts cold.
    fn keep_unchanged(&mut self, old: &Self, resets: &[NodeId]) {
        if self.epoch != old.epoch || self.policy.test_source != old.policy.test_source {
            return;
        }
        if self.policy.upstream == old.policy.upstream
            && self
                .policy
                .upstream
                .as_ref()
                .is_some_and(|up| !resets.contains(&up.node_id))
        {
            self.ordinary.clone_from(&old.ordinary);
        }
        for policy in &self.policy.graphs {
            if let Some(group) = self.graphs.get_mut(&policy.id)
                && let Some(previous) = old.graphs.get(&policy.id)
                && previous.initial == group.initial
                && old.policy.graphs.contains(policy)
                && !group
                    .initial
                    .iter()
                    .any(|hop| resets.contains(&hop.node_id))
            {
                group.clone_from(previous);
            }
        }
    }

    fn cold(&self, limit: usize) -> Self {
        let bindings = self
            .policy
            .graphs
            .iter()
            .map(|g| self.graphs[&g.id].initial.clone())
            .collect::<Vec<_>>();
        Self::new(
            self.generation,
            &self.policy,
            &bindings,
            self.source.clone(),
            limit,
        )
    }

    fn groups(&self) -> impl Iterator<Item = &Arc<Group>> {
        self.ordinary.iter().chain(self.graphs.values())
    }
}

pub(crate) struct Store {
    journal: Journal,
    plan: ArcSwap<Plan>,
    origin: Instant,
    salt: RandomState,
    slots: Arc<tokio::sync::Semaphore>,
    skipped: AtomicU64,
    seq: AtomicU64,
    running: AtomicBool,
    pub(crate) changed: tokio::sync::Notify,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessStore")
            .field("generation", &self.plan.load().generation)
            .finish_non_exhaustive()
    }
}

impl Store {
    pub(crate) fn reset_checks(&self, limit: usize) {
        self.plan.rcu(|old| Arc::new(old.cold(limit)));
        self.changed.notify_one();
    }

    pub(crate) fn open(
        path: &Path,
        destination: &Path,
        limit: usize,
    ) -> Result<Arc<Self>, RulesError> {
        let (journal, plan) = Journal::open(path, destination, limit)?;
        Ok(Arc::new(Self {
            journal,
            plan: ArcSwap::from_pointee(plan),
            origin: Instant::now(),
            salt: RandomState::new(),
            slots: Arc::new(tokio::sync::Semaphore::new(4096)),
            skipped: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            running: AtomicBool::new(false),
            changed: tokio::sync::Notify::new(),
        }))
    }

    // Rebuild only the ephemeral groups. Dropping old groups also invalidates
    // announced ports, observations and queued work without touching open flows.
    fn current(&self) -> Arc<Plan> {
        let plan = self.plan.load_full();
        if plan.epoch == proxy_core::config::runtime::access_epoch()
            || plan.groups().next().is_none()
        {
            return plan;
        }
        self.plan.rcu(|old| {
            if old.epoch == proxy_core::config::runtime::access_epoch() {
                old.clone()
            } else {
                Arc::new(old.cold(old.checks.limit))
            }
        });
        self.plan.load_full()
    }

    fn valid(&self, plan: &Plan) -> bool {
        plan.epoch == proxy_core::config::runtime::access_epoch()
            && std::ptr::eq(self.plan.load().as_ref(), plan)
    }

    fn now(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64 + 1
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CandidateStatus {
    pub hop: Hop,
    pub tier: usize,
    pub wire: Option<WireProtocol>,
    pub control_wire: Option<WireProtocol>,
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
    pub reason: dial::Reason,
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
    pub policy: Policy,
    pub selections: Vec<Selection>,
}

impl SiteRules {
    pub(crate) fn access_order(
        &self,
        id: &GraphId,
        graph: &crate::runtime::LiveGraph,
        port: u16,
    ) -> Option<Vec<usize>> {
        let plan = self.access.current();
        let group = plan.graphs.get(id)?;
        if !graph.nodes().map(|n| &n.hop).eq(&group.initial) {
            return Some(Vec::new());
        }
        let class = if port == 53 { Class::Dns } else { Class::Tcp };
        Some(
            group
                .order(
                    &self.access,
                    &group.candidates.read(),
                    class,
                    self.access.now(),
                )
                .0,
        )
    }

    pub fn access_policy(&self) -> (u64, Policy) {
        let plan = self.access.plan.load();
        (plan.generation, plan.policy.clone())
    }

    /// Pure projection. Reading status does not start probes or extend activity.
    pub fn access_status(&self) -> Status {
        let plan = self.access.current();
        let profile = self.current.load();
        let config = &profile.config;
        let now = self.access.now();
        let mut selections = Vec::new();
        for group in plan.groups() {
            let bound = group.bound(config);
            let paths = group.candidates.read();
            for class in [
                Class::Tcp,
                Class::Dns,
                Class::Udp,
                Class::Icmp,
                Class::Control,
            ] {
                if group.id.is_some() && !matches!(class, Class::Tcp | Class::Dns) {
                    continue;
                }
                let candidates: Vec<_> = paths.iter().map(|p| p.snapshot(class, now)).collect();
                let (selected, reason) = if !bound {
                    (None, dial::Reason::BindingChanged)
                } else if class == Class::Control {
                    (
                        group.management(&paths, now),
                        dial::Reason::ManagementBinding,
                    )
                } else {
                    let (order, reason) = group.order(&self.access, &paths, class, now);
                    let selected = order.iter().copied().find(|&i| {
                        group.id.is_none()
                            || profile
                                .endpoints
                                .get(&paths[i].hop)
                                .is_some_and(|e| !e.blocked(self.runtime.now()))
                    });
                    let reason = if selected.is_none() {
                        dial::Reason::NoCandidate
                    } else if order.first().copied() != selected {
                        dial::Reason::AlternativeUnavailable
                    } else {
                        reason
                    };
                    (selected, reason)
                };
                selections.push(Selection {
                    graph_id: group.id.clone(),
                    service: class,
                    bound,
                    selected: selected.filter(|_| bound),
                    reason,
                    candidates,
                });
            }
        }
        for graph in profile
            .graphs
            .values()
            .filter(|g| !plan.graphs.contains_key(&g.id))
        {
            passive::append(&mut selections, graph, &plan, now, self.runtime.now());
        }
        selections.sort_by(|a, b| {
            a.graph_id
                .as_ref()
                .map(GraphId::as_str)
                .cmp(&b.graph_id.as_ref().map(GraphId::as_str))
        });
        Status {
            generation: plan.generation,
            sample_seq: self.access.seq.load(Ordering::Acquire),
            running: self.access.running.load(Ordering::Acquire),
            observations_skipped: self.access.skipped.load(Ordering::Relaxed),
            locked_nodes: self.access.journal.locked_nodes(),
            policy: plan.policy.clone(),
            selections,
        }
    }

    pub fn refresh_access(&self, node_id: &NodeId) -> Result<usize, PolicyError> {
        if !self.access.running.load(Ordering::Acquire) {
            return Err(PolicyError::Offline);
        }
        let mut count = 0;
        let mut matched = false;
        let config = self.snapshot();
        for group in self.access.current().groups() {
            if !group.bound(&config) || (group.id.is_some() && config.graphs_paused()) {
                continue;
            }
            for path in group
                .candidates
                .read()
                .iter()
                .filter(|p| &p.hop.node_id == node_id)
            {
                matched = true;
                if !path.manual.swap(true, Ordering::AcqRel) {
                    count += 1;
                }
            }
        }
        if !matched {
            return Err(PolicyError::UnknownNode);
        }
        self.access.changed.notify_one();
        Ok(count)
    }
}
