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
mod session;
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
pub use passive::Passive;
pub use policy::{GraphWrite, OpenError, PolicyError};
use policy::{Journal, Saved};
pub use proxy_access_model::*;
use proxy_core::quic::ConnectionRef;
use proxy_core::secure_transport::{ConfiguredWire, WireProtocol};
use proxy_core::upstream::UpstreamAddress;
use proxy_path_quality::Gate;
use proxy_route_policy::{GraphId, NodeId, ProbeMode, ProbePolicy, WireChoice};
pub use session::UpstreamSession;
use tokio::time::Instant;
pub use worker::{Job, Listener};

/// An immutable view of the same pins and probe settings used by routing.
/// Access never owns or edits the graph catalogue.
pub trait Routes: Sync {
    /// Look up one chain in the owner's published graph index.
    fn pins(&self, id: &GraphId) -> Option<impl Iterator<Item = &Hop>>;
    fn graphs_paused(&self) -> bool;
    fn scheduler(&self) -> ProbePolicy;
}

/// Only the routing owner can reserve a live pin or account for a stream.
/// A rejected reservation skips the pin. Dropping a reservation is cancellation.
pub trait GraphRoute: Sync {
    fn id(&self) -> &GraphId;
    fn pins(&self) -> impl Iterator<Item = &Hop>;
    fn timeout(&self) -> std::time::Duration;
    fn begin(&self, index: usize)
    -> Option<impl FnOnce(Outcome, Option<WireProtocol>) + Send + '_>;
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
    upgrade_retry: u64,
    hard_failure: bool,
    rejection: u64,
    checked_ms: u64,
    last_sequence: u64,
    link: Option<ConnectionRef>,
    next_sample: Option<Instant>,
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
        self.upgrade_retry = 0;
        self.link = None;
        self.next_sample = None;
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

    fn sample_token(&self, now: u64) -> Option<&Arc<usize>> {
        self.link.as_ref().filter(|token| {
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
    streams: [std::sync::OnceLock<Arc<session::StreamCounts>>; 2],
    // Preserve the original pin for reporting and exact binding checks.
    // The minimum version instead applies to a case-insensitive host identity.
    canonical_host: Box<str>,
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
            canonical_host: policy::normalized(&hop.endpoint).into_boxed_str(),
            streams: Default::default(),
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
        if info.unavailable_until > now {
            quality.retry_in_ms = Some(
                quality
                    .retry_in_ms
                    .unwrap_or(0)
                    .max(info.unavailable_until - now),
            );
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
            v3_supported: proof.and_then(|p| p.v3_supported(class)),
            forwarding_check: proof.and_then(|p| p.forwarding_check(class)),
            service_unavailable: proof.is_some_and(|p| p.unavailable(class)),
            legacy_locked: false,
            active: None,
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
    // Dials borrow the current immutable list across awaits. Only authenticated
    // changes to advertised ports can require copying the list.
    candidates: RwLock<Arc<Vec<Arc<Candidate>>>>,
    failover: bool,
    advertise: bool,
    dedicated: bool,
    chosen: Mutex<HashMap<Class, dial::Choice>>,
}

impl Group {
    fn bound(&self, config: &impl Routes) -> bool {
        self.id.as_ref().map_or_else(
            || {
                let selected = proxy_core::config::runtime::server_endpoint();
                UpstreamAddress::from_host(&selected.host, selected.port)
                    .ok()
                    .is_some_and(|ep| self.initial.first().is_some_and(|p| p.endpoint == ep))
            },
            |id| config.pins(id).is_some_and(|pins| pins.eq(&self.initial)),
        )
    }

    fn new(
        id: Option<GraphId>,
        pins: Vec<Hop>,
        upstream: Option<&UpstreamPolicy>,
        graph: Option<&GraphPolicy>,
    ) -> Self {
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
                            baseline: upstream.is_some_and(|up| {
                                up.legacy_baseline
                                    .contains(&up.pinned_endpoint.unwrap_or(index))
                            }),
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
            candidates: RwLock::new(Arc::new(candidates)),
            failover: graph.is_some_and(|g| g.quality_failover)
                || upstream.is_some_and(|up| up.mode == Mode::Auto),
            advertise: upstream
                .is_some_and(|up| up.pinned_endpoint.is_none() && up.allow_advertised_ports),
            dedicated: upstream.is_some_and(|up| up.dedicated_key),
            chosen: Mutex::default(),
        }
    }

    fn announce(&self, via: &Candidate, ports: &[UpstreamAddress], until: u64, now: u64) {
        if !self.advertise || self.initial.first() != Some(&via.hop) {
            return;
        }
        let mut candidates = self.candidates.write();
        let retired = |c: &Candidate| {
            let expires = c.advertised_until.load(Ordering::Acquire);
            expires != u64::MAX && (expires <= now || !ports.contains(&c.hop.endpoint))
        };
        if candidates.iter().any(|c| retired(c)) {
            Arc::make_mut(&mut candidates).retain(|c| {
                if retired(c) {
                    // Dials holding an older list also see this revocation.
                    c.advertised_until.store(0, Ordering::Release);
                    false
                } else {
                    true
                }
            });
            self.chosen.lock().clear();
        }
        for endpoint in ports {
            if let Some(c) = candidates.iter().find(|c| c.hop.same_endpoint(endpoint)) {
                if c.advertised_until.load(Ordering::Acquire) != u64::MAX {
                    c.advertised_until.store(until, Ordering::Release);
                }
            } else if candidates.len() < MAX_HOPS {
                let hop = Hop {
                    node_id: via.hop.node_id.clone(),
                    endpoint: endpoint.clone(),
                };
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
                Arc::make_mut(&mut candidates).push(Arc::new(c));
            }
        }
    }
}

struct Plan {
    checks: checks::Checks,
    generation: u64,
    epoch: u64,
    policy: Policy,
    auto_default: bool,
    upstream: Option<UpstreamPolicy>,
    ordinary: Option<Arc<Group>>,
    graphs: HashMap<GraphId, Arc<Group>>,
    source: Option<Arc<source::Source>>,
}

impl Plan {
    // An explicit upstream requires the configured checks even if all its
    // fields happen to match the previously derived default.
    fn uses_default_upstream(&self) -> bool {
        self.auto_default && self.upstream != self.policy.upstream
    }

    fn resolve_upstream(policy: &Policy, auto_default: bool) -> Option<UpstreamPolicy> {
        if !auto_default && policy.auto_nodes.is_empty() {
            return policy.upstream.clone();
        }
        let server = proxy_core::config::runtime::server_endpoint();
        let Ok(endpoint) = UpstreamAddress::from_host(&server.host, server.port) else {
            return policy.upstream.clone();
        };
        for up in &policy.auto_nodes {
            if let Some(pin) = up.endpoints.iter().position(|ep| *ep == endpoint) {
                // The endpoint and policy can arrive in separate edits.
                // Keep the exact socket and its floors during the transition.
                let mut active = up.clone();
                if pin != up.pinned_endpoint.unwrap_or(0) {
                    active.pinned_endpoint = Some(pin);
                }
                return Some(active);
            }
        }
        if policy.upstream.is_some() || !auto_default {
            return policy.upstream.clone();
        }
        // The CLI and the app can opt into discovery for a single typed
        // address. Keep this derived policy out of user edits. Only confirmed
        // version floors persist and no other port or carrier is authorized.
        let host = policy::normalized(&endpoint);
        let node_id = NodeId::try_from(format!("{host}:{}", endpoint.port))
            .or_else(|_| NodeId::try_from(host))
            .ok()?;
        Some(UpstreamPolicy {
            mode: Mode::Auto,
            node_id,
            endpoints: vec![endpoint],
            pinned_endpoint: None,
            allow_advertised_ports: false,
            dedicated_key: false,
            wire: WireChoice::Auto,
            min_wire: WireProtocol::Legacy,
            legacy_baseline: vec![0],
            setup_budget_ms: 3000,
        })
    }

    fn compile(saved: &Saved, limit: usize, auto_default: bool) -> Result<Self, PolicyError> {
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
            auto_default,
        ))
    }

    fn new(
        generation: u64,
        policy: &Policy,
        bindings: &[Vec<Hop>],
        source: Option<Arc<source::Source>>,
        limit: usize,
        auto_default: bool,
    ) -> Self {
        // Resolve the catalogue once per runtime epoch, never on a packet.
        // A queued switch can register the next node before publishing its
        // endpoint without detaching the current node's version floors.
        let epoch = proxy_core::config::runtime::access_epoch();
        let upstream = Self::resolve_upstream(policy, auto_default);
        let ordinary = upstream.as_ref().map(|up| {
            let pins = up
                .endpoints
                .iter()
                .enumerate()
                .filter(|(i, _)| up.pinned_endpoint.is_none_or(|pin| *i == pin))
                .map(|(_, ep)| Hop {
                    node_id: up.node_id.clone(),
                    endpoint: ep.clone(),
                })
                .collect();
            Arc::new(Group::new(None, pins, Some(up), None))
        });
        let graphs = policy
            .graphs
            .iter()
            .zip(bindings)
            .map(|(g, pins)| {
                (
                    g.id.clone(),
                    Arc::new(Group::new(Some(g.id.clone()), pins.clone(), None, Some(g))),
                )
            })
            .collect();
        Self {
            checks: checks::Checks::new(upstream.as_ref(), bindings, limit),
            generation,
            epoch,
            auto_default,
            upstream,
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
        if self.upstream == old.upstream
            && self.uses_default_upstream() == old.uses_default_upstream()
            && self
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
        self.rebuild(limit, self.auto_default)
    }

    fn rebuild(&self, limit: usize, auto_default: bool) -> Self {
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
            auto_default,
        )
    }

    fn groups(&self) -> impl Iterator<Item = &Arc<Group>> {
        self.ordinary.iter().chain(self.graphs.values())
    }
}

/// Per-listener coordinator. Compiled policy and runtime state are published together.
pub struct Store {
    journal: Journal,
    sessions: session::Sessions,
    plan: ArcSwap<Plan>,
    origin: Instant,
    salt: RandomState,
    slots: tokio::sync::Semaphore,
    skipped: AtomicU64,
    seq: AtomicU64,
    running: AtomicBool,
    changed: tokio::sync::Notify,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessStore")
            .field("generation", &self.plan.load().generation)
            .finish_non_exhaustive()
    }
}

impl Store {
    pub fn notified(&self) -> impl Future<Output = ()> + Send + '_ {
        self.changed.notified()
    }

    /// Listener startup only. Existing explicit profiles remain authoritative.
    pub fn set_default_negotiation(&self, enabled: bool) {
        self.plan.rcu(|old| {
            if old.auto_default == enabled {
                old.clone()
            } else {
                Arc::new(old.rebuild(old.checks.limit, enabled))
            }
        });
    }

    pub fn reset_checks(&self, limit: usize) {
        self.plan.rcu(|old| Arc::new(old.cold(limit)));
        self.changed.notify_one();
    }

    pub fn open(path: &Path, destination: &Path, limit: usize) -> Result<Arc<Self>, OpenError> {
        Self::open_profile(path, destination, limit, None)
    }

    pub fn open_profile(
        path: &Path,
        destination: &Path,
        limit: usize,
        committed: Option<&str>,
    ) -> Result<Arc<Self>, OpenError> {
        let (journal, plan) = Journal::open(path, destination, limit, committed)?;
        Ok(Arc::new(Self {
            journal,
            sessions: session::Sessions::default(),
            plan: ArcSwap::from_pointee(plan),
            origin: Instant::now(),
            salt: RandomState::new(),
            slots: tokio::sync::Semaphore::new(4096),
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
            || (!plan.auto_default
                && plan.policy.auto_nodes.is_empty()
                && plan.groups().next().is_none())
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

impl Store {
    pub fn access_order<'a>(
        &self,
        id: &GraphId,
        pins: impl Iterator<Item = &'a Hop>,
        port: u16,
    ) -> Option<dial::Order> {
        let plan = self.current();
        let group = plan.graphs.get(id)?;
        if !pins.eq(&group.initial) {
            return Some(dial::Order::new());
        }
        let class = if port == 53 { Class::Dns } else { Class::Tcp };
        Some(
            group
                .order(self, &group.candidates.read(), class, self.now())
                .0,
        )
    }

    pub fn access_policy(&self) -> (u64, Policy) {
        let plan = self.plan.load();
        (plan.generation, plan.policy.clone())
    }

    /// Pure projection. Reading status does not start probes or extend activity.
    pub fn access_status(&self, config: &impl Routes, eligible: impl Fn(&Hop) -> bool) -> Status {
        let plan = self.current();
        let now = self.now();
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
                let candidates: Vec<_> = paths
                    .iter()
                    .map(|p| {
                        let mut status = p.snapshot(class, now);
                        // The graph's shared failure window can outlast a
                        // candidate cooldown. Show what admission will use.
                        if bound && group.id.is_some() && !eligible(&p.hop) {
                            status.reachable = Some(false);
                        }
                        status.legacy_locked = self.journal.requires_v3(p, class);
                        status
                    })
                    .collect();
                let (selected, reason) = if !bound {
                    (None, Reason::BindingChanged)
                } else if class == Class::Control {
                    (group.management(&paths, now), Reason::ManagementBinding)
                } else {
                    let (order, reason) = group.order(self, &paths, class, now);
                    let selected = order
                        .iter()
                        .copied()
                        .find(|&i| candidates[i].reachable != Some(false));
                    let reason = if selected.is_none() {
                        Reason::NoCandidate
                    } else if order.first().copied() != selected {
                        Reason::AlternativeUnavailable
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
        Status {
            generation: plan.generation,
            sample_seq: self.seq.load(Ordering::Acquire),
            running: self.running.load(Ordering::Acquire),
            observations_skipped: self.skipped.load(Ordering::Relaxed),
            locked_nodes: self.journal.locked_nodes(),
            fixed_streams: self.project_sessions(&mut selections),
            policy: plan.policy.clone(),
            selections,
        }
    }

    pub fn refresh_access(
        &self,
        config: &impl Routes,
        node_id: &NodeId,
    ) -> Result<usize, PolicyError> {
        if !self.running.load(Ordering::Acquire) {
            return Err(PolicyError::Offline);
        }
        let mut count = 0;
        let mut matched = false;
        for group in self.current().groups() {
            if !group.bound(config) || (group.id.is_some() && config.graphs_paused()) {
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
        self.changed.notify_one();
        Ok(count)
    }
}
