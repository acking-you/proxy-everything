//! Select and finish native setup before the frontend can send any payload.
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use proxy_core::ProxyError;
use proxy_core::control::ControlError;
use proxy_core::secure_transport::{ConfiguredWire, WireProtocol};
use proxy_core::session::{CheckedV3, NativeSession};
use proxy_core::transport::TransportError;
use proxy_core::upstream::{Carrier, CarrierStream, UpstreamAddress, UpstreamIo};
use proxy_path_quality::Quality;
use smallvec::SmallVec;
use snafu::Snafu;
use tokio::time::{Instant, timeout_at};

use super::discovery::{Check, Proof};
use super::{
    Candidate, Class, ForwardingCheck, GraphId, GraphRoute, Group, Hop, ObservationGuard, Outcome,
    Plan, PolicyError, ProbeMode, Reason, Store, UpstreamSession, WireChoice,
};

#[derive(Debug, Snafu)]
pub enum AccessError {
    #[snafu(display("No eligible route (unreachable, cooling down or awaiting verification)"))]
    Unavailable,
    #[snafu(display("Access verification or setup timed out"))]
    Deadline,
    #[snafu(display("Server identity or authorization could not be verified"))]
    Identity,
    #[snafu(display(
        "No verified forwarding version matches the saved route. A control Ping alone does not \
         confirm forwarding support."
    ))]
    Minimum,
    #[snafu(display("The bound route changed during access selection"))]
    Stale,
    #[snafu(display("Access discovery failed"))]
    Control { source: ControlError },
    #[snafu(display("Access carrier unavailable"))]
    Carrier { source: io::Error },
    #[snafu(display("Access setup failed"))]
    Transport { source: TransportError },
    #[snafu(display("UDP readiness exceeded the setup budget"))]
    AssociationDeadline,
    #[snafu(display("Native UDP association did not become ready"))]
    Association { source: ProxyError },
    #[snafu(transparent)]
    Policy { source: PolicyError },
}

fn identity(err: &io::Error) -> bool {
    !proxy_core::quic::classify_error(err).is_retryable()
}

fn invalid_transport(err: &TransportError) -> bool {
    match err {
        TransportError::Io { source, .. } => identity(source),
        TransportError::Encryption { .. } | TransportError::SerdeJson { .. } => true,
        TransportError::SendHeader { source, .. } => invalid_frame(source),
        TransportError::EmptyDNSRecord
        | TransportError::ExternalProxy { .. }
        | TransportError::SocksProxy { .. } => false,
    }
}

fn invalid_frame(err: &ProxyError) -> bool {
    match err {
        ProxyError::Io { source, .. } | ProxyError::ProtocolIo { source, .. } => identity(source),
        ProxyError::Relay { source, .. } => invalid_frame(source),
        _ => true,
    }
}

impl AccessError {
    pub(super) fn hard(&self) -> bool {
        match self {
            Self::Identity => true,
            Self::Association { source } => match source {
                ProxyError::Io { source, .. } | ProxyError::ProtocolIo { source, .. } => {
                    identity(source)
                }
                ProxyError::Crypto { .. } | ProxyError::CheckSum { .. } => true,
                _ => false,
            },
            Self::Carrier { source } => identity(source),
            Self::Transport { source } => invalid_transport(source),
            Self::Control { source } => match source {
                ControlError::Io { source, .. } => identity(source),
                ControlError::Protocol { source } => invalid_frame(source),
                ControlError::Transport { source } => invalid_transport(source),
                ControlError::AccessClosed | ControlError::Timeout => false,
                ControlError::InvalidAccess
                | ControlError::AccessRejected
                | ControlError::Crypto { .. }
                | ControlError::SerdeJson { .. } => true,
            },
            Self::Minimum
            | Self::AssociationDeadline
            | Self::Deadline
            | Self::Unavailable
            | Self::Stale
            | Self::Policy { .. } => false,
        }
    }
}

pub struct Selected {
    pub hop: Hop,
    pub wire: WireProtocol,
    pub stream: proxy_core::secure_transport::ProxyStream,
    pub legacy_key: Option<std::borrow::Cow<'static, str>>,
    pub observation: Option<ObservationGuard>,
    pub session: Option<UpstreamSession>,
}

pub(super) struct Choice {
    pub index: usize,
    pub since: u64,
    pub reason: Reason,
    pub challenger: Option<(usize, u64)>,
    pub compared: u64,
}

/// Both saved and announced lists are bounded at admission.
pub type Order = SmallVec<usize, { super::MAX_HOPS }>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    Trial,
    Healthy,
    Unknown,
    Degraded,
    Isolated,
    Unavailable,
}

#[derive(Clone, Copy)]
struct Rank {
    priority: Priority,
    v3: bool,
    identity_failure: bool,
}

impl Candidate {
    /// Take one consistent sample per pin. Never build a status report or
    /// reacquire a quality lock in the sort comparator or reason calculation.
    fn rank(&self, store: &Store, class: Class, now: u64, enforce: bool) -> Rank {
        let info = self.info.lock();
        let proof = info.proof.as_ref().filter(|p| p.expires > now);
        let wire = proof.and_then(|p| p.wire(class));
        let priority = if self.advertised_until.load(Ordering::Acquire) <= now
            || info.unavailable_until > now
            || class == Class::Udp && info.udp_retry > now
            || proof.is_some_and(|p| p.unavailable(class))
            || wire == Some(WireProtocol::Legacy) && !self.legacy_allowed(store, class)
        {
            Priority::Unavailable
        } else if enforce && let Some(channel) = wire.and_then(|w| info.channels.get(&(class, w))) {
            let gate = channel.shared.gate.lock();
            match gate.quality(now) {
                Quality::HalfOpen if gate.eligible(now) => Priority::Trial,
                Quality::HalfOpen | Quality::Isolated => Priority::Isolated,
                Quality::Healthy => Priority::Healthy,
                Quality::Unknown => Priority::Unknown,
                Quality::Degraded => Priority::Degraded,
            }
        } else {
            Priority::Unknown
        };
        Rank {
            priority,
            v3: wire == Some(WireProtocol::V3),
            identity_failure: info.hard_failure,
        }
    }

    /// An optional check cannot consume the whole budget or disqualify
    /// a backup just because its shorter discovery deadline expired.
    async fn offers_upgrade(
        &self,
        store: &Arc<Store>,
        plan: &Plan,
        group: &Group,
        class: Class,
        deadline: Instant,
    ) -> Result<bool, AccessError> {
        let now = store.now();
        {
            let info = self.info.lock();
            if let Some(proof) = info.proof.as_ref().filter(|p| p.expires > now) {
                if proof.wire(class) != Some(WireProtocol::V3) {
                    return Ok(false);
                }
            } else if info.upgrade_retry > now {
                return Ok(false);
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let check = Check::for_dial(ProbeMode::Native, left / 2, true);
        match self.verify(store, plan, group, check).await {
            Ok(proof) => Ok(proof.wire(class) == Some(WireProtocol::V3)
                && self.rank(store, class, store.now(), true).priority < Priority::Degraded),
            Err(error @ (AccessError::Stale | AccessError::Policy { .. })) => Err(error),
            Err(error) if error.hard() => {
                self.failed(&error, store.now());
                Err(error)
            }
            Err(_) => {
                self.info.lock().upgrade_retry = store.now() + 10_000;
                Ok(false)
            }
        }
    }

    // An incomplete relay report cannot speak for the selected exit. The
    // first check shares the discovery lock so an old exit only sees one
    // optional check per cache interval. A positive result stays attached to
    // its stream: another connection may land on a different exit.
    async fn check_forwarding(
        &self,
        store: &Store,
        plan: &Plan,
        proof: &Proof,
        class: Class,
        deadline: Instant,
    ) -> Result<Option<CheckedV3>, AccessError> {
        let can_use_legacy =
            proof.wire(class) == Some(WireProtocol::Legacy) && self.legacy_allowed(store, class);
        let limit = if can_use_legacy {
            deadline - deadline.saturating_duration_since(Instant::now()) / 2
        } else {
            deadline
        };
        let mut first_check = None;
        if proof.v3_supported(class) != Some(true) {
            let guard = match timeout_at(limit, self.checking.lock()).await {
                Ok(guard) => guard,
                Err(_) if can_use_legacy => return Ok(None),
                Err(_) => return Err(AccessError::Unavailable),
            };
            let state = self.info.lock();
            let current = state
                .proof
                .as_ref()
                .filter(|p| p.revision == proof.revision)
                .ok_or(AccessError::Stale)?;
            current.validate(store, plan)?;
            if !current.needs_check(class) {
                // Another task finished discovery while we waited. The
                // caller re-reads the permitted version before committing.
                return Ok(None);
            }
            if current.v3_supported(class) != Some(true) {
                first_check = Some(guard);
            }
        }
        let try_open = async {
            let carrier = timeout_at(limit, self.check_carrier(store, plan, class))
                .await
                .map_err(|_| AccessError::Deadline)??;
            CheckedV3::open(carrier, limit)
                .await
                .map_err(|source| AccessError::Carrier { source })
        };
        let ready = match try_open.await {
            Ok(stream) => stream,
            Err(error)
                if error.hard() || matches!(error, AccessError::Stale) || !can_use_legacy =>
            {
                return Err(error);
            }
            Err(_) => None,
        };
        if first_check.is_some() {
            let mut info = self.info.lock();
            let current = info
                .proof
                .as_mut()
                .filter(|p| p.revision == proof.revision)
                .ok_or(AccessError::Stale)?;
            current.validate(store, plan)?;
            Arc::make_mut(current).record_check(class, ready.is_some());
            store.seq.fetch_add(1, Ordering::Release);
        }
        if ready.is_none() && !can_use_legacy {
            return Err(AccessError::Minimum);
        }
        Ok(ready)
    }

    pub(super) fn failed(&self, error: &AccessError, now: u64) {
        if matches!(
            error,
            AccessError::Minimum
                | AccessError::Unavailable
                | AccessError::Stale
                | AccessError::Policy { .. }
        ) {
            return;
        }
        let mut info = self.info.lock();
        // UDP readiness is an end-to-end service check. A rejected association
        // says nothing about TCP, management or the carrier's reachability.
        if matches!(
            error,
            AccessError::Association { .. } | AccessError::AssociationDeadline
        ) && !error.hard()
        {
            info.udp_retry = now + 10_000;
            return;
        }
        if error.hard() {
            info.reject_identity(now);
        } else {
            // Preserve the last reciprocal control binding until its original
            // TTL. Data requires fresh verification after a soft outage.
            info.unavailable_until = now + 10_000;
            info.checked_ms = now;
            info.link = None;
        }
    }
}

impl Group {
    pub(super) fn order(
        &self,
        store: &Store,
        paths: &[Arc<Candidate>],
        class: Class,
        now: u64,
    ) -> (Order, Reason) {
        let current = self
            .chosen
            .lock()
            .get(&class)
            .map(|choice| (choice.index, choice.reason));
        let mut rejected = SmallVec::<_, { super::MAX_HOPS }>::new();
        let mut ranks = SmallVec::<Rank, { super::MAX_HOPS }>::new();
        let mut order = Order::new();
        for (index, path) in paths.iter().enumerate() {
            let rank = path.rank(store, class, now, self.failover);
            if rank.identity_failure {
                rejected.push(&path.hop.node_id);
            }
            if rank.priority < Priority::Isolated {
                order.push(index);
            }
            ranks.push(rank);
        }
        // Only the failed pin itself can re-establish its identity.
        if !rejected.is_empty() {
            order.retain(|&i| {
                ranks[i].identity_failure || !rejected.contains(&&paths[i].hop.node_id)
            });
        }
        // The catalogue lists TCP first. On an automatic tier that is
        // neither a quality measurement nor a request to pin TCP. Retain a
        // working incumbent until evidence justifies changing it.
        let prefer_quic =
            |i: usize| self.failover && paths[i].hop.endpoint.carrier == Carrier::Quic;
        // A tier can contain unrelated nodes. A transport tie-breaker
        // belongs to the node that supplied both sockets.
        let position = |i: usize| {
            if !prefer_quic(i) {
                return i;
            }
            let path = &paths[i];
            paths[..i]
                .iter()
                .position(|p| p.tier == path.tier && p.hop.node_id == path.hop.node_id)
                .unwrap_or(i)
        };
        order.sort_unstable_by_key(|&i| {
            let prefer = current.is_some_and(|(n, _)| n == i);
            let rank = ranks[i];
            // A newly verified v3 path does not yet have traffic samples.
            // Let it upgrade a healthy legacy path, but never resurrect a
            // degraded one ahead of an available alternative.
            let band = match rank.priority {
                Priority::Unknown => Priority::Healthy,
                other => other,
            };
            (
                paths[i].tier,
                band,
                !rank.v3,
                rank.priority,
                !prefer,
                position(i),
                !prefer_quic(i),
                i,
            )
        });
        let Some(&first) = order.first() else {
            return (order, Reason::NoCandidate);
        };
        let (old, previous) = current.unwrap_or((0, Reason::SavedOrder));
        let reason = if old == first {
            previous
        } else {
            match ranks.get(old) {
                Some(rank) if rank.priority == Priority::Isolated => Reason::AlternativeIsolated,
                Some(_) if !order.contains(&old) => Reason::AlternativeUnavailable,
                Some(rank) if rank.priority == Priority::Degraded => Reason::AlternativeDegraded,
                Some(rank) if !rank.v3 && ranks[first].v3 => Reason::HigherVersion,
                Some(_) if prefer_quic(first) && !prefer_quic(old) => Reason::PreferredQuic,
                _ => Reason::SavedOrder,
            }
        };
        (order, reason)
    }

    pub(super) fn management(&self, paths: &[Arc<Candidate>], now: u64) -> Option<usize> {
        let first = paths.first()?;
        if paths.iter().any(|p| p.info.lock().hard_failure) {
            return None;
        }
        let proof = first
            .info
            .lock()
            .proof
            .clone()
            .filter(|p| p.expires > now)?;
        if first.available(now) && proof.control.is_some() {
            return Some(0);
        }
        let revision = proof.revision?;
        paths
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, path)| {
                path.available(now)
                    && proof.management.contains(&path.hop.endpoint)
                    && path.info.lock().proof.as_ref().is_some_and(|other| {
                        other.expires > now
                            && other.revision == Some(revision)
                            && other.management.contains(&first.hop.endpoint)
                            && other.control == proof.control
                    })
            })
            .map(|(i, _)| i)
    }

    pub(super) fn selected(&self, class: Class, index: usize, reason: Reason, now: u64) {
        let mut chosen = self.chosen.lock();
        if chosen.get(&class).is_none_or(|prior| prior.index != index) {
            tracing::info!(
                ?class,
                index,
                ?reason,
                "adaptive access selected a new path"
            );
            chosen.insert(
                class,
                Choice {
                    index,
                    since: now,
                    reason,
                    challenger: None,
                    compared: now,
                },
            );
        }
    }
}

fn exhausted(paths: &[Arc<Candidate>], class: Class, now: u64) -> AccessError {
    let mut incompatible = false;
    for path in paths {
        let info = path.info.lock();
        if info.hard_failure {
            return AccessError::Identity;
        }
        incompatible |= info.unavailable_until <= now
            && info.proof.as_ref().is_some_and(|p| {
                p.expires > now
                    && p.unavailable(class)
                    && p.forwarding_check(class) != Some(ForwardingCheck::NoExit)
            });
    }
    if incompatible {
        AccessError::Minimum
    } else {
        AccessError::Unavailable
    }
}

enum Opening {
    Carrier(CarrierStream),
    Checked(CheckedV3),
}

struct Request<'a> {
    host: &'a str,
    port: u16,
    class: Class,
    mode: ProbeMode,
    budget: Duration,
}

impl Store {
    // The runtime address and the pin can change in separate operations.
    // A saved sibling must not use a weaker process default between writes.
    // Policy validation guarantees a single identity and host for all pins.
    pub(super) fn unbound_error(
        &self,
        plan: &Plan,
        endpoint: &UpstreamAddress,
        class: Class,
    ) -> Option<AccessError> {
        let up = plan.upstream.as_ref()?;
        let index = up.endpoints.iter().position(|ep| ep == endpoint)?;
        let first = plan.ordinary.as_ref()?.candidates.read();
        let anchor = first.first()?;
        let restricted = up.wire == WireChoice::V3
            || up.min_wire == WireProtocol::V3
            || up.wire == WireChoice::Auto && !up.legacy_baseline.contains(&index)
            || self.journal.requires_v3(anchor, class);
        (restricted && !matches!(WireProtocol::configured(), Ok(WireProtocol::V3)))
            .then_some(AccessError::Minimum)
    }

    /// None means the original fixed policy applies. A selected automatic
    /// policy always returns its own result, including exhaustion.
    pub async fn access_upstream(
        self: &Arc<Self>,
        mode: ProbeMode,
        endpoint: &UpstreamAddress,
        host: &str,
        port: u16,
        class: Class,
    ) -> Option<Result<Selected, AccessError>> {
        let plan = self.current();
        let group = plan.ordinary.as_ref()?;
        let up = plan.upstream.as_ref()?;
        if class == Class::Control {
            return Some(Err(AccessError::Identity));
        }
        if group.initial.first()?.endpoint != *endpoint {
            return self.unbound_error(&plan, endpoint, class).map(Err);
        }
        let request = Request {
            host,
            port,
            class,
            mode,
            budget: Duration::from_millis(up.setup_budget_ms),
        };
        Some(
            self.connect(&plan, group, request, |_| Some(|_, _| {}))
                .await,
        )
    }

    pub async fn access_graph(
        self: &Arc<Self>,
        mode: ProbeMode,
        graph: &impl GraphRoute,
        host: &str,
        port: u16,
    ) -> Option<Result<Selected, AccessError>> {
        let plan = self.current();
        let group = plan.graphs.get(graph.id())?;
        if !graph.pins().eq(group.initial.iter()) {
            return Some(Err(AccessError::Stale));
        }
        let request = Request {
            host,
            port,
            class: if port == 53 { Class::Dns } else { Class::Tcp },
            mode,
            budget: graph.timeout(),
        };
        Some(
            self.connect(&plan, group, request, |index| graph.begin(index))
                .await,
        )
    }

    pub fn has_access_upstream(&self) -> bool {
        let plan = self.plan.load();
        plan.auto_default || plan.ordinary.is_some() || !plan.policy.auto_nodes.is_empty()
    }
}

impl Store {
    async fn connect<Finish: FnOnce(Outcome, Option<WireProtocol>)>(
        self: &Arc<Self>,
        plan: &Plan,
        group: &Group,
        request: Request<'_>,
        begin: impl Fn(usize) -> Option<Finish>,
    ) -> Result<Selected, AccessError> {
        let now = self.now();
        let (paths, mut order, mut reason) = {
            let paths = group.candidates.read();
            let (order, reason) = group.order(self, &paths, request.class, now);
            (Arc::clone(&paths), order, reason)
        };
        let mut wake = false;
        for path in paths.iter() {
            let last = path.last_use.fetch_max(now, Ordering::AcqRel);
            wake |= last == 0 || now.saturating_sub(last) >= 1000;
        }
        if wake {
            self.changed.notify_one();
        }
        if order.is_empty() {
            // Preserve the cause on repeated DNS and web requests. A cached
            // control-only reply must not turn into a generic network error.
            return Err(exhausted(&paths, request.class, now));
        }
        let mut last = AccessError::Unavailable;
        let mut current_tier = None;
        let mut deadline = Instant::now();
        let mut rejected = SmallVec::<_, { super::MAX_HOPS }>::new();
        let mut next = 0;
        while let Some(&index) = order.get(next) {
            let pos = next;
            next += 1;
            let path = &paths[index];
            if rejected.contains(&&path.hop.node_id) || !path.available(self.now()) {
                continue;
            }
            let Some(finish) = begin(index) else {
                continue;
            };
            let start = Instant::now();
            if current_tier != Some(path.tier) {
                deadline = start + request.budget;
                current_tier = Some(path.tier);
            }
            let remaining = order[pos..]
                .iter()
                .take_while(|&&p| paths[p].tier == path.tier)
                .count();
            let mut share = deadline.saturating_duration_since(start) / remaining as u32;
            let has_alternative = pos + 1 < order.len();
            if request.class == Class::Dns && has_alternative {
                share = share.min(Duration::from_millis(1500));
            }
            let check = Check::for_dial(request.mode, share, has_alternative);
            let proof = path.verify(self, plan, group, check).await;
            // Version discovery precedes the first application header. A
            // different node or tier never participates in this comparison.
            if group.failover
                && request.mode == ProbeMode::Native
                && path.strategy.choice == Some(WireChoice::Auto)
                && proof
                    .as_ref()
                    .is_ok_and(|p| p.wire(request.class) == Some(WireProtocol::Legacy))
                && let Some(peer) = order.get(next).map(|&i| &paths[i])
                && peer.tier == path.tier
                && peer.hop.node_id == path.hop.node_id
                && peer.canonical_host == path.canonical_host
            {
                match peer
                    .offers_upgrade(self, plan, group, request.class, start + share)
                    .await
                {
                    Ok(true) => {
                        order.swap(pos, next);
                        next = pos;
                        reason = Reason::HigherVersion;
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) if error.hard() => {
                        rejected.push(&path.hop.node_id);
                        last = error;
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            let result = match proof {
                Ok(proof) => timeout_at(
                    start + share,
                    self.dial(plan, group, path, &request, start + share, &proof),
                )
                .await
                .unwrap_or(Err(AccessError::Deadline)),
                Err(error) => Err(error),
            };
            match result {
                Ok(connected) => {
                    tracing::info!(
                        graph = group.id.as_ref().map(GraphId::as_str),
                        node = %path.hop.node_id, carrier = ?path.hop.endpoint.carrier,
                        port = path.hop.endpoint.port, service = ?request.class,
                        wire = ?connected.wire, "route session established"
                    );
                    finish(Outcome::Reachable, Some(connected.wire));
                    // A concurrent announcement may have retired or moved a
                    // dynamic candidate while its stream was being opened.
                    let bound = group.candidates.read();
                    if let Some(actual) = bound.iter().position(|other| Arc::ptr_eq(other, path)) {
                        group.selected(
                            request.class,
                            actual,
                            if pos == 0 {
                                reason
                            } else {
                                Reason::AlternativeUnavailable
                            },
                            self.now(),
                        );
                    }
                    return Ok(connected);
                }
                Err(error @ (AccessError::Stale | AccessError::Policy { .. })) => {
                    return Err(error);
                }
                Err(error) => {
                    if error.hard() {
                        rejected.push(&path.hop.node_id);
                    }
                    if !matches!(error, AccessError::Unavailable | AccessError::Minimum) {
                        path.failed(&error, self.now());
                        finish(
                            if matches!(error, AccessError::Deadline) {
                                Outcome::Timeout
                            } else {
                                Outcome::ConnectionFailed
                            },
                            None,
                        );
                    }
                    tracing::debug!(node=%path.hop.node_id, carrier=?path.hop.endpoint.carrier, ?error, "adaptive setup failed");
                    last = error;
                }
            }
        }
        Err(last)
    }

    async fn dial(
        self: &Arc<Self>,
        plan: &Plan,
        group: &Group,
        path: &Arc<Candidate>,
        request: &Request<'_>,
        deadline: Instant,
        proof: &Proof,
    ) -> Result<Selected, AccessError> {
        let class = request.class;
        if proof.forwarding_check(class) == Some(ForwardingCheck::NoExit) {
            return Err(AccessError::Unavailable);
        }
        let (wire, checked) = if proof.needs_check(class) {
            let checked = path
                .check_forwarding(self, plan, proof, class, deadline)
                .await?;
            // Discovery, a competing dial or a policy change can replace
            // this result. A checked stream may not authorize another one.
            let info = path.info.lock();
            let latest = info
                .proof
                .as_ref()
                .filter(|p| p.revision == proof.revision)
                .ok_or(AccessError::Stale)?;
            latest.validate(self, plan)?;
            let wire = latest.wire(class).ok_or(AccessError::Minimum)?;
            if (checked.is_some() && wire != WireProtocol::V3)
                || (checked.is_none() && wire == WireProtocol::V3 && latest.needs_check(class))
            {
                return Err(AccessError::Stale);
            }
            (wire, checked)
        } else {
            (proof.wire(class).ok_or(AccessError::Minimum)?, None)
        };
        if wire == WireProtocol::V3 && path.strategy.choice == Some(WireChoice::Auto) {
            self.promote(plan, path, class).await?;
        }
        if wire == WireProtocol::Legacy && !path.legacy_allowed(self, class) {
            return Err(AccessError::Minimum);
        }
        if !self.valid(plan) || !path.available(self.now()) {
            return Err(AccessError::Stale);
        }
        let target = self.target(request.host, request.port);
        let mut observation =
            ObservationGuard::reserve(self, path, class, wire, Some(target), group.failover)?;
        let opening = match checked {
            Some(ready) => Opening::Checked(ready),
            None => Opening::Carrier(
                path.hop
                    .endpoint
                    .connect()
                    .await
                    .map_err(|source| AccessError::Carrier { source })?,
            ),
        };
        if let Some(ref mut guard) = observation {
            guard.bind(match &opening {
                Opening::Checked(ready) => ready.quic_connection(),
                Opening::Carrier(stream) => stream.quic_connection(),
            });
        }
        if !path.available(self.now())
            || (wire == WireProtocol::Legacy && !path.legacy_allowed(self, class))
        {
            return Err(AccessError::Stale);
        }
        proof.validate(self, plan)?;
        let session = match opening {
            Opening::Checked(ready) => {
                ready
                    .start(request.host, request.port, class.transport())
                    .await
            }
            Opening::Carrier(stream) => {
                NativeSession::from_stream_with_protocol(
                    request.host,
                    request.port,
                    class.transport(),
                    stream,
                    wire,
                )
                .await
            }
        }
        .map_err(|source| AccessError::Transport { source })?;
        let (stream, legacy_key) = if class == Class::Udp {
            let start = Instant::now();
            let ready = session.confirm_udp(&path.hop.endpoint.host, path.hop.endpoint.port);
            let parts = match timeout_at(deadline, ready).await {
                Ok(result) => result.map_err(|source| AccessError::Association { source })?,
                Err(_) => {
                    if let Some(guard) = observation.take() {
                        guard.timeout(false);
                    }
                    return Err(AccessError::AssociationDeadline);
                }
            };
            if let Some(guard) = observation.take() {
                guard.success(start.elapsed().as_millis() as u64);
            }
            parts
        } else {
            session.into_parts()
        };
        // Setup can outlive a policy change, capability revocation or a
        // concurrent identity failure. No caller has received the stream yet.
        let now = self.now();
        if !path.available(now)
            || (wire == WireProtocol::Legacy && !path.legacy_allowed(self, class))
            || group.candidates.read().iter().any(|other| {
                other.hop.node_id == path.hop.node_id && other.info.lock().hard_failure
            })
        {
            return Err(AccessError::Stale);
        }
        {
            let info = path.info.lock();
            let latest = info
                .proof
                .as_ref()
                .filter(|p| p.revision == proof.revision && p.wire(class) == Some(wire))
                .ok_or(AccessError::Stale)?;
            latest.validate(self, plan)?;
            proof.validate(self, plan)?;
        }
        Ok(Selected {
            stream,
            legacy_key,
            wire,
            hop: path.hop.clone(),
            observation,
            session: if group.id.is_none() {
                self.open_session(path, class, wire)
            } else {
                None
            },
        })
    }
}
