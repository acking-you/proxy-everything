//! Select and finish native setup before the frontend can send any payload.
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use proxy_core::ProxyError;
use proxy_core::control::ControlError;
use proxy_core::secure_transport::WireProtocol;
use proxy_core::session::NativeSession;
use proxy_core::transport::TransportError;
use proxy_core::upstream::UpstreamAddress;
use proxy_path_quality::Quality;
use serde::Serialize;
use snafu::Snafu;
use tokio::time::{Instant, timeout_at};

use super::discovery::Check;
use super::{
    Candidate, Class, Group, ObservationGuard, Plan, PolicyError, ProbeMode, Store, WireChoice,
};
use crate::{GraphSession, Hop, Outcome, SiteRules};

#[derive(Debug, Snafu)]
pub enum AccessError {
    #[snafu(display("Configured adaptive paths are unavailable"))]
    Unavailable,
    #[snafu(display("Access verification or setup timed out"))]
    Deadline,
    #[snafu(display("Server identity or authorization could not be verified"))]
    Identity,
    #[snafu(display("No compatible access version for this service"))]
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
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    SavedOrder,
    HigherVersion,
    AlternativeIsolated,
    AlternativeUnavailable,
    BindingChanged,
    AlternativeDegraded,
    FasterResponse,
    NoCandidate,
    ManagementBinding,
}

pub(super) struct Choice {
    pub index: usize,
    pub since: u64,
    pub reason: Reason,
    pub challenger: Option<(usize, u64)>,
    pub compared: u64,
}

impl Candidate {
    fn rank(
        &self,
        store: &Store,
        class: Class,
        now: u64,
        enforce: bool,
    ) -> Option<(usize, u8, u8)> {
        if !self.available(now) {
            return None;
        }
        let info = self.info.lock();
        if class == Class::Udp && info.udp_retry > now {
            return None;
        }
        let proof = info.proof.as_ref().filter(|p| p.expires > now);
        let wire = proof.and_then(|p| p.wire(class));
        if (proof.is_some_and(|p| p.refresh != 0) && wire.is_none())
            || (wire == Some(WireProtocol::Legacy) && !self.legacy_allowed(store, class))
        {
            return None;
        }
        let quality =
            if enforce && let Some(channel) = wire.and_then(|w| info.channels.get(&(class, w))) {
                let gate = channel.shared.gate.lock();
                if !gate.eligible(now) {
                    return None;
                }
                match gate.quality(now) {
                    Quality::HalfOpen => 0,
                    Quality::Healthy => 1,
                    Quality::Unknown => 2,
                    Quality::Degraded => 3,
                    Quality::Isolated => return None,
                }
            } else {
                2
            };
        Some((self.tier, quality, u8::from(wire != Some(WireProtocol::V3))))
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
    ) -> (Vec<usize>, Reason) {
        let current = self
            .chosen
            .lock()
            .get(&class)
            .map(|choice| (choice.index, choice.reason));
        let mut rejected = [false; crate::MAX_HOPS];
        for (index, path) in paths.iter().enumerate() {
            rejected[index] = path.info.lock().hard_failure;
        }
        let mut ranks = paths
            .iter()
            .enumerate()
            .filter_map(|(index, p)| {
                if !rejected[index]
                    && paths
                        .iter()
                        .enumerate()
                        .any(|(i, other)| rejected[i] && other.hop.node_id == p.hop.node_id)
                {
                    return None;
                }
                let (tier, quality, version) = p.rank(store, class, now, self.failover)?;
                let prefer = current.is_some_and(|(i, _)| i == index);
                Some(((tier, quality, version, !prefer, index), index))
            })
            .collect::<Vec<_>>();
        ranks.sort_unstable();
        let reason = match ranks.first() {
            None => Reason::NoCandidate,
            Some((_, i)) if current.is_some_and(|(n, _)| n == *i) => {
                current.map_or(Reason::SavedOrder, |(_, r)| r)
            }
            Some((_, i)) => {
                let old = current.map_or(0, |(n, _)| n);
                match paths
                    .get(old)
                    .and_then(|p| p.rank(store, class, now, self.failover))
                {
                    None if old != *i => {
                        if paths.get(old).is_some_and(|p| {
                            matches!(
                                p.snapshot(class, now).quality.quality,
                                Quality::Isolated | Quality::HalfOpen
                            )
                        }) {
                            Reason::AlternativeIsolated
                        } else {
                            Reason::AlternativeUnavailable
                        }
                    }
                    Some((_, 3, _)) if old != *i => Reason::AlternativeDegraded,
                    Some((_, _, 1)) if old != *i && ranks[0].0.2 == 0 => Reason::HigherVersion,
                    _ => Reason::SavedOrder,
                }
            }
        };
        (ranks.into_iter().map(|(_, i)| i).collect(), reason)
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

struct Request<'a> {
    host: &'a str,
    port: u16,
    class: Class,
    mode: ProbeMode,
    graph: Option<&'a GraphSession>,
    budget: Duration,
}

impl SiteRules {
    /// None means the original fixed policy applies. A selected automatic
    /// policy always returns its own result, including exhaustion.
    pub async fn access_upstream(
        &self,
        endpoint: &UpstreamAddress,
        host: &str,
        port: u16,
        class: Class,
    ) -> Option<Result<Selected, AccessError>> {
        let plan = self.access.current();
        let group = plan.ordinary.as_ref()?;
        let up = plan.policy.upstream.as_ref()?;
        if class == Class::Control {
            return Some(Err(AccessError::Identity));
        }
        if group.initial.first()?.endpoint != *endpoint {
            return None;
        }
        let request = Request {
            host,
            port,
            class,
            mode: self.snapshot().scheduler().mode,
            graph: None,
            budget: Duration::from_millis(up.setup_budget_ms),
        };
        Some(self.access.connect(&plan, group, request).await)
    }

    pub async fn access_graph(
        &self,
        graph: &GraphSession,
        host: &str,
        port: u16,
    ) -> Option<Result<Selected, AccessError>> {
        let plan = self.access.current();
        let group = plan.graphs.get(graph.id())?;
        if !graph.pins().eq(group.initial.iter()) {
            return Some(Err(AccessError::Stale));
        }
        let request = Request {
            host,
            port,
            class: if port == 53 { Class::Dns } else { Class::Tcp },
            mode: self.snapshot().scheduler().mode,
            graph: Some(graph),
            budget: graph.timeout(),
        };
        Some(self.access.connect(&plan, group, request).await)
    }

    pub fn has_access_upstream(&self) -> bool {
        self.access.plan.load().ordinary.is_some()
    }
}

impl Store {
    async fn connect(
        self: &Arc<Self>,
        plan: &Plan,
        group: &Group,
        request: Request<'_>,
    ) -> Result<Selected, AccessError> {
        let now = self.now();
        let paths = group.candidates.read().clone();
        let (order, reason) = group.order(self, &paths, request.class, now);
        let mut wake = false;
        for path in &paths {
            let last = path.last_use.swap(now, Ordering::AcqRel);
            wake |= last == 0 || now.saturating_sub(last) >= 1000;
        }
        if wake {
            self.changed.notify_one();
        }
        let mut last = AccessError::Unavailable;
        let mut current_tier = None;
        let mut deadline = Instant::now();
        let mut rejected = Vec::new();
        for (pos, &index) in order.iter().enumerate() {
            let path = &paths[index];
            if rejected.contains(&&path.hop.node_id) || !path.available(self.now()) {
                continue;
            }
            let attempt = request.graph.and_then(|g| g.attempt(index));
            if request.graph.is_some() && attempt.is_none() {
                continue;
            }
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
            if request.class == Class::Dns && pos + 1 < order.len() {
                share = share.min(Duration::from_millis(1500));
            }
            let result = timeout_at(
                start + share,
                self.dial(plan, group, path, &request, start + share),
            )
            .await
            .unwrap_or(Err(AccessError::Deadline));
            match result {
                Ok(connected) => {
                    if let Some(attempt) = attempt {
                        attempt.finish(Outcome::Reachable);
                    }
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
                        if let Some(attempt) = attempt {
                            attempt.finish(if matches!(error, AccessError::Deadline) {
                                Outcome::Timeout
                            } else {
                                Outcome::ConnectionFailed
                            });
                        }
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
    ) -> Result<Selected, AccessError> {
        let share = deadline.saturating_duration_since(Instant::now());
        let proof = path
            .verify(self, plan, group, Check::for_dial(request.mode, share))
            .await?;
        let class = request.class;
        let wire = proof.wire(class).ok_or(AccessError::Minimum)?;
        if wire == WireProtocol::V3 && path.strategy.choice == Some(WireChoice::Auto) {
            self.promote(plan, &path.hop, class).await?;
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
        let carrier = path
            .hop
            .endpoint
            .connect()
            .await
            .map_err(|source| AccessError::Carrier { source })?;
        if let Some(ref mut guard) = observation {
            guard.bind(carrier.quic_connection());
        }
        if !self.valid(plan)
            || !path.available(self.now())
            || proof.expires <= self.now()
            || (wire == WireProtocol::Legacy && !path.legacy_allowed(self, class))
        {
            return Err(AccessError::Stale);
        }
        let session = NativeSession::from_stream_with_protocol(
            request.host,
            request.port,
            class.transport(),
            carrier,
            wire,
        )
        .await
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
        let current = path.info.lock().proof.as_ref().is_some_and(|latest| {
            latest.expires > now
                && latest.revision == proof.revision
                && latest.wire(class) == Some(wire)
        });
        if !current
            || !self.valid(plan)
            || !path.available(now)
            || proof.expires <= now
            || (wire == WireProtocol::Legacy && !path.legacy_allowed(self, class))
            || group.candidates.read().iter().any(|other| {
                other.hop.node_id == path.hop.node_id && other.info.lock().hard_failure
            })
        {
            return Err(AccessError::Stale);
        }
        Ok(Selected {
            stream,
            legacy_key,
            wire,
            hop: path.hop.clone(),
            observation,
        })
    }
}
