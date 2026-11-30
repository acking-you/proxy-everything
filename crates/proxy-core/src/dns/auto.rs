//! The `auto` endpoint policy: authenticated resolvers first, and an
//! unauthenticated answer only while nothing on the path is seen forging it.
//!
//! A lookup races DNS-over-HTTPS servers of two kinds. *Global* ones resolve
//! from outside the mainland's border filter, so their answer is taken as it
//! is; on a censored network they are usually unreachable. *Mainland* ones
//! stay reachable there, and TLS keeps the path from changing what they say,
//! but their own upstream queries cross the same filter, so their caches hold
//! its forgeries for the names it targets. The forged addresses measured so
//! far are public ones outside the mainland (Hoang et al., USENIX Security
//! 2021, §5), which gives the rule: a mainland resolver's answer inside
//! mainland address space is accepted, and one outside it needs a second
//! opinion from beyond that cache. A plaintext witness or the platform
//! resolver naming one of the same addresses is one. Having no other answer
//! at all is the only other way such an answer is used.
//!
//! The witnesses are plaintext resolvers beyond the filter, asked once per
//! name. The filter's injectors race the real response instead of replacing
//! it (CircumVolve §4.2), so disagreeing responses mean the name is targeted
//! here. Then nothing unauthenticated is believed on its own: an address is
//! used only when the response that trailed the forgeries carries it too.
//! The paper's two-question query, which the injectors ignored when it was
//! measured, is sent for one more candidate. Without a corroborated address
//! the lookup fails rather than hand over a forged one.
//!
//! The platform resolver is the floor. It answers when no authenticated
//! resolver does, under the same verdict, and it is consulted again after a
//! connection to the resolved addresses failed, so an answer that is
//! authentic but unusable here (NAT64, split horizon) does no worse than the
//! platform resolver alone would have.
//!
//! None of this authenticates a plaintext answer. A path that drops the real
//! response, or whose forgeries all carry one address, shows a single story
//! and reads as clean; `auto` is then as exposed as the platform resolver.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::future::{BoxFuture, Fuse, FutureExt};
use futures::stream::{FuturesUnordered, StreamExt};
use snafu::Snafu;
use tokio::time::Instant;

use super::policy::QueryShape;
use super::udp::Sighting;
use super::wire::{QueryName, is_routable_endpoint};
use super::{ExchangeError, Failures, Resolution};
use crate::geo::is_china_ip;

mod memory;
mod network;

pub(crate) use memory::Memory;
use memory::Notice;
pub(crate) use network::{Network, SystemResolver};

/// How long a resolver runs alone before the next one joins it. Shorter than
/// for a listed policy: here the first resolvers are expected to be
/// unreachable on exactly the networks that need the later ones.
const HEDGE_DELAY: Duration = Duration::from_millis(200);
const MAX_IN_FLIGHT: usize = 4;
/// The head start authenticated resolvers get before the platform resolver's
/// answer may stand alone.
const SYSTEM_AFTER: Duration = Duration::from_millis(600);
/// How long an authenticated answer waits for the platform resolver once it
/// wants that resolver's addresses: a re-resolution to add them to its own,
/// a mainland resolver's answer to be seconded by them. A platform resolver
/// that hangs, as one does behind a tunnel that is down, must not hold back
/// the answer that would bring the tunnel up.
const PLATFORM_WAIT: Duration = Duration::from_secs(1);
const _: () = assert!(
    HEDGE_DELAY.as_millis() < SYSTEM_AFTER.as_millis(),
    "an authenticated resolver must be hedged before the platform resolver may answer alone"
);

/// Where an authenticated resolver stands relative to the border filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    Global,
    Mainland,
}

/// An authenticated resolver as the cascade sees it.
#[derive(Clone, Debug)]
pub(crate) struct Authenticated {
    /// For logs and errors; never a URL path.
    pub(crate) label: Arc<str>,
    pub(crate) scope: Scope,
}

/// What a lookup asks of the network. Tests answer from memory.
pub(crate) trait Backend: Sync {
    /// The authenticated resolvers, in launch order.
    fn resolvers(&self) -> &[Authenticated];

    /// Both address families from resolver `index`.
    fn ask(
        &self,
        index: usize,
        name: &QueryName,
        deadline: Instant,
    ) -> impl Future<Output = Result<Resolution, ExchangeError>> + Send;

    /// The platform resolver's addresses for `host`.
    fn system(&self, host: &str) -> impl Future<Output = std::io::Result<Vec<IpAddr>>> + Send;

    /// Whether a plaintext query reaches the server it is addressed to. It
    /// does not while a TUN session on this machine answers such queries
    /// itself.
    fn can_witness(&self) -> bool;

    /// One plaintext A query of `shape` to every witness.
    fn witness(
        &self,
        name: &QueryName,
        shape: QueryShape,
    ) -> impl Future<Output = Vec<Sighting>> + Send;
}

/// What the plaintext path does to queries for one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// A witness answered, and none drew disagreeing responses. `seen` is
    /// what they answered with, stand-in addresses aside.
    Clean { seen: Vec<IpAddr> },
    /// No witness answered, or none can be reached.
    Unobserved,
    /// Responses disagreed. `held` is what the trailing ones said.
    Injected { held: Vec<IpAddr> },
}

/// Who vouches for an accepted answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Global,
    Mainland,
    System,
    /// Two independent observations, while forged answers are on the path.
    Corroborated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Accepted {
    pub(crate) addresses: Vec<IpAddr>,
    /// The record TTL, when the source reports one.
    pub(crate) ttl: Option<Duration>,
    pub(crate) source: Source,
}

/// Why a lookup produced no address.
#[derive(Debug, Snafu)]
pub(crate) enum Failure {
    #[snafu(display("no A or AAAA record"))]
    Missing,
    #[snafu(display(
        "forged DNS answers for this name are on the network path and no answer could be \
         confirmed; give the endpoint as an IP address, or set an endpoint DNS resolver this \
         network can reach ({failures})"
    ))]
    Forged { failures: Failures },
    #[snafu(display("no resolver answered: {failures}"))]
    Unanswered { failures: Failures },
}

impl Failure {
    pub(crate) fn kind(&self) -> std::io::ErrorKind {
        match self {
            Self::Missing => std::io::ErrorKind::NotFound,
            Self::Forged { .. } => std::io::ErrorKind::Other,
            Self::Unanswered { failures } if failures.all_timed_out() => {
                std::io::ErrorKind::TimedOut
            }
            Self::Unanswered { .. } => std::io::ErrorKind::Other,
        }
    }
}

impl From<Failure> for std::io::Error {
    fn from(failure: Failure) -> Self {
        Self::new(failure.kind(), failure)
    }
}

/// Resolves `name` under the `auto` policy. `refresh` says a connection to
/// the previous answer failed: benches and remembered verdicts are ignored,
/// and the platform resolver's addresses are added to the answer.
pub(crate) async fn resolve<B: Backend>(
    backend: &B,
    memory: &Memory,
    name: &QueryName,
    refresh: bool,
    deadline: Instant,
) -> Result<Accepted, Failure> {
    Cascade::new(backend, memory, name, refresh, deadline)
        .run()
        .await
}

/// A side job of one lookup.
enum Stage<T> {
    Idle,
    Running,
    Done(T),
}

type Attempt<'a> = BoxFuture<'a, (usize, Result<Resolution, ExchangeError>)>;

/// An answer over an authenticated channel whose content the border filter
/// could still have written, into the resolver's own cache.
struct Unconfirmed {
    resolver: usize,
    addresses: Vec<IpAddr>,
    ttl: Duration,
    since: Instant,
}

struct Cascade<'a, B> {
    backend: &'a B,
    memory: &'a Memory,
    name: &'a QueryName,
    refresh: bool,
    started: Instant,
    deadline: Instant,

    /// Resolvers still to launch, and benched ones an escalation recalls.
    queue: VecDeque<usize>,
    benched: Vec<usize>,
    escalated: bool,
    attempts: FuturesUnordered<Attempt<'a>>,
    in_flight: Vec<(usize, Instant)>,
    hedge_at: Instant,
    /// Resolvers whose attempt failed in a way that is theirs to answer for.
    blamed: Vec<usize>,

    system_job: Fuse<BoxFuture<'a, std::io::Result<Vec<IpAddr>>>>,
    survey_job: Fuse<BoxFuture<'a, Vec<Sighting>>>,
    evasion_job: Fuse<BoxFuture<'a, Vec<Sighting>>>,
    /// `None` once the platform resolver has nothing usable.
    system: Stage<Option<Vec<IpAddr>>>,
    verdict: Stage<Verdict>,
    /// Addresses the two-question query drew without contest.
    evasion: Stage<Vec<IpAddr>>,

    /// The answer to return, and when it was settled on.
    primary: Option<(Accepted, Instant)>,
    /// Mainland resolvers' answers that point outside the mainland.
    unconfirmed: Vec<Unconfirmed>,
    /// An authenticated resolver reported that the name has no address.
    missing: bool,
    /// A global one did: the public DNS has nothing for this name.
    publicly_absent: bool,
    failures: Vec<(Arc<str>, ExchangeError)>,
}

impl<'a, B: Backend> Cascade<'a, B> {
    fn new(
        backend: &'a B,
        memory: &'a Memory,
        name: &'a QueryName,
        refresh: bool,
        deadline: Instant,
    ) -> Self {
        let started = Instant::now();
        let (queue, benched) = memory.launch_order(backend.resolvers().len(), started, refresh);
        Self {
            backend,
            memory,
            name,
            refresh,
            started,
            deadline,
            queue,
            benched,
            escalated: false,
            attempts: FuturesUnordered::new(),
            in_flight: Vec::new(),
            hedge_at: started,
            blamed: Vec::new(),
            system_job: Fuse::terminated(),
            survey_job: Fuse::terminated(),
            evasion_job: Fuse::terminated(),
            system: Stage::Idle,
            verdict: Stage::Idle,
            evasion: Stage::Idle,
            primary: None,
            unconfirmed: Vec::new(),
            missing: false,
            publicly_absent: false,
            failures: Vec::new(),
        }
    }

    async fn run(mut self) -> Result<Accepted, Failure> {
        loop {
            let now = Instant::now();
            self.advance(now);
            if let Some(outcome) = self.settle(now) {
                return self.conclude(outcome, now);
            }
            let wake = self.next_wake(now);
            tokio::select! {
                // An authenticated answer that is ready is seen before
                // anything it would make unnecessary.
                biased;
                Some((index, result)) = self.attempts.next() => self.on_attempt(index, result),
                result = &mut self.system_job => self.on_system(result),
                sightings = &mut self.survey_job => self.on_survey(sightings),
                sightings = &mut self.evasion_job => self.on_evasion(sightings),
                () = tokio::time::sleep_until(wake) => {}
            }
        }
    }

    /// Applies what the last event changed and starts whatever the lookup
    /// now calls for.
    fn advance(&mut self, now: Instant) {
        if matches!(self.verdict, Stage::Idle) && self.awaits_verdict() {
            self.start_survey(now);
        }
        if self.primary.is_none()
            && let Some(answer) = self.judged_answer(now)
        {
            self.primary = Some((answer, now));
        }
        if self.primary.is_none() {
            if matches!(self.verdict, Stage::Done(Verdict::Injected { .. }))
                && matches!(self.evasion, Stage::Idle)
            {
                self.escalate();
            }
            self.launch_resolvers(now);
        }
        // An unconfirmed answer wants the platform resolver's as a second
        // opinion; otherwise that resolver waits for its turn.
        let system_wanted = self.refresh
            || (self.primary.is_none()
                && (self.system_may_stand_alone(now) || !self.unconfirmed.is_empty()));
        if matches!(self.system, Stage::Idle) && system_wanted {
            let (backend, name) = (self.backend, self.name);
            self.system_job = async move { backend.system(name.as_str()).await }
                .boxed()
                .fuse();
            self.system = Stage::Running;
        }
    }

    fn launch_resolvers(&mut self, now: Instant) {
        while let Some(&index) = self.queue.front() {
            let room = self.escalated
                || self.in_flight.is_empty()
                || (self.in_flight.len() < MAX_IN_FLIGHT && now >= self.hedge_at);
            if !room || now >= self.deadline {
                return;
            }
            self.queue.pop_front();
            let (backend, name, deadline) = (self.backend, self.name, self.deadline);
            self.attempts.push(
                async move {
                    let asked =
                        tokio::time::timeout_at(deadline, backend.ask(index, name, deadline));
                    (index, asked.await.unwrap_or(Err(ExchangeError::TimedOut)))
                }
                .boxed(),
            );
            self.in_flight.push((index, now));
            self.hedge_at = now + HEDGE_DELAY;
        }
    }

    /// Whether an answer on the table needs the path judged before use.
    fn awaits_verdict(&self) -> bool {
        let system_needs_it = match (&self.system, &self.primary) {
            (Stage::Done(Some(addresses)), None) => !unforgeable(addresses),
            (Stage::Done(Some(addresses)), Some((primary, _))) => addresses
                .iter()
                .any(|address| !primary.addresses.contains(address) && !beyond_forgery(*address)),
            (Stage::Idle | Stage::Running | Stage::Done(None), _) => false,
        };
        system_needs_it || (self.primary.is_none() && !self.unconfirmed.is_empty())
    }

    fn start_survey(&mut self, now: Instant) {
        if !self.refresh
            && let Some(verdict) = self.memory.verdict(self.name.as_str(), now)
        {
            self.verdict = Stage::Done(verdict);
        } else if !self.backend.can_witness() {
            self.verdict = Stage::Done(Verdict::Unobserved);
        } else {
            let (backend, name) = (self.backend, self.name);
            self.survey_job = backend.witness(name, QueryShape::Standard).boxed().fuse();
            self.verdict = Stage::Running;
        }
    }

    /// With forgeries on the path, every authenticated resolver is worth
    /// asking, benched or not, and the two-question query is worth sending.
    fn escalate(&mut self) {
        self.queue.extend(self.benched.drain(..));
        self.escalated = true;
        if self.backend.can_witness() {
            let (backend, name) = (self.backend, self.name);
            self.evasion_job = backend
                .witness(name, QueryShape::DualQuestion)
                .boxed()
                .fuse();
            self.evasion = Stage::Running;
        } else {
            self.evasion = Stage::Done(Vec::new());
        }
    }

    fn exhausted(&self) -> bool {
        self.queue.is_empty() && self.in_flight.is_empty()
    }

    fn system_may_stand_alone(&self, now: Instant) -> bool {
        self.missing || self.exhausted() || now >= self.started + SYSTEM_AFTER
    }

    fn on_attempt(&mut self, index: usize, result: Result<Resolution, ExchangeError>) {
        let now = Instant::now();
        self.in_flight.retain(|(launched, _)| *launched != index);
        let backend = self.backend;
        let resolver = backend
            .resolvers()
            .get(index)
            .expect("attempts are only started for resolvers this backend lists");
        match result {
            Ok(Resolution::Addresses { addresses, ttl }) => {
                self.memory.reward(index);
                let source = match resolver.scope {
                    Scope::Global => Source::Global,
                    Scope::Mainland if unforgeable(&addresses) => Source::Mainland,
                    Scope::Mainland => {
                        if !self.publicly_absent {
                            self.unconfirmed.push(Unconfirmed {
                                resolver: index,
                                addresses,
                                ttl,
                                since: now,
                            });
                        }
                        return;
                    }
                };
                if self.primary.is_none() {
                    let accepted = Accepted {
                        addresses,
                        ttl: Some(ttl),
                        source,
                    };
                    self.primary = Some((accepted, now));
                }
            }
            Ok(Resolution::Missing { .. }) => {
                self.memory.reward(index);
                self.missing = true;
                if resolver.scope == Scope::Global {
                    // The public DNS has no such name, so addresses a mainland
                    // resolver gives for it are not the public record.
                    self.publicly_absent = true;
                    self.unconfirmed.clear();
                }
            }
            Err(error) => {
                if error.blames_resolver() {
                    self.blamed.push(index);
                }
                self.failures.push((resolver.label.clone(), error));
                self.hedge_at = now;
            }
        }
    }

    fn on_system(&mut self, result: std::io::Result<Vec<IpAddr>>) {
        let failure = match result {
            Ok(mut addresses) => {
                addresses.retain(|address| is_routable_endpoint(*address));
                if !addresses.is_empty() {
                    self.system = Stage::Done(Some(addresses));
                    return;
                }
                ExchangeError::Unroutable
            }
            Err(source) => ExchangeError::System { source },
        };
        self.failures.push((Arc::from("system"), failure));
        self.system = Stage::Done(None);
    }

    fn on_survey(&mut self, sightings: Vec<Sighting>) {
        let now = Instant::now();
        let verdict = judge(sightings);
        self.memory.remember(self.name.as_str(), &verdict, now);
        if matches!(verdict, Verdict::Injected { .. }) && self.memory.due(Notice::Injected, now) {
            tracing::warn!(
                host = self.name.as_str(),
                "plaintext DNS responses for the endpoint disagree: forged answers are being \
                 injected on this network path, so only authenticated or corroborated answers are \
                 used"
            );
        }
        self.verdict = Stage::Done(verdict);
    }

    fn on_evasion(&mut self, sightings: Vec<Sighting>) {
        self.evasion = Stage::Done(uncontested(sightings));
    }

    /// The lookup's result, once nothing still running could improve it.
    fn settle(&mut self, now: Instant) -> Option<Result<Accepted, Failure>> {
        if let Some((primary, since)) = &self.primary {
            if !self.refresh || now >= (*since + PLATFORM_WAIT).min(self.deadline) {
                return Some(Ok(primary.clone()));
            }
            return match &self.system {
                Stage::Done(Some(addresses)) => self
                    .admitted_extras(primary, addresses)
                    .map(|extras| Ok(supplemented(primary, extras))),
                Stage::Done(None) => Some(Ok(primary.clone())),
                Stage::Idle | Stage::Running => None,
            };
        }
        if let Stage::Done(Some(addresses)) = &self.system
            && self.system_may_stand_alone(now)
            && (unforgeable(addresses)
                || matches!(
                    self.verdict,
                    Stage::Done(Verdict::Clean { .. } | Verdict::Unobserved)
                ))
        {
            return Some(Ok(Accepted {
                addresses: addresses.clone(),
                ttl: None,
                source: Source::System,
            }));
        }
        let system_has_nothing = matches!(self.system, Stage::Done(None));
        let idle = self.exhausted()
            && matches!(self.system, Stage::Done(_))
            && !matches!(self.verdict, Stage::Running)
            && !matches!(self.evasion, Stage::Running);
        if now >= self.deadline || idle || (self.publicly_absent && system_has_nothing) {
            return Some(Err(self.failure()));
        }
        None
    }

    /// The answer the verdict releases from those that had to wait for it.
    fn judged_answer(&self, now: Instant) -> Option<Accepted> {
        let platform = match &self.system {
            Stage::Done(Some(addresses)) => addresses.as_slice(),
            Stage::Idle | Stage::Running | Stage::Done(None) => &[],
        };
        let seen = match &self.verdict {
            Stage::Idle | Stage::Running => return None,
            Stage::Done(Verdict::Injected { held }) => return self.corroborated(held, platform),
            Stage::Done(Verdict::Clean { seen }) => seen.as_slice(),
            Stage::Done(Verdict::Unobserved) => &[],
        };
        // The path is not seen forging answers, but a mainland resolver's
        // cache is filled across the border filter wherever the client is.
        // Its answer is used when a source outside that cache gives one of
        // the same addresses, or when no such source has an address to give.
        let seconded = self
            .unconfirmed
            .iter()
            .find(|answer| shares(&answer.addresses, seen) || shares(&answer.addresses, platform));
        let alone = |answer: &&Unconfirmed| {
            let platform_is_silent = match &self.system {
                Stage::Done(None) => true,
                // A stand-in from a tunnel's own DNS says nothing of the name.
                Stage::Done(Some(addresses)) => addresses.iter().all(|a| is_placeholder(*a)),
                Stage::Idle | Stage::Running => {
                    now >= (answer.since + PLATFORM_WAIT).min(self.deadline)
                }
            };
            seen.is_empty() && platform_is_silent
        };
        seconded
            .or_else(|| self.unconfirmed.first().filter(alone))
            .map(|answer| Accepted {
                addresses: answer.addresses.clone(),
                ttl: Some(answer.ttl),
                source: Source::Mainland,
            })
    }

    /// With forged answers on the path, the addresses of the first candidate
    /// that the trailing response of a contested exchange carries too.
    fn corroborated(&self, held: &[IpAddr], platform: &[IpAddr]) -> Option<Accepted> {
        let evasion = match &self.evasion {
            Stage::Done(addresses) => addresses.as_slice(),
            Stage::Idle | Stage::Running => &[],
        };
        std::iter::once(evasion)
            .chain(
                self.unconfirmed
                    .iter()
                    .map(|answer| answer.addresses.as_slice()),
            )
            .chain(std::iter::once(platform))
            .map(|candidate| common(candidate, held))
            .find(|agreed| !agreed.is_empty())
            .map(|addresses| Accepted {
                addresses,
                ttl: None,
                source: Source::Corroborated,
            })
    }

    /// The platform resolver's addresses that may join `primary`, once that
    /// can be decided.
    fn admitted_extras(&self, primary: &Accepted, system: &[IpAddr]) -> Option<Vec<IpAddr>> {
        let extras = system
            .iter()
            .copied()
            .filter(|address| !primary.addresses.contains(address));
        let held: &[IpAddr] = match &self.verdict {
            Stage::Done(Verdict::Clean { .. } | Verdict::Unobserved) => {
                return Some(extras.collect());
            }
            Stage::Done(Verdict::Injected { held }) => held,
            Stage::Idle | Stage::Running if self.awaits_verdict() => return None,
            Stage::Idle | Stage::Running => &[],
        };
        Some(
            extras
                .filter(|address| beyond_forgery(*address) || held.contains(address))
                .collect(),
        )
    }

    fn failure(&mut self) -> Failure {
        let resolvers = self.backend.resolvers();
        let mut failures = std::mem::take(&mut self.failures);
        failures.extend(self.in_flight.iter().map(|(index, _)| {
            let label = resolvers
                .get(*index)
                .expect("in-flight indices were started from this backend")
                .label
                .clone();
            (label, ExchangeError::TimedOut)
        }));
        failures.extend(self.unconfirmed.iter().map(|answer| {
            let label = resolvers
                .get(answer.resolver)
                .expect("unconfirmed answers name a launched resolver")
                .label
                .clone();
            (label, ExchangeError::Unconfirmed)
        }));
        let failures = Failures(failures);
        if matches!(self.verdict, Stage::Done(Verdict::Injected { .. })) && !self.publicly_absent {
            Failure::Forged { failures }
        } else if self.missing {
            Failure::Missing
        } else {
            Failure::Unanswered { failures }
        }
    }

    fn next_wake(&self, now: Instant) -> Instant {
        let mut wake = self.deadline;
        if self.primary.is_none() && !self.queue.is_empty() && self.in_flight.len() < MAX_IN_FLIGHT
        {
            wake = wake.min(self.hedge_at);
        }
        let system_at = self.started + SYSTEM_AFTER;
        if system_at > now {
            wake = wake.min(system_at);
        }
        match (&self.primary, self.unconfirmed.first()) {
            (Some((_, since)), _) => wake = wake.min(*since + PLATFORM_WAIT),
            // Only while it lies ahead: once it has passed, whatever the
            // answer still waits for arrives as an event.
            (None, Some(answer)) if answer.since + PLATFORM_WAIT > now => {
                wake = wake.min(answer.since + PLATFORM_WAIT);
            }
            (None, Some(_) | None) => {}
        }
        wake
    }

    /// Records what the lookup showed about the resolvers, and reports it.
    fn conclude(
        &self,
        outcome: Result<Accepted, Failure>,
        now: Instant,
    ) -> Result<Accepted, Failure> {
        // A resolver is benched for failing, or for staying silent past its
        // hedge, only in a lookup that something else answered. When nothing
        // answers, the network is down, and that says nothing about them.
        if outcome.is_ok() || self.missing {
            let stalled = self
                .in_flight
                .iter()
                .filter(|(_, launched)| now.duration_since(*launched) >= HEDGE_DELAY)
                .map(|(index, _)| *index);
            for index in self.blamed.iter().copied().chain(stalled) {
                self.memory.penalize(index, now);
            }
        }
        let host = self.name.as_str();
        match &outcome {
            Ok(accepted) => match accepted.source {
                Source::Global | Source::Mainland => tracing::debug!(
                    host,
                    source = ?accepted.source,
                    addresses = ?accepted.addresses,
                    "endpoint resolved by an authenticated resolver"
                ),
                Source::Corroborated if self.memory.due(Notice::Corroborated, now) => {
                    tracing::warn!(
                        host,
                        addresses = ?accepted.addresses,
                        "forged DNS answers for the endpoint are on this network path; using \
                         the addresses two independent observations agree on"
                    );
                }
                Source::System if !self.missing && self.memory.due(Notice::SystemFallback, now) => {
                    tracing::warn!(
                        host,
                        "no authenticated resolver gave a usable answer for the endpoint; using \
                         the platform resolver's, which this network could have forged"
                    );
                }
                Source::Corroborated | Source::System => tracing::debug!(
                    host,
                    source = ?accepted.source,
                    addresses = ?accepted.addresses,
                    "endpoint resolved without an authenticated answer"
                ),
            },
            Err(failure) => tracing::debug!(host, %failure, "endpoint lookup failed"),
        }
        outcome
    }
}

/// Whether the border filter's injectors never answer with `address`. Their
/// forgeries are public addresses outside the mainland, so one inside it, or
/// one that only a private network routes, was not theirs.
fn beyond_forgery(address: IpAddr) -> bool {
    let site_local = match address.to_canonical() {
        // RFC 1918 and the RFC 6598 shared space.
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            address.is_private() || (first == 100 && (64..128).contains(&second))
        }
        // RFC 4193 unique local addresses.
        IpAddr::V6(address) => address.segments()[0] & 0xfe00 == 0xfc00,
    };
    site_local || is_placeholder(address) || is_china_ip(address)
}

/// Whether `address` lies in the RFC 2544 benchmarking range, 198.18.0.0/15,
/// which no network routes and fake-IP DNS hands out. A TUN on this machine
/// answers the platform resolver with one for whatever name it is asked, and
/// turns a connection to it back into a lookup of its own.
fn is_placeholder(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            first == 198 && (18..20).contains(&second)
        }
        IpAddr::V6(_) => false,
    }
}

fn unforgeable(addresses: &[IpAddr]) -> bool {
    addresses.iter().all(|address| beyond_forgery(*address))
}

/// The addresses of `candidate` that `held` carries too.
fn common(candidate: &[IpAddr], held: &[IpAddr]) -> Vec<IpAddr> {
    candidate
        .iter()
        .copied()
        .filter(|address| held.contains(address))
        .collect()
}

fn shares(answer: &[IpAddr], other: &[IpAddr]) -> bool {
    answer.iter().any(|address| other.contains(address))
}

fn supplemented(primary: &Accepted, extras: Vec<IpAddr>) -> Accepted {
    if extras.is_empty() {
        return primary.clone();
    }
    let mut addresses = primary.addresses.clone();
    addresses.extend(extras);
    Accepted {
        addresses,
        // The platform resolver reports no TTL for its part.
        ttl: None,
        source: primary.source,
    }
}

fn add_routable(into: &mut Vec<IpAddr>, addresses: Vec<IpAddr>) {
    for address in addresses {
        if is_routable_endpoint(address) && !into.contains(&address) {
            into.push(address);
        }
    }
}

/// Reads the standard query's sightings. One contested exchange is enough:
/// an honest path never answers one query two ways.
fn judge(sightings: Vec<Sighting>) -> Verdict {
    let mut held = Vec::new();
    let mut seen = Vec::new();
    let mut contested = false;
    let mut answered = false;
    for sighting in sightings {
        match sighting {
            Sighting::Silent => {}
            Sighting::Consistent(mut answer) => {
                answered = true;
                // A stand-in is what a tunnel on this machine answered in the
                // witness's place; it says nothing of the name.
                answer.retain(|address| !is_placeholder(*address));
                add_routable(&mut seen, answer);
            }
            Sighting::Contested { last } => {
                contested = true;
                add_routable(&mut held, last);
            }
        }
    }
    if contested {
        Verdict::Injected { held }
    } else if answered {
        Verdict::Clean { seen }
    } else {
        Verdict::Unobserved
    }
}

/// The addresses the two-question query drew, unless any exchange was
/// contested: then the injectors match this shape as well, and nothing it
/// returned is better than a standard query's first response.
fn uncontested(sightings: Vec<Sighting>) -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    for sighting in sightings {
        match sighting {
            Sighting::Silent => {}
            Sighting::Consistent(answer) => add_routable(&mut addresses, answer),
            Sighting::Contested { .. } => return Vec::new(),
        }
    }
    addresses
}

#[cfg(test)]
pub(crate) mod tests;
