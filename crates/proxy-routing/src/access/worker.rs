//! Bounded background work owned by the existing graph scheduler.
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use proxy_path_quality::{Observation, Quality};
use tokio::time::{Instant, timeout};

use super::checks::SAMPLE_MS;
use super::dial::Reason;
use super::discovery::Check;
use super::{AccessError, Candidate, Class, Group, ObservationGuard, Plan, ProbeMode, Store};
use crate::{Hop, ProbePolicy, SiteRules};

pub(crate) struct Listener<'a>(&'a Store);

impl Drop for Listener<'_> {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::Release);
    }
}

pub(crate) struct Job {
    plan: Arc<Plan>,
    group: Arc<Group>,
    path: Arc<Candidate>,
    action: Action,
}

enum Action {
    Discover { manual: bool },
    Sample,
    Test,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.path.busy.store(false, Ordering::Release);
    }
}

impl Store {
    pub(crate) fn start(&self) -> Listener<'_> {
        self.plan.rcu(|old| Arc::new(old.cold(old.checks.limit)));
        self.running.store(true, Ordering::Release);
        Listener(self)
    }
}

impl Group {
    /// Compare a single same-tier alternative at a time. No sorting, sample
    /// aggregation or connection probing on packet delivery.
    pub(super) fn compare(&self, paths: &[Arc<Candidate>], now: u64, controlled: bool) {
        let span = if controlled { 60_000 } else { 15_000 };
        let mut choices = self.chosen.lock();
        for (&class, choice) in choices.iter_mut() {
            if now.saturating_sub(choice.compared) < span || (controlled && class != Class::Tcp) {
                continue;
            }
            choice.compared = now;
            let Some(primary) = paths.get(choice.index) else {
                continue;
            };
            let Some(wire) = primary.observed_wire(class, now) else {
                continue;
            };
            let stats = |p: &Candidate| {
                let channel = p.channel(class, wire);
                let quality = channel.gate.lock().recent_snapshot(now, span);
                if quality.quality != Quality::Healthy {
                    return None;
                }
                if controlled {
                    Some(channel.checks.lock().snapshot(now))
                } else {
                    Some(quality)
                }
            };
            let Some(base) = stats(primary) else {
                choice.challenger = None;
                continue;
            };
            let winner = paths.iter().enumerate().find(|(index, p)| {
                *index != choice.index
                    && p.tier == primary.tier
                    && p.available(now)
                    && p.observed_wire(class, now) == Some(wire)
                    && stats(p).is_some_and(|s| s.beats(base, if controlled { 4 } else { 5 }))
            });
            if let Some((i, _)) = winner {
                if choice
                    .challenger
                    .is_some_and(|(prev, at)| prev == i && now - at < 2 * span)
                    && now - choice.since >= 30_000
                {
                    choice.index = i;
                    choice.reason = Reason::FasterResponse;
                    choice.since = now;
                    choice.challenger = None;
                } else {
                    choice.challenger = Some((i, now));
                }
            } else {
                choice.challenger = None;
            }
        }
    }
}

impl Candidate {
    fn job(&self, now: u64, policy: ProbePolicy, controlled: bool) -> (Option<Action>, bool) {
        let mut info = self.info.lock();
        let active_flows = info.channels.values().any(|c| {
            c.shared.active.load(Ordering::Acquire) > 0
                || c.shared.gate.lock().awaiting_evidence(now)
        });
        let last = self.last_use.load(Ordering::Acquire);
        let active = policy.enabled
            && (active_flows || last != 0 && now.saturating_sub(last) < policy.idle_grace_s * 1000);
        if self.busy.load(Ordering::Acquire) || self.advertised_until.load(Ordering::Acquire) <= now
        {
            return (None, active);
        }
        let manual = self.manual.swap(false, Ordering::AcqRel);
        let recheck = policy.enabled && self.recheck.load(Ordering::Acquire);
        if !manual && !active && !recheck {
            return (None, false);
        }
        if !manual && info.unavailable_until > now {
            return (None, true);
        }
        let due = info.unavailable_until != 0
            || info
                .proof
                .as_ref()
                .is_none_or(|p| p.refresh <= now || p.mode != policy.mode);
        if manual && now < info.next_check {
            self.manual.store(true, Ordering::Release);
            return (None, true);
        }
        if (manual || due || recheck) && now >= info.next_check {
            self.recheck.store(false, Ordering::Release);
            info.next_check = now + 3000;
            return (Some(Action::Discover { manual }), true);
        }
        if !active {
            return (None, recheck);
        }
        if active_flows
            && now >= info.next_sample
            && info.link.is_some()
            && info.channels.values().any(|c| c.needs_sample(now))
            && info
                .proof
                .as_ref()
                .is_some_and(|p| p.downlink && p.expires > now)
            && policy.mode == ProbeMode::Native
        {
            info.next_sample = now + SAMPLE_MS;
            return (Some(Action::Sample), true);
        }
        if controlled
            && now >= info.next_test
            && info
                .proof
                .as_ref()
                .is_some_and(|p| p.wire(Class::Tcp).is_some())
        {
            info.next_test = now + 10_000;
            return (Some(Action::Test), true);
        }
        (None, true)
    }

    async fn sample(&self, store: &Store, plan: &Plan, group: &Group) {
        let (link, wire, revision) = {
            let info = self.info.lock();
            let (Some(link), Some(proof)) = (&info.link, &info.proof) else {
                return;
            };
            let Some(wire) = proof.control else {
                return;
            };
            (link.clone(), wire, proof.revision)
        };
        let authorized = || {
            self.authorize_probe(store, plan, Class::Control, wire)
                .is_ok()
        };
        let Some(report) = plan
            .checks
            .sample(&self.hop.node_id, &link, wire, authorized)
            .await
        else {
            return;
        };
        if !authorized() {
            return;
        }
        let mut info = self.info.lock();
        if info.link.as_ref().map(|c| c.id()) != Some(link.id())
            || info.proof.as_ref().and_then(|p| p.revision) != revision
        {
            return;
        }
        if Some(report.revision) != revision {
            info.invalidate();
            drop(info);
            group.announce(self, &[], 0, store.now());
            self.recheck.store(true, Ordering::Release);
            store.changed.notify_one();
            return;
        }
        let Some(sample) = report.sample.filter(|s| s.seq > info.last_sequence) else {
            return;
        };
        info.last_sequence = sample.seq;
        if sample.congested(report.started.elapsed().as_millis() as u64) {
            let now = store.now();
            for channel in info.channels.values().filter(|c| c.needs_sample(now)) {
                channel
                    .shared
                    .gate
                    .lock()
                    .congestion(now, rand::random_range(0..=3000));
            }
            store.seq.fetch_add(1, Ordering::Release);
            self.recheck.store(true, Ordering::Release);
            store.changed.notify_one();
            tracing::debug!(node=%self.hop.node_id, connection_id=link.id(), ?sample, "peer reported congested QUIC downlink");
        }
    }
}

impl Job {
    async fn test(&self, store: &Arc<Store>) {
        let Some(source) = &self.plan.source else {
            return;
        };
        let Ok(_permit) = self
            .plan
            .checks
            .enter(
                &self.path.hop.node_id,
                Instant::now() + Duration::from_millis(250),
            )
            .await
        else {
            return;
        };
        let now = store.now();
        let Some(wire) = self.path.observed_wire(Class::Tcp, now) else {
            return;
        };
        if !self.path.available(now)
            || self
                .path
                .authorize_probe(store, &self.plan, Class::Tcp, wire)
                .is_err()
        {
            return;
        }
        let channel = self.path.channel(Class::Tcp, wire);
        let trial = channel.gate.lock().quality(now) == Quality::HalfOpen;
        let Ok(Some(guard)) =
            ObservationGuard::reserve(store, &self.path, Class::Tcp, wire, None, true)
        else {
            return;
        };
        let ok = timeout(
            Duration::from_secs(3),
            source.validate(&self.path, wire, store, &self.plan),
        )
        .await
        .unwrap_or(false);
        if self
            .path
            .authorize_probe(store, &self.plan, Class::Tcp, wire)
            .is_err()
        {
            return;
        }
        let elapsed_ms = store.now().saturating_sub(now);
        let mut checks = channel.checks.lock();
        let now = store.now();
        let event = if ok {
            Observation::Success { elapsed_ms }
        } else {
            Observation::Timeout {
                target: 0,
                connection_close: None,
            }
        };
        if let Some(ticket) = checks.reserve(now) {
            checks.finish(ticket, now, event, 0);
        }
        drop(checks);
        if ok {
            guard.finish(Observation::Verified);
            if trial {
                self.path.info.lock().next_test = now + 2000;
            }
        } else if trial {
            guard.finish(event);
        } else {
            channel.gate.lock().corroborate(now, 0);
            self.path.recheck.store(true, Ordering::Release);
            store.changed.notify_one();
        }
    }

    pub(crate) async fn run(self, rules: &SiteRules, policy: ProbePolicy) {
        let store = &rules.access;
        let profile = rules.snapshot();
        let current = profile.scheduler();
        if !store.valid(&self.plan)
            || !self.group.bound(&profile)
            || (self.group.id.is_some() && profile.graphs_paused())
            || current.mode != policy.mode
            || (!current.enabled && !matches!(self.action, Action::Discover { manual: true }))
        {
            return;
        }
        match self.action {
            Action::Discover { .. } => {
                if let Err(error) = self
                    .path
                    .verify(
                        store,
                        &self.plan,
                        &self.group,
                        Check::new(policy.mode, true),
                    )
                    .await
                {
                    self.path.failed(&error, store.now());
                }
            }
            Action::Sample => {
                let _ = timeout(
                    Duration::from_secs(3),
                    self.path.sample(store, &self.plan, &self.group),
                )
                .await;
            }
            Action::Test => self.test(store).await,
        }
    }
}

impl SiteRules {
    /// Returns the next bounded job and whether an active path still needs a tick.
    pub(crate) fn access_job(&self, policy: ProbePolicy) -> (Option<Job>, bool) {
        let plan = self.access.current();
        let now = self.access.now();
        let mut tick = false;
        let profile = self.snapshot();
        for group in plan.groups() {
            if !group.bound(&profile) || (group.id.is_some() && profile.graphs_paused()) {
                continue;
            }
            let paths = group.candidates.read();
            if group.failover {
                group.compare(&paths, now, plan.source.is_some());
            }
            let (current, since) = group
                .chosen
                .lock()
                .get(&Class::Tcp)
                .map_or((0, now), |c| (c.index, c.since));
            // Compare a pair for both full windows before rotating challengers.
            let alternatives = paths.iter().enumerate().filter(|(i, p)| {
                *i != current && p.tier == paths[current].tier && p.available(now)
            });
            let count = alternatives.clone().count();
            let other = if count > 0 {
                let offset = (now.saturating_sub(since) / 120_000) as usize % count;
                alternatives.map(|(i, _)| i).nth(offset)
            } else {
                None
            };
            for (index, path) in paths.iter().enumerate() {
                let controlled = plan.source.is_some()
                    && (index == current
                        || Some(index) == other
                        || path.observed_wire(Class::Tcp, now).is_some_and(|wire| {
                            path.channel(Class::Tcp, wire).gate.lock().quality(now)
                                == Quality::HalfOpen
                        }));
                let (action, active) = path.job(now, policy, controlled);
                tick |= active;
                if let Some(action) = action {
                    path.busy.store(true, Ordering::Release);
                    return (
                        Some(Job {
                            plan: plan.clone(),
                            group: group.clone(),
                            path: path.clone(),
                            action,
                        }),
                        true,
                    );
                }
            }
        }
        (None, tick)
    }

    pub(crate) async fn probe_access(
        &self,
        hop: &Hop,
        policy: ProbePolicy,
    ) -> Option<Result<(), AccessError>> {
        let plan = self.access.current();
        let profile = self.snapshot();
        if profile.scheduler().mode != policy.mode {
            return Some(Err(AccessError::Stale));
        }
        // The scheduler shares reachability across exact graph pins. Pick a
        // current binding deterministically, never a retired chain or index.
        for settings in &plan.policy.graphs {
            let group = plan.graphs.get(&settings.id)?;
            if !group.bound(&profile) {
                continue;
            }
            let found = group
                .candidates
                .read()
                .iter()
                .find(|c| &c.hop == hop)
                .cloned();
            if let Some(path) = found {
                let result = path
                    .verify(&self.access, &plan, group, Check::new(policy.mode, true))
                    .await;
                if !self.access.valid(&plan) || !group.bound(&self.snapshot()) {
                    return Some(Err(AccessError::Stale));
                }
                if let Err(error) = &result {
                    path.failed(error, self.access.now());
                }
                return Some(result.map(|_| ()));
            }
        }
        None
    }
}
