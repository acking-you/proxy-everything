//! One listener-owned scheduler per profile. Tickets carry endpoint IDs,
//! never requests. Network futures live inside the driver and are dropped
//! together on shutdown, so cancellation cannot leave a detached probe.
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use proxy_timing_wheel::TimingWheel;
use tokio::time::{sleep, timeout};

use super::access::AccessError;
use super::runtime::{Endpoint, Measurement, Profile, Runtime, Source};
use super::{Outcome, ProbePolicy, SiteRules};

struct Driver<'a> {
    runtime: &'a Runtime,
    policy: ProbePolicy,
    wheel: TimingWheel<u64>,
    jobs: HashMap<u64, Arc<Endpoint>>,
    ready: VecDeque<u64>,
    expiry_ms: Option<u64>,
    manual_turn: bool,
}

struct Work {
    node: Arc<Endpoint>,
    measurement: Measurement,
}

impl Drop for Work {
    fn drop(&mut self) {
        self.node.status.lock().probing = false;
    }
}

impl Drop for Driver<'_> {
    fn drop(&mut self) {
        let mut control = self.runtime.control.lock();
        control.running = false;
        for node in control.manual.drain(..) {
            node.status.lock().pending = false;
        }
        for job in self.jobs.values() {
            let mut status = job.status.lock();
            status.due_ms = None;
            status.pending = false;
        }
    }
}

impl Driver<'_> {
    fn schedule(&mut self, id: u64, now: u64, initial: bool) {
        let Some(job) = self.jobs.get_mut(&id) else {
            return;
        };
        let delay = if initial {
            1
        } else if job.blocked(now) {
            self.policy.recheck_s
        } else {
            self.policy.interval_s
        };
        let jitter = rand::random_range(0..=self.policy.jitter_s);
        let tick = now.div_ceil(1000) + delay + jitter;
        self.wheel.schedule(id, tick);
        let mut status = job.status.lock();
        status.due_ms = Some(tick * 1000);
        status.expedite = false;
    }

    fn reconcile(&mut self, profile: &Profile, now: u64) {
        let updated = self.policy != profile.config.scheduler();
        self.policy = profile.config.scheduler();
        let mut active = HashSet::new();
        self.expiry_ms = None;
        if self.policy.enabled {
            for graph in profile.graphs.values() {
                if !graph.active(now, self.policy) {
                    continue;
                }
                if let Some(expiry) = graph.expiry(self.policy) {
                    self.expiry_ms = Some(self.expiry_ms.map_or(expiry, |t| t.min(expiry)));
                }
                for node in graph.nodes() {
                    if !active.insert(node.id) {
                        continue;
                    }
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        self.jobs.entry(node.id)
                    {
                        entry.insert(node.clone());
                        self.schedule(node.id, now, true);
                    } else if let Some(tick) = self.wheel.deadline(&node.id) {
                        let expedite = std::mem::take(&mut node.status.lock().expedite);
                        let latest =
                            now.div_ceil(1000) + self.policy.recheck_s + self.policy.jitter_s;
                        if updated || (expedite && tick > latest) {
                            self.schedule(node.id, now, false);
                        }
                    }
                }
            }
        }
        self.ready.retain(|id| {
            if active.contains(id) {
                return true;
            }
            if let Some(job) = self.jobs.get(id) {
                job.status.lock().pending = false;
            }
            false
        });
        self.jobs.retain(|id, job| {
            if active.contains(id) {
                return true;
            }
            self.wheel.cancel(id);
            job.status.lock().due_ms = None;
            false
        });
    }

    fn tick(&mut self, now: u64) {
        for id in self.wheel.advance(now / 1000) {
            let Some(job) = self.jobs.get(&id) else {
                continue;
            };
            let mut status = job.status.lock();
            if status.probing || status.pending {
                drop(status);
                self.schedule(id, now, false);
            } else {
                status.pending = true;
                status.due_ms = None;
                self.ready.push_back(id);
            }
        }
    }

    fn dispatch(&mut self, rules: &SiteRules) -> Option<Work> {
        let mut control = self.runtime.control.lock();
        let profile = rules.current.load();
        if profile.config.scheduler() != self.policy {
            return None;
        }
        let (node, source) =
            if !control.manual.is_empty() && (self.manual_turn || self.ready.is_empty()) {
                self.manual_turn = false;
                (control.manual.pop_front()?, Source::Manual)
            } else {
                self.manual_turn = true;
                let node = self.jobs.get(self.ready.front()?)?;
                // The profile may have changed between reconciliation and
                // this worker slot becoming available. Its notification will
                // prune stale tickets before any more periodic work starts.
                if profile
                    .endpoints
                    .get(&node.hop)
                    .is_none_or(|pin| pin.id != node.id)
                {
                    return None;
                }
                self.ready.pop_front();
                (node.clone(), Source::Scheduled)
            };
        let mut status = node.status.lock();
        status.pending = false;
        status.probing = true;
        drop(status);
        Some(Work {
            node,
            measurement: self.runtime.begin(source),
        })
    }

    fn complete(&mut self, rules: &SiteRules, work: Work, outcome: Option<Outcome>) {
        let node = &work.node;
        let periodic = matches!(work.measurement.source, Source::Scheduled);
        let profile = rules.current.load();
        if !profile
            .endpoints
            .get(&node.hop)
            .is_some_and(|pin| pin.id == node.id)
            && !self
                .runtime
                .control
                .lock()
                .extra
                .iter()
                .any(|pin| pin.id == node.id)
        {
            return;
        }
        if let Some(outcome) = outcome {
            self.runtime
                .report(node, None, work.measurement, outcome, self.policy);
        }
        if periodic && self.wheel.deadline(&node.id).is_none() {
            self.schedule(node.id, self.runtime.now(), false);
        }
    }
}

async fn probe(work: Work, rules: &SiteRules, policy: ProbePolicy) -> (Work, Option<Outcome>) {
    if let Some(result) = rules
        .access
        .probe_access(|| rules.current.load_full(), &work.node.hop, policy)
        .await
    {
        let outcome = match result {
            Ok(()) => Some(Outcome::Reachable),
            Err(AccessError::Deadline) => Some(Outcome::Timeout),
            // Local limits and policy edits cannot change shared reachability.
            Err(
                AccessError::Unavailable
                | AccessError::Stale
                | AccessError::Minimum
                | AccessError::Policy { .. },
            ) => None,
            Err(_) => Some(Outcome::ConnectionFailed),
        };
        return (work, outcome);
    }
    let runtime = &rules.runtime;
    let result = timeout(
        Duration::from_secs(3),
        work.node.verify(runtime, policy, true),
    )
    .await;
    let outcome = match result {
        Ok(Ok(())) => Outcome::Reachable,
        Ok(Err(error)) if error.timed_out() => Outcome::Timeout,
        Ok(Err(_)) => Outcome::ConnectionFailed,
        Err(_) => Outcome::Timeout,
    };
    (work, Some(outcome))
}

impl SiteRules {
    /// Poll alongside the accept loop. Concurrent listeners of the same
    /// profile hand over ownership when the previous listener shuts down.
    pub async fn drive(&self) {
        let runtime = &self.runtime;
        let _exclusive = runtime.driver.lock().await;
        let mut driver = Driver {
            runtime,
            policy: self.snapshot().scheduler(),
            wheel: TimingWheel::new(runtime.now() / 1000),
            jobs: HashMap::new(),
            ready: VecDeque::new(),
            expiry_ms: None,
            manual_turn: true,
        };
        let _access = self.access.start();
        let mut workers = FuturesUnordered::new();
        let mut adaptive = FuturesUnordered::new();
        {
            // A restarted listener may use a different session key. Do not
            // inherit positive verifications or negative cached deadlines.
            let mut control = runtime.control.lock();
            let sequence = runtime.begin(Source::Scheduled).sequence;
            control.extra.clear();
            for node in self.current.load().endpoints.values() {
                node.reset(sequence);
            }
            control.running = true;
        }
        let mut reconcile = true;
        let mut environment = super::environment::Environment::default();
        let mut ticking = false;
        loop {
            let now = runtime.now();
            if environment.changed(ticking) {
                workers.clear();
                adaptive.clear();
                driver.jobs.clear();
                driver.ready.clear();
                driver.wheel = TimingWheel::new(now / 1000);
                self.access
                    .reset_checks(self.snapshot().scheduler().max_concurrency);
                let control = runtime.control.lock();
                let sequence = runtime.begin(Source::Scheduled).sequence;
                for node in self.current.load().endpoints.values().chain(&control.extra) {
                    node.reset(sequence);
                }
                for node in &control.manual {
                    node.status.lock().pending = true;
                }
                reconcile = true;
                tracing::info!(
                    "discarded routing observations after a local network change or suspension"
                );
            }
            if reconcile || driver.expiry_ms.is_some_and(|t| t <= now) {
                driver.reconcile(&self.current.load(), now);
                reconcile = false;
            }
            driver.tick(now);
            while workers.len() + adaptive.len() < driver.policy.max_concurrency {
                let Some(work) = driver.dispatch(self) else {
                    break;
                };
                workers.push(probe(work, self, driver.policy));
            }
            let mut access_tick = false;
            while workers.len() + adaptive.len() < driver.policy.max_concurrency {
                let (work, tick) = self
                    .access
                    .access_job(self.current.load().as_ref(), driver.policy);
                access_tick = tick;
                let Some(work) = work else {
                    break;
                };
                adaptive.push(self.run_access_job(work, driver.policy));
            }
            ticking = access_tick || !driver.jobs.is_empty() || !adaptive.is_empty();
            tokio::select! {
                _ = runtime.changed.notified() => reconcile = true,
                _ = self.access.notified() => {},
                Some(()) = adaptive.next(), if !adaptive.is_empty() => {},
                Some((work, outcome)) = workers.next(), if !workers.is_empty() => driver.complete(self, work, outcome),
                _ = sleep(Duration::from_millis(1000 - now % 1000)), if ticking => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;
    use tokio::time::advance;

    use super::*;
    use crate::{Decision, Graph, Hop, ProbeMode, ProbeRequest, Reachability, UpstreamAddress};

    // Yield while waiting for loopback I/O. An idle paused Tokio runtime
    // would otherwise skip to the timeout before the OS wakes the socket.
    async fn until(mut ready: impl FnMut() -> bool) {
        let budget = std::time::Instant::now();
        while !ready() {
            assert!(budget.elapsed() < Duration::from_secs(5));
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn active_graphs_share_checks_recover_and_retire_on_idle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        std::fs::write(&path, br#"{"rules":[],"custom":{"unrelated":7}}"#).unwrap();
        let rules = Arc::new(SiteRules::open(path.clone()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hop = Hop {
            node_id: "shared".to_owned().try_into().unwrap(),
            endpoint: UpstreamAddress::parse(&listener.local_addr().unwrap().to_string()).unwrap(),
        };
        let mut graph = Graph {
            id: "day".to_owned().try_into().unwrap(),
            name: "Day".into(),
            chain: vec![hop],
            connect_timeout_ms: 500,
        };
        rules.set_graph(graph.clone(), true).unwrap();
        graph.id = "work".to_owned().try_into().unwrap();
        rules.set_graph(graph.clone(), false).unwrap();
        rules
            .update_scheduler(|p| {
                p.mode = ProbeMode::Carrier;
                p.idle_grace_s = 4;
                p.jitter_s = 0;
                p.recheck_s = 2;
            })
            .unwrap();
        let worker = tokio::spawn({
            let rules = rules.clone();
            async move { rules.drive().await }
        });
        tokio::task::yield_now().await;
        let site = "api.example.org:443".parse().unwrap();
        let idle = rules.preview(&site).unwrap();
        assert!(idle.chosen.is_some());
        advance(Duration::from_secs(60)).await;
        assert!(rules.events(1).is_empty());
        let Decision::Graph(held) = rules.decide("example.org", 443) else {
            panic!()
        };
        rules.set_default(Some(graph.id.clone())).unwrap();
        let Decision::Graph(second) = rules.decide("api.example.org", 443) else {
            panic!()
        };
        let old = held.candidates().next().unwrap();
        second.candidates().next().unwrap().finish(Outcome::Timeout);
        old.finish(Outcome::Reachable);
        assert!(
            rules.preview(&site).unwrap().exhausted,
            "a late completion must not undo a newer failure"
        );
        assert_eq!(held.id().as_str(), "day");
        drop(second);
        until(|| rules.status().nodes[0].next_in_ms.is_some()).await;
        assert_eq!(rules.status().nodes.len(), 1);
        assert!(rules.status().nodes[0].next_in_ms.is_some());
        advance(Duration::from_secs(5)).await;
        until(|| rules.status().nodes[0].state == Reachability::Reachable).await;
        let state = rules.status();
        assert_eq!(state.nodes[0].state, Reachability::Reachable);
        // Health is shared. An in-flight success counts for its own graph
        // even when a more recent failure has won the health race.
        assert_eq!(state.graphs[0].flows.len(), 1);
        assert_eq!(state.graphs[0].flows[0].active_connections, 1);
        assert_eq!(state.graphs[0].flows[0].routes_60s, 1);
        assert!(state.graphs[1].flows.is_empty());
        assert!(state.graphs[0].active);
        assert!(!state.graphs[1].active);
        assert!(rules.events(1)[0].recovered);
        assert_eq!(rules.preview(&site).unwrap().chosen, idle.chosen);
        assert_eq!(rules.request_probe(ProbeRequest::Active).unwrap().queued, 1);
        assert_eq!(
            rules
                .request_probe(ProbeRequest::Graph(graph.id))
                .unwrap()
                .coalesced,
            1
        );
        until(|| {
            rules
                .events(1)
                .first()
                .is_some_and(|e| matches!(e.source, Source::Manual))
        })
        .await;
        assert_eq!(
            rules.status().nodes[0].next_in_ms,
            state.nodes[0].next_in_ms
        );
        // A failed manual check marks the endpoint down without moving
        // the periodic ticket, even on a subsequent profile reconciliation.
        drop(listener);
        assert_eq!(rules.request_probe(ProbeRequest::Active).unwrap().queued, 1);
        until(|| rules.status().nodes[0].state == Reachability::Unreachable).await;
        rules.set_default(None).unwrap();
        tokio::task::yield_now().await;
        assert_eq!(
            rules.status().nodes[0].next_in_ms,
            state.nodes[0].next_in_ms
        );
        assert_eq!(held.candidates().count(), 0);
        // Once the old result expires, a foreground timeout *does* pull the check forward.
        advance(Duration::from_secs(8)).await;
        held.candidates().next().unwrap().finish(Outcome::Timeout);
        until(|| {
            rules.status().nodes[0]
                .next_in_ms
                .is_some_and(|ms| ms <= 3000)
        })
        .await;
        rules.set_default(Some(held.id().clone())).unwrap();
        rules.update_scheduler(|p| p.enabled = false).unwrap();
        until(|| rules.status().nodes[0].next_in_ms.is_none()).await;
        // Pausing checks leaves the live stream visible. Its selection
        // expires independently, and dropping it removes the last trace.
        advance(Duration::from_secs(60)).await;
        let activity = rules.activity();
        assert_eq!(activity[0].flows[0].active_connections, 1);
        assert_eq!(activity[0].flows[0].routes_60s, 0);
        drop(held);
        assert!(rules.activity()[0].flows.is_empty());
        advance(Duration::from_secs(90)).await;
        assert_eq!(rules.status().nodes[0].state, Reachability::Unknown);
        assert!(rules.preview(&site).unwrap().chosen.is_some());
        rules.update_scheduler(|p| p.enabled = true).unwrap();
        tokio::task::yield_now().await;
        assert!(
            rules.status().nodes[0].next_in_ms.is_none(),
            "idle graphs stay unscheduled after resume"
        );
        // Remove a pin before the single-threaded driver gets a chance to
        // dispatch it. Neither the old ticket nor a stale UI tap can dial it.
        let standby = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_pin = rules.status().nodes[0].hop.clone();
        rules
            .request_probe(ProbeRequest::Pinned(old_pin.clone()))
            .unwrap();
        let mut replacement = rules.snapshot().graphs()[0].clone();
        rules
            .delete_graph(&rules.snapshot().graphs()[1].id)
            .unwrap();
        replacement.chain[0].endpoint.port = standby.local_addr().unwrap().port();
        replacement.chain[0].node_id = "standby".to_owned().try_into().unwrap();
        rules.set_graph(replacement, false).unwrap();
        assert!(rules.runtime.control.lock().manual.is_empty());
        assert!(matches!(
            rules.request_probe(ProbeRequest::Pinned(old_pin)),
            Err(crate::ProbeError::UnknownNode)
        ));
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        assert!(!rules.status().running);
        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored["custom"]["unrelated"], 7);
        assert!(stored.get("status").is_none());
        assert_eq!(SiteRules::open(path).unwrap().snapshot(), rules.snapshot());
    }
}
