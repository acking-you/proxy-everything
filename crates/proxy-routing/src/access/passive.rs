//! Existing ordered graphs keep their original checks, headers and ordering.
//! Attach quality history lazily to the exact live pin. No discovery request
//! or synthetic reachability proof is needed to observe a fixed session.
use std::sync::Arc;

use parking_lot::Mutex;
use proxy_core::config::runtime::access_epoch;
use proxy_core::secure_transport::{ProxyStream, WireProtocol};

use super::{Candidate, CandidateStatus, Class, ObservationGuard, Plan, Selection, Strategy, dial};
use crate::SiteRules;
use crate::runtime::{Attempt, Endpoint, LiveGraph, Reachability};

struct History {
    epoch: u64,
    generation: u64,
    path: Arc<Candidate>,
}

impl History {
    fn valid(&self, plan: &Plan) -> bool {
        self.epoch == access_epoch() && self.generation == plan.generation
    }
}

#[derive(Default)]
pub(crate) struct Passive(Mutex<Option<History>>);

impl std::fmt::Debug for Passive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passive").finish_non_exhaustive()
    }
}

impl Passive {
    pub(crate) fn clear(&self) {
        self.0.lock().take();
    }

    fn path(&self, node: &Endpoint, plan: &Plan) -> Arc<Candidate> {
        let mut history = self.0.lock();
        if let Some(old) = &*history
            && old.valid(plan)
        {
            return old.path.clone();
        }
        let path = Arc::new(Candidate::new(
            node.hop.clone(),
            Strategy {
                choice: None,
                minimum: None,
                baseline: false,
            },
            0,
        ));
        *history = Some(History {
            epoch: access_epoch(),
            generation: plan.generation,
            path: path.clone(),
        });
        path
    }
}

impl SiteRules {
    /// Record an original graph's successful selection without influencing
    /// routing. Call only after the original native handshake has succeeded.
    pub fn observe_fixed(
        &self,
        attempt: &Attempt<'_>,
        host: &str,
        port: u16,
        stream: &ProxyStream,
    ) -> Option<ObservationGuard> {
        let node = attempt.endpoint();
        let plan = self.access.plan.load();
        let path = node.passive.path(node, &plan);
        let class = if port == 53 { Class::Dns } else { Class::Tcp };
        let wire = if stream.is_secure() {
            WireProtocol::V3
        } else {
            WireProtocol::Legacy
        };
        let target = self.access.target(host, port);
        let mut guard =
            ObservationGuard::reserve(&self.access, &path, class, wire, Some(target), false)
                .ok()??;
        guard.bind(stream.quic_connection());
        Some(guard)
    }
}

pub(super) fn append(
    selections: &mut Vec<Selection>,
    graph: &LiveGraph,
    plan: &Plan,
    now: u64,
    route_now: u64,
) {
    let Ok(wire) = WireProtocol::configured() else {
        return;
    };
    for class in [Class::Tcp, Class::Dns] {
        let history = |node: &Endpoint| {
            let slot = node.passive.0.lock();
            let history = slot.as_ref().filter(|h| h.valid(plan))?;
            let info = history.path.info.lock();
            let channel = info.channels.get(&(class, wire))?;
            Some(channel.shared.gate.lock().snapshot(now))
        };
        if !graph.nodes().any(|node| history(node).is_some()) {
            continue;
        }
        let selected = graph.nodes().position(|node| !node.blocked(route_now));
        let candidates = graph
            .nodes()
            .enumerate()
            .map(|(tier, node)| {
                let health = node.health(route_now);
                let quality = history(node);
                CandidateStatus {
                    hop: health.hop,
                    tier,
                    wire: quality.is_some().then_some(wire),
                    control_wire: None,
                    reachable: match health.state {
                        Reachability::Reachable => Some(true),
                        Reachability::Unreachable => Some(false),
                        Reachability::Unknown => None,
                    },
                    identity_failure: false,
                    advertised: false,
                    downlink: false,
                    checked_ago_ms: health.checked_ago_ms,
                    expires_in_ms: health.expires_in_ms,
                    quality: quality.unwrap_or_else(|| super::Gate::default().snapshot(now)),
                }
            })
            .collect();
        selections.push(Selection {
            graph_id: Some(graph.id.clone()),
            service: class,
            bound: true,
            selected,
            reason: match selected {
                Some(0) => dial::Reason::SavedOrder,
                Some(_) => dial::Reason::AlternativeUnavailable,
                None => dial::Reason::NoCandidate,
            },
            candidates,
        });
    }
}
