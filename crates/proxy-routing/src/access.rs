//! Routing adapters for the access coordinator. Routing owns graph leases,
//! reachability and flow accounting. Access owns capability and quality state.
use std::time::Duration;

pub use proxy_access::{
    AccessError, Apply, CandidateStatus, Class, ForwardingCheck, GraphPolicy, Mode,
    ObservationGuard, Policy, PolicyError, Reason, Selected, Selection, Status, TestSource,
    UpstreamPolicy, UpstreamSession,
};
use proxy_access::{GraphRoute, Job, OpenError, Routes};
pub(crate) use proxy_access::{Passive, Store};
use proxy_core::control::ControlClient;
use proxy_core::secure_transport::{ConfiguredWire, ProxyStream, WireProtocol};
use proxy_core::upstream::UpstreamAddress;

use super::runtime::{Endpoint, LiveGraph, Profile};
use super::{
    Attempt, GraphId, GraphSession, Hop, NodeId, Outcome, ProbePolicy, Reachability, RuleSet,
    RulesError, SiteRules,
};

impl Routes for RuleSet {
    fn pins(&self, id: &GraphId) -> Option<impl Iterator<Item = &Hop>> {
        self.graphs()
            .iter()
            .find(|g| &g.id == id)
            .map(|g| g.chain.iter())
    }

    fn graphs_paused(&self) -> bool {
        self.graphs_paused()
    }

    fn scheduler(&self) -> ProbePolicy {
        self.scheduler()
    }
}

impl From<OpenError> for RulesError {
    fn from(value: OpenError) -> Self {
        match value {
            OpenError::Read { path, source } => Self::Read { path, source },
            OpenError::Decode { path, source } => Self::Decode { path, source },
            OpenError::TooLarge { path } => Self::TooLarge { path },
        }
    }
}

impl Routes for Profile {
    fn pins(&self, id: &GraphId) -> Option<impl Iterator<Item = &Hop>> {
        self.graphs
            .get(id)
            .map(|graph| graph.nodes().map(|node| &node.hop))
    }

    fn graphs_paused(&self) -> bool {
        self.config.graphs_paused()
    }

    fn scheduler(&self) -> ProbePolicy {
        self.config.scheduler()
    }
}

impl GraphRoute for GraphSession {
    fn id(&self) -> &GraphId {
        self.id()
    }

    fn pins(&self) -> impl Iterator<Item = &Hop> {
        self.pins()
    }

    fn timeout(&self) -> Duration {
        self.timeout()
    }

    fn begin(
        &self,
        index: usize,
    ) -> Option<impl FnOnce(Outcome, Option<WireProtocol>) + Send + '_> {
        let attempt = self.attempt(index)?;
        Some(move |outcome, wire| attempt.finish_with_wire(outcome, wire))
    }
}

impl SiteRules {
    /// A fixed ordinary connection has no graph lease or adaptive candidate.
    pub fn fixed_session(
        &self,
        host: &str,
        port: u16,
        wire: WireProtocol,
    ) -> Option<UpstreamSession> {
        self.access.fixed_session(host, port, wire)
    }

    pub fn access_policy(&self) -> (u64, Policy) {
        self.access.access_policy()
    }

    /// Bind the policy to one graph snapshot under the same edit lock as graph changes.
    pub fn apply_access(&self, update: Apply) -> Result<u64, PolicyError> {
        let _edit = self.edits.lock();
        let generation = self
            .access
            .apply_access(self.current.load().as_ref(), update)?;
        self.runtime.changed.notify_one();
        Ok(generation)
    }

    /// Pure projection. Reading status does not start probes or extend activity.
    pub fn access_status(&self) -> Status {
        let profile = self.current.load();
        let now = self.runtime.now();
        let mut status = self.access.access_status(profile.as_ref(), |hop| {
            profile.endpoints.get(hop).is_some_and(|e| !e.blocked(now))
        });
        for graph in profile
            .graphs
            .values()
            .filter(|g| !status.policy.graphs.iter().any(|p| p.id == g.id))
        {
            append_passive(
                &mut status.selections,
                graph,
                &self.access,
                status.generation,
                now,
            );
        }
        status.selections.sort_by(|a, b| {
            a.graph_id
                .as_ref()
                .map(GraphId::as_str)
                .cmp(&b.graph_id.as_ref().map(GraphId::as_str))
        });
        status
    }

    pub fn refresh_access(&self, node_id: &NodeId) -> Result<usize, PolicyError> {
        self.access
            .refresh_access(self.current.load().as_ref(), node_id)
    }

    /// At startup, negotiate the configured socket when there is no saved
    /// ordinary upstream. The transient choice never edits the access policy.
    pub fn set_default_negotiation(&self, enabled: bool) {
        let _edit = self.edits.lock();
        self.access.set_default_negotiation(enabled);
    }

    pub fn has_access_upstream(&self) -> bool {
        self.access.has_access_upstream()
    }

    /// None means the original fixed policy applies. An automatic policy
    /// always returns its own result, including exhaustion.
    pub async fn access_upstream(
        &self,
        endpoint: &UpstreamAddress,
        host: &str,
        port: u16,
        class: Class,
    ) -> Option<Result<Selected, AccessError>> {
        self.access
            .access_upstream(
                self.snapshot().scheduler().mode,
                endpoint,
                host,
                port,
                class,
            )
            .await
    }

    pub async fn access_graph(
        &self,
        graph: &GraphSession,
        host: &str,
        port: u16,
    ) -> Option<Result<Selected, AccessError>> {
        self.access
            .access_graph(self.snapshot().scheduler().mode, graph, host, port)
            .await
    }

    /// Only a successful fixed graph handshake may start a passive observation.
    pub fn observe_fixed(
        &self,
        attempt: &Attempt<'_>,
        host: &str,
        port: u16,
        stream: &ProxyStream,
    ) -> Option<ObservationGuard> {
        let node = attempt.endpoint();
        node.passive
            .observe_fixed(&self.access, &node.hop, host, port, stream)
    }

    pub async fn management_client(
        &self,
        endpoint: &UpstreamAddress,
        key: &str,
    ) -> Option<Result<ControlClient, AccessError>> {
        self.access
            .management_client(self.snapshot().scheduler().mode, endpoint, key)
            .await
    }

    pub(crate) async fn run_access_job(&self, job: Job, policy: ProbePolicy) {
        job.run(&self.access, self.current.load_full().as_ref(), policy)
            .await
    }
}

fn append_passive(
    selections: &mut Vec<Selection>,
    graph: &LiveGraph,
    store: &Store,
    generation: u64,
    route_now: u64,
) {
    let Ok(wire) = WireProtocol::configured() else {
        return;
    };
    for class in [Class::Tcp, Class::Dns] {
        let history = |node: &Endpoint| node.passive.snapshot(store, generation, class, wire);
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
                    v3_supported: None,
                    forwarding_check: None,
                    service_unavailable: false,
                    legacy_locked: false,
                    active: None,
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
                    quality: quality
                        .unwrap_or_else(|| proxy_path_quality::Gate::default().snapshot(0)),
                }
            })
            .collect();
        selections.push(Selection {
            graph_id: Some(graph.id.clone()),
            service: class,
            bound: true,
            selected,
            reason: match selected {
                Some(0) => Reason::SavedOrder,
                Some(_) => Reason::AlternativeUnavailable,
                None => Reason::NoCandidate,
            },
            candidates,
        });
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proxy_path_quality::Quality;
    use serde_json::json;
    use tokio::time::advance;

    use super::*;
    use crate::{Graph, GraphEdit};

    fn graph() -> Graph {
        serde_json::from_value(json!({
            "id":"daily","name":"Daily","connect_timeout_ms": 2000,
            "chain":[{"node_id":"dual","host":"edge.example","port":1081,"transport":"quic"},
                {"node_id":"dual","host":"edge.example","port":1081}]
        }))
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn passive_graph_history_does_not_reorder_authorize_or_probe() {
        let dir = tempfile::tempdir().unwrap();
        let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
        let graph = graph();
        rules.set_graph(graph.clone(), true).unwrap();
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(socket.local_addr().unwrap())
            .await
            .unwrap()
            .into();
        for host in ["one.example", "two.example", "one.example"] {
            let crate::Decision::Graph(session) = rules.decide(host, 443) else {
                panic!("graph")
            };
            assert!(rules.access_graph(&session, host, 443).await.is_none());
            let attempt = session.candidates().next().unwrap();
            let ticket = rules.observe_fixed(&attempt, host, 443, &stream).unwrap();
            attempt.finish(crate::Outcome::Reachable);
            ticket.timeout(false);
            advance(Duration::from_secs(1)).await;
        }
        let view = rules.access_status();
        assert_eq!(rules.activity()[0].connections, 0);
        assert_eq!(rules.activity()[0].flows.len(), 1);
        assert!(view.policy.graphs.is_empty());
        assert_eq!(view.selections.len(), 1);
        let selection = &view.selections[0];
        assert_eq!(selection.selected, Some(0));
        assert_eq!(selection.candidates[0].quality.quality, Quality::Isolated);
        assert_eq!(selection.candidates[0].reachable, Some(true));
        assert_eq!(selection.candidates[0].control_wire, None);
        assert!(
            rules
                .access
                .access_job(rules.current.load().as_ref(), rules.snapshot().scheduler())
                .0
                .is_none()
        );
        assert_eq!(
            rules
                .preview(&"one.example:443".parse().unwrap())
                .unwrap()
                .chosen,
            Some(graph.chain[0].clone())
        );
    }

    #[tokio::test]
    async fn changed_binding_exhausts_without_opening_or_accounting_a_stream() {
        let dir = tempfile::tempdir().unwrap();
        let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
        let mut graph = graph();
        rules.set_graph(graph.clone(), true).unwrap();
        rules
            .apply_access(
                serde_json::from_value(json!({
                    "expected_generation":0, "policy":{"version":1,
                    "graphs":[{"id":graph.id,"quality_failover":true,"tiers":[[0,1]]}]}
                }))
                .unwrap(),
            )
            .unwrap();
        graph.chain.swap(0, 1);
        rules.set_graph(graph, true).unwrap();
        let crate::Decision::Graph(session) = rules.decide("host.example", 443) else {
            panic!("graph")
        };
        assert!(matches!(
            rules.access_graph(&session, "host.example", 443).await,
            Some(Err(AccessError::Stale))
        ));
        drop(session);
        assert!(
            rules
                .preview(&"host.example:443".parse().unwrap())
                .unwrap()
                .exhausted
        );
        assert!(rules.activity()[0].flows.is_empty());
        assert_eq!(rules.activity()[0].connections, 0);
    }

    #[tokio::test]
    async fn reviewed_graph_edits_commit_together_and_recover_at_the_rules_file_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rules.json");
        let access = file.with_extension("access.json");
        let rules = SiteRules::open(file.clone()).unwrap();
        let old = graph();
        let policy = |tiers| {
            serde_json::from_value::<GraphPolicy>(json!({
                "id":old.id, "wire":"auto", "min_wire":"legacy", "quality_failover":true,
                "legacy_baseline":[0,1], "tiers":tiers
            }))
            .unwrap()
        };
        let first = GraphEdit {
            expected_generation: 0,
            previous: None,
            policy: Some(policy(json!([[0, 1]]))),
            make_default: true,
            resume: false,
        };
        rules.save_graph(old.clone(), first).unwrap();
        let mut next = old.clone();
        next.chain.reverse();
        let edit = || GraphEdit {
            expected_generation: 1,
            previous: Some(old.clone()),
            policy: Some(policy(json!([]))),
            make_default: false,
            resume: false,
        };
        let before = std::fs::read(&file).unwrap();
        // Simulate a process stopping on either side of the atomic rules rename.
        let mut draft = (*rules.snapshot()).clone();
        draft.set_graph(next.clone(), false);
        let staged = rules
            .access
            .prepare_graph(&draft, &old.id, 1, edit().policy)
            .unwrap()
            .unwrap();
        draft
            .extra
            .insert(crate::GRAPH_COMMIT.into(), staged.token().into());
        drop(staged);
        let reloaded = SiteRules::open(file.clone()).unwrap();
        assert_eq!(reloaded.access_status().generation, 1);
        assert!(reloaded.access_status().selections[0].bound);
        assert_eq!(reloaded.snapshot().graphs(), std::slice::from_ref(&old));
        crate::write(&file, &draft).unwrap();
        let reloaded = SiteRules::open(file.clone()).unwrap();
        let status = reloaded.access_status();
        assert!(status.selections[0].bound);
        assert_eq!(status.generation, 2);
        assert!(status.policy.graphs[0].tiers.is_empty());
        assert_eq!(status.selections[0].candidates[0].hop, next.chain[0]);
        // A failed rules write leaves the live view and the durable pins intact.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(matches!(
            rules.save_graph(next.clone(), edit()),
            Err(RulesError::Write { .. })
        ));
        assert_eq!(rules.access_status().generation, 1);
        std::fs::remove_dir(&file).unwrap();
        std::fs::write(&file, &before).unwrap();
        assert!(
            SiteRules::open(file.clone())
                .unwrap()
                .access_status()
                .selections[0]
                .bound
        );
        let invalid = GraphEdit {
            policy: Some(policy(json!([[1], [0]]))),
            ..edit()
        };
        assert!(
            rules
                .save_graph(
                    next.clone(),
                    GraphEdit {
                        policy: None,
                        ..edit()
                    }
                )
                .is_err()
        );
        assert!(rules.save_graph(next.clone(), invalid).is_err());
        assert_eq!(before, std::fs::read(&file).unwrap());
        let crate::Decision::Graph(held) = rules.decide("example.org", 443) else {
            panic!("graph")
        };
        held.candidates()
            .next()
            .unwrap()
            .connected(WireProtocol::Legacy);
        rules.save_graph(next.clone(), edit()).unwrap();
        assert_eq!(rules.activity()[0].flows[0].active_legacy, 1);
        assert_eq!(rules.activity()[0].flows[0].hop, old.chain[0]);
        assert!(rules.save_graph(next.clone(), edit()).is_err());
        assert!(rules.delete_reviewed_graph(next.clone(), 2).is_err());
        assert!(rules.access_status().selections[0].bound);
        rules.set_default(None).unwrap();
        rules.delete_reviewed_graph(next, 2).unwrap();
        assert!(rules.access_policy().1.graphs.is_empty());
        assert!(rules.snapshot().graphs().is_empty());
        assert!(
            !std::fs::read_to_string(access)
                .unwrap()
                .contains("pending_graph")
        );
        assert!(
            SiteRules::open(file)
                .unwrap()
                .access_status()
                .selections
                .is_empty()
        );
    }
}
