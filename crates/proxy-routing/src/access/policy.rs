//! Versioned local policy. Graph indices are resolved once and the original
//! chain travels with the policy so an edit can never give indices new meaning.
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use proxy_core::secure_transport::WireProtocol;
use proxy_core::upstream::UpstreamAddress;
use serde::{Deserialize, Serialize};
use snafu::Snafu;

use super::{Class, Plan, Store};
use crate::{
    GraphId, Hop, MAX_GRAPHS, MAX_HOPS, NodeId, RuleSet, RulesError, SiteRules, WireChoice,
    valid_baseline, valid_tiers,
};

const FILE_LIMIT: usize = 2 * 1024 * 1024;
const FLOOR_LIMIT: usize = 4096;

#[derive(Debug, Snafu)]
pub enum PolicyError {
    #[snafu(display("Invalid access policy: {reason}"))]
    Invalid { reason: &'static str },
    #[snafu(display("The access policy has changed. Reload it before saving."))]
    Conflict,
    #[snafu(display("The saved wire minimum prohibits this version"))]
    Minimum,
    #[snafu(display("Failed to persist access policy"))]
    Storage { source: std::io::Error },
    #[snafu(display("Failed to complete the access update"))]
    Worker { source: tokio::task::JoinError },
    #[snafu(display("No active listener for this endpoint"))]
    Offline,
    #[snafu(display("Unknown or inactive access node"))]
    UnknownNode,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Fixed,
    Auto,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPolicy {
    pub mode: Mode,
    pub node_id: NodeId,
    pub endpoints: Vec<UpstreamAddress>,
    #[serde(default)]
    pub allow_advertised_ports: bool,
    /// Explicit operator assertion for v3/TCP discovery. The built-in key
    /// can never grant the right to add a new port.
    #[serde(default)]
    pub dedicated_key: bool,
    pub wire: WireChoice,
    pub min_wire: WireProtocol,
    #[serde(default)]
    pub legacy_baseline: Vec<usize>,
    pub setup_budget_ms: u64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphPolicy {
    pub id: GraphId,
    #[serde(default)]
    pub quality_failover: bool,
    #[serde(default)]
    pub tiers: Vec<Vec<usize>>,
    #[serde(default)]
    pub wire: Option<WireChoice>,
    #[serde(default)]
    pub min_wire: Option<WireProtocol>,
    #[serde(default)]
    pub legacy_baseline: Vec<usize>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSource {
    pub url: String,
    pub sha256: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub version: u16,
    #[serde(default)]
    pub upstream: Option<UpstreamPolicy>,
    #[serde(default)]
    pub graphs: Vec<GraphPolicy>,
    #[serde(default)]
    pub test_source: Option<TestSource>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            upstream: None,
            graphs: Vec::new(),
            test_source: None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Apply {
    pub expected_generation: u64,
    pub policy: Policy,
    /// Optional optimistic check of exact chains, in policy order. Required
    /// when rebinding an index to a changed graph.
    #[serde(default)]
    pub expected_chains: Option<Vec<Vec<Hop>>>,
    /// Downgrades require an explicit re-registration of a specific node.
    #[serde(default)]
    pub reset_minimum: Vec<NodeId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Deserialize, Serialize)]
pub(super) struct Floor {
    pub(super) node_id: NodeId,
    host: String,
    class: Class,
}

impl Floor {
    pub fn new(hop: &Hop, class: Class) -> Self {
        Self {
            node_id: hop.node_id.clone(),
            host: normalized(&hop.endpoint),
            class: if class == Class::Dns {
                Class::Tcp
            } else {
                class
            },
        }
    }
}

fn normalized(addr: &UpstreamAddress) -> String {
    addr.host.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(super) struct Saved {
    pub generation: u64,
    pub policy: Policy,
    pub bindings: Vec<Vec<Hop>>,
    #[serde(default)]
    pub floors: HashSet<Floor>,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

impl Saved {
    fn validate(&self) -> Result<(), PolicyError> {
        let policy = &self.policy;
        if policy.version != 1
            || policy.graphs.len() > MAX_GRAPHS
            || policy.graphs.len() != self.bindings.len()
            || self.floors.len() > FLOOR_LIMIT
        {
            return InvalidSnafu {
                reason: "invalid version or collection size",
            }
            .fail();
        }
        if let Some(up) = &policy.upstream {
            let count = up.endpoints.len();
            if !(1..=MAX_HOPS).contains(&count)
                || !(100..=10_000).contains(&up.setup_budget_ms)
                || (up.mode == Mode::Fixed
                    && (count != 1 || up.allow_advertised_ports || up.wire == WireChoice::Auto))
                || !valid_baseline(
                    &up.legacy_baseline,
                    count,
                    Some(up.wire),
                    up.min_wire == WireProtocol::V3,
                )
            {
                return InvalidSnafu {
                    reason: "invalid ordinary upstream, budget or legacy baseline",
                }
                .fail();
            }
            let host = normalized(&up.endpoints[0]);
            if host.is_empty()
                || host.len() > 253
                || up.endpoints.iter().enumerate().any(|(i, e)| {
                    normalized(e) != host
                        || e.port == 0
                        || up.endpoints[..i]
                            .iter()
                            .any(|old| old.port == e.port && old.carrier == e.carrier)
                })
            {
                return InvalidSnafu {
                    reason: "endpoints must be unique and share a host",
                }
                .fail();
            }
        }
        let mut ids = HashSet::new();
        for (graph, pins) in policy.graphs.iter().zip(&self.bindings) {
            if !ids.insert(&graph.id)
                || !(1..=MAX_HOPS).contains(&pins.len())
                || !valid_tiers(&graph.tiers, pins.len())
                || (!graph.quality_failover && !graph.tiers.is_empty())
                || graph.min_wire.is_some() != graph.wire.is_some()
                || !valid_baseline(
                    &graph.legacy_baseline,
                    pins.len(),
                    graph.wire,
                    graph.min_wire == Some(WireProtocol::V3),
                )
            {
                return InvalidSnafu {
                    reason: "invalid graph binding, tier order or wire selection",
                }
                .fail();
            }
        }
        Ok(())
    }

    fn bind(&mut self, update: Apply, rules: &RuleSet) -> Result<(), PolicyError> {
        if self.generation != update.expected_generation {
            return Err(PolicyError::Conflict);
        }
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(PolicyError::Conflict)?;
        if update
            .expected_chains
            .as_ref()
            .is_some_and(|expected| expected.len() != update.policy.graphs.len())
        {
            return Err(PolicyError::Conflict);
        }
        let mut bindings = Vec::with_capacity(update.policy.graphs.len());
        for (index, graph) in update.policy.graphs.iter().enumerate() {
            let previous = self
                .policy
                .graphs
                .iter()
                .zip(&self.bindings)
                .find(|(old, _)| old.id == graph.id);
            let expected = update
                .expected_chains
                .as_ref()
                .and_then(|all| all.get(index));
            // An unrelated edit may carry forward an unchanged, inactive
            // binding. Never reinterpret its indices against the live graph.
            if let Some((old, pins)) = previous
                && old == graph
                && expected == Some(pins)
            {
                bindings.push(pins.clone());
                continue;
            }
            let pins = &rules
                .graphs()
                .iter()
                .find(|spec| spec.id == graph.id)
                .ok_or(PolicyError::Invalid {
                    reason: "unknown graph",
                })?
                .chain;
            if expected
                .or_else(|| previous.map(|(_, old)| old))
                .is_some_and(|checked| checked != pins)
            {
                return Err(PolicyError::Conflict);
            }
            bindings.push(pins.clone());
        }
        if update.reset_minimum.len() > crate::MAX_GRAPHS * MAX_HOPS + 1 {
            return InvalidSnafu {
                reason: "too many minimum resets",
            }
            .fail();
        }
        self.floors
            .retain(|f| !update.reset_minimum.contains(&f.node_id));
        let configured = WireProtocol::configured().map_err(|_| PolicyError::Minimum)?;
        let explicit_legacy = update
            .policy
            .upstream
            .as_ref()
            .is_some_and(|up| up.wire == WireChoice::Legacy)
            || update
                .policy
                .graphs
                .iter()
                .any(|g| g.wire == Some(WireChoice::Legacy));
        if configured == WireProtocol::V3 && explicit_legacy {
            return Err(PolicyError::Minimum);
        }
        let locked = |node: &NodeId, endpoint: &UpstreamAddress| {
            let host = normalized(endpoint);
            self.floors
                .iter()
                .any(|f| &f.node_id == node && f.host == host)
        };
        // Removing adaptive access must not silently re-enable the legacy
        // process default on a previously upgraded identity.
        if configured == WireProtocol::Legacy {
            if let Some(previous) = &self.policy.upstream
                && let Some(first) = previous.endpoints.first()
                && locked(&previous.node_id, first)
                && !update.policy.upstream.as_ref().is_some_and(|up| {
                    up.node_id == previous.node_id
                        && up
                            .endpoints
                            .first()
                            .is_some_and(|ep| normalized(ep) == normalized(first))
                })
            {
                return Err(PolicyError::Minimum);
            }
            for previous in &self.policy.graphs {
                if !update.policy.graphs.iter().any(|g| g.id == previous.id)
                    && rules.graphs().iter().any(|g| {
                        g.id == previous.id
                            && g.chain.iter().any(|p| locked(&p.node_id, &p.endpoint))
                    })
                {
                    return Err(PolicyError::Minimum);
                }
            }
        }
        let legacy = update.policy.upstream.as_ref().is_some_and(|up| {
            up.wire == WireChoice::Legacy && up.endpoints.iter().any(|e| locked(&up.node_id, e))
        }) || update.policy.graphs.iter().zip(&bindings).any(|(g, pins)| {
            (g.wire == Some(WireChoice::Legacy)
                || g.wire.is_none() && configured == WireProtocol::Legacy)
                && pins.iter().any(|p| locked(&p.node_id, &p.endpoint))
        });
        if legacy {
            return Err(PolicyError::Minimum);
        }
        self.bindings = bindings;
        self.policy = update.policy;
        self.validate()?;
        Ok(())
    }
}

pub(super) struct Journal {
    path: PathBuf,
    saved: Mutex<Saved>,
    floors: ArcSwap<HashSet<Floor>>,
}

impl Journal {
    pub fn open(path: &Path, destination: &Path, limit: usize) -> Result<(Self, Plan), RulesError> {
        use std::io::Read;
        let path = path.with_extension("access.json");
        let saved: Saved = match std::fs::File::open(&path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(FILE_LIMIT as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|source| RulesError::Read {
                        path: path.clone(),
                        source,
                    })?;
                if bytes.len() > FILE_LIMIT {
                    return Err(RulesError::TooLarge { path });
                }
                serde_json::from_slice(&bytes).map_err(|source| RulesError::Decode {
                    path: path.clone(),
                    source,
                })?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Saved::default(),
            Err(source) => return Err(RulesError::Read { path, source }),
        };
        let plan = saved
            .validate()
            .and_then(|()| Plan::compile(&saved, limit))
            .map_err(|e| RulesError::Read {
                path: path.clone(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
            })?;
        let floors = ArcSwap::from_pointee(saved.floors.clone());
        Ok((
            Self {
                path: destination.with_extension("access.json"),
                saved: Mutex::new(saved),
                floors,
            },
            plan,
        ))
    }

    pub fn locked_nodes(&self) -> Vec<NodeId> {
        let mut nodes = self
            .floors
            .load()
            .iter()
            .map(|f| f.node_id.clone())
            .collect::<Vec<_>>();
        nodes.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        nodes.dedup();
        nodes
    }

    pub fn requires_v3(&self, hop: &Hop, class: Class) -> bool {
        let floors = self.floors.load();
        !floors.is_empty() && floors.contains(&Floor::new(hop, class))
    }

    fn persist(&self, next: &Saved) -> Result<(), PolicyError> {
        let bytes = serde_json::to_vec_pretty(next).map_err(|source| PolicyError::Storage {
            source: source.into(),
        })?;
        if bytes.len() > FILE_LIMIT || next.floors.len() > FLOOR_LIMIT {
            return InvalidSnafu {
                reason: "access profile too large",
            }
            .fail();
        }
        proxy_state::replace(&self.path, &bytes)
            .map_err(|source| PolicyError::Storage { source })?;
        self.floors.store(Arc::new(next.floors.clone()));
        Ok(())
    }
}

impl Store {
    /// Persist a one-way security upgrade before returning it to the dialer.
    /// The blocking writer compares generations under the same lock as Apply.
    pub(super) async fn promote(
        self: &Arc<Self>,
        plan: &Plan,
        hop: &Hop,
        class: Class,
    ) -> Result<(), PolicyError> {
        let current = self.plan.load_full();
        if !std::ptr::eq(current.as_ref(), plan) || !self.valid(plan) {
            return Err(PolicyError::Conflict);
        }
        let floor = Floor::new(hop, class);
        if self.journal.floors.load().contains(&floor) {
            return Ok(());
        }
        let store = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut saved = store.journal.saved.lock();
            if current.generation != saved.generation || !store.valid(&current) {
                return Err(PolicyError::Conflict);
            }
            if saved.floors.contains(&floor) {
                return Ok(());
            }
            let mut next = saved.clone();
            next.floors.insert(floor.clone());
            store.journal.persist(&next)?;
            *saved = next;
            // Retire stale offers on sibling pins immediately. Preserve the
            // history and isolation of every service, including other wires.
            for group in current.groups() {
                for path in group.candidates.read().iter() {
                    if path.hop.node_id != floor.node_id
                        || normalized(&path.hop.endpoint) != floor.host
                    {
                        continue;
                    }
                    if let Some(proof) = &mut path.info.lock().proof
                        && proof.wire(class) == Some(WireProtocol::Legacy)
                    {
                        let proof = Arc::make_mut(proof);
                        proof.restrict(path, &store);
                        // Bypass the discovery cache on the next dial, even
                        // when the background scheduler is disabled.
                        proof.refresh = 0;
                    }
                }
            }
            store.changed.notify_one();
            Ok(())
        })
        .await
        .map_err(|source| PolicyError::Worker { source })?
    }
}

impl SiteRules {
    /// Synchronous durable edit. UI adapters call this off their render thread.
    pub fn apply_access(&self, update: Apply) -> Result<u64, PolicyError> {
        let _edit = self.edits.lock();
        let mut saved = self.access.journal.saved.lock();
        let mut next = saved.clone();
        let resets = update.reset_minimum.clone();
        next.bind(update, &self.snapshot())?;
        let mut plan = Plan::compile(&next, self.snapshot().scheduler().max_concurrency)?;
        self.access.journal.persist(&next)?;
        *saved = next;
        plan.keep_unchanged(&self.access.plan.load(), &resets);
        self.access.plan.store(Arc::new(plan));
        self.access.changed.notify_one();
        self.runtime.changed.notify_one();
        Ok(saved.generation)
    }
}
