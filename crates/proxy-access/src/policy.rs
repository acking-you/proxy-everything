//! Versioned local policy. Graph indices are resolved once and the original
//! chain travels with the policy so an edit can never give indices new meaning.
use std::collections::HashSet;
use std::hash::RandomState;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use proxy_core::secure_transport::{ConfiguredWire, WireProtocol};
use proxy_core::upstream::UpstreamAddress;
use proxy_route_policy::{valid_baseline, valid_tiers};
use serde::{Deserialize, Serialize};
use snafu::Snafu;

use super::{
    Apply, Candidate, Class, Hop, MAX_GRAPHS, MAX_HOPS, Mode, NodeId, Plan, Policy, Routes, Store,
    WireChoice,
};

mod graph;
pub use graph::GraphWrite;

#[derive(Debug, Snafu)]
pub enum OpenError {
    #[snafu(display("Could not read access policy from {}", path.display()))]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[snafu(display("{} exceeds the access policy file budget", path.display()))]
    TooLarge { path: PathBuf },
    #[snafu(display("Malformed access policy in {}", path.display()))]
    Decode {
        path: PathBuf,
        source: serde_json::Error,
    },
}

const FILE_LIMIT: usize = 2 * 1024 * 1024;
const FLOOR_LIMIT: usize = 4096;
const MAX_AUTO_NODES: usize = 256;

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

#[derive(Clone, Debug, Eq, PartialEq, Hash, Deserialize, Serialize)]
struct Floor {
    node_id: NodeId,
    host: String,
    class: Class,
}

type Floors = hashbrown::HashSet<Floor, RandomState>;

// Field order matches the owned key's derived Hash. A cached connection
// borrows both strings. Only the first durable upgrade owns a new key.
#[derive(Hash)]
struct FloorRef<'a> {
    node_id: &'a NodeId,
    host: &'a str,
    class: Class,
}

impl<'a> FloorRef<'a> {
    fn new(path: &'a Candidate, class: Class) -> Self {
        Self {
            node_id: &path.hop.node_id,
            host: &path.canonical_host,
            class: if class == Class::Dns {
                Class::Tcp
            } else {
                class
            },
        }
    }

    fn into_owned(self) -> Floor {
        Floor {
            node_id: self.node_id.clone(),
            host: self.host.to_owned(),
            class: self.class,
        }
    }
}

impl hashbrown::Equivalent<Floor> for FloorRef<'_> {
    fn equivalent(&self, value: &Floor) -> bool {
        self.node_id == &value.node_id && self.host == value.host && self.class == value.class
    }
}

pub(super) fn normalized(addr: &UpstreamAddress) -> String {
    addr.host.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(super) struct Saved {
    pub generation: u64,
    pub policy: Policy,
    pub bindings: Vec<Vec<Hop>>,
    #[serde(default)]
    floors: Floors,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_graph: Option<graph::Pending>,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

impl Saved {
    fn validate(&self) -> Result<(), PolicyError> {
        let policy = &self.policy;
        if policy.version != 1
            || policy.graphs.len() > MAX_GRAPHS
            || policy.auto_nodes.len() > MAX_AUTO_NODES
            || policy.graphs.len() != self.bindings.len()
            || self.floors.len() > FLOOR_LIMIT
        {
            return InvalidSnafu {
                reason: "invalid version or collection size",
            }
            .fail();
        }
        let mut nodes = HashSet::new();
        let mut sockets = HashSet::new();
        for up in policy.upstream.iter().chain(&policy.auto_nodes) {
            let count = up.endpoints.len();
            if !nodes.insert(&up.node_id)
                || up
                    .endpoints
                    .iter()
                    .any(|ep| !sockets.insert((normalized(ep), ep.port, ep.carrier)))
            {
                return InvalidSnafu {
                    reason: "overlapping ordinary upstream identities or endpoints",
                }
                .fail();
            }
            if !(1..=MAX_HOPS).contains(&count)
                || !(100..=10_000).contains(&up.setup_budget_ms)
                || up
                    .pinned_endpoint
                    .is_some_and(|i| up.mode != Mode::Auto || i >= count)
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
                || up
                    .endpoints
                    .iter()
                    .any(|e| normalized(e) != host || e.port == 0)
            {
                return InvalidSnafu {
                    reason: "endpoints must be unique and share a host",
                }
                .fail();
            }
        }
        if policy.auto_nodes.iter().any(|up| {
            up.mode != Mode::Auto
                || up.wire != WireChoice::Auto
                || up.allow_advertised_ports
                || up.dedicated_key
        }) {
            return InvalidSnafu {
                reason: "catalogue entries require auto wire and exact local endpoints",
            }
            .fail();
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

    fn bind(&mut self, update: Apply, rules: &impl Routes) -> Result<(), PolicyError> {
        if self.generation != update.expected_generation {
            return Err(PolicyError::Conflict);
        }
        if update.policy.graphs.len() > MAX_GRAPHS
            || update.policy.auto_nodes.len() > MAX_AUTO_NODES
            || update.reset_minimum.len() > MAX_GRAPHS * MAX_HOPS + 1
        {
            return InvalidSnafu {
                reason: "too many graphs or minimum resets",
            }
            .fail();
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
            let pins: Vec<_> = rules
                .pins(&graph.id)
                .ok_or(PolicyError::Invalid {
                    reason: "unknown graph",
                })?
                .cloned()
                .collect();
            if expected
                .or_else(|| previous.map(|(_, old)| old))
                .is_some_and(|checked| checked != &pins)
            {
                return Err(PolicyError::Conflict);
            }
            bindings.push(pins);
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
            for previous in self.policy.upstream.iter().chain(&self.policy.auto_nodes) {
                if let Some(first) = previous.endpoints.first()
                    && locked(&previous.node_id, first)
                    && !update
                        .policy
                        .upstream
                        .iter()
                        .chain(&update.policy.auto_nodes)
                        .any(|up| {
                            up.node_id == previous.node_id
                                && up
                                    .endpoints
                                    .first()
                                    .is_some_and(|ep| normalized(ep) == normalized(first))
                        })
                {
                    return Err(PolicyError::Minimum);
                }
            }
            for previous in &self.policy.graphs {
                if !update.policy.graphs.iter().any(|g| g.id == previous.id)
                    && rules
                        .pins(&previous.id)
                        .is_some_and(|mut pins| pins.any(|p| locked(&p.node_id, &p.endpoint)))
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
    floors: ArcSwap<Floors>,
}

impl Journal {
    pub fn open(
        path: &Path,
        destination: &Path,
        limit: usize,
        committed: Option<&str>,
    ) -> Result<(Self, Plan), OpenError> {
        use std::io::Read;
        let path = path.with_extension("access.json");
        let mut saved: Saved = match std::fs::File::open(&path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(FILE_LIMIT as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|source| OpenError::Read {
                        path: path.clone(),
                        source,
                    })?;
                if bytes.len() > FILE_LIMIT {
                    return Err(OpenError::TooLarge { path });
                }
                serde_json::from_slice(&bytes).map_err(|source| OpenError::Decode {
                    path: path.clone(),
                    source,
                })?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Saved::default(),
            Err(source) => return Err(OpenError::Read { path, source }),
        };
        let plan = saved
            .recover_graph(committed)
            .and_then(|()| saved.validate())
            .and_then(|()| Plan::compile(&saved, limit, false))
            .map_err(|e| OpenError::Read {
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

    pub fn requires_v3(&self, path: &Candidate, class: Class) -> bool {
        let floors = self.floors.load();
        !floors.is_empty() && floors.contains(&FloorRef::new(path, class))
    }

    fn persist(&self, next: &Saved) -> Result<(), PolicyError> {
        self.write(next, next.floors.len())?;
        self.floors.store(Arc::new(next.floors.clone()));
        Ok(())
    }

    fn write(&self, next: &impl Serialize, floor_count: usize) -> Result<(), PolicyError> {
        let bytes = serde_json::to_vec_pretty(next).map_err(|source| PolicyError::Storage {
            source: source.into(),
        })?;
        if bytes.len() > FILE_LIMIT || floor_count > FLOOR_LIMIT {
            return InvalidSnafu {
                reason: "access profile too large",
            }
            .fail();
        }
        proxy_state::replace(&self.path, &bytes).map_err(|source| PolicyError::Storage { source })
    }
}

impl Store {
    /// Persist a one-way security upgrade before returning it to the dialer.
    /// The blocking writer compares generations under the same lock as Apply.
    pub(super) async fn promote(
        self: &Arc<Self>,
        plan: &Plan,
        path: &Candidate,
        class: Class,
    ) -> Result<(), PolicyError> {
        if !self.valid(plan) {
            return Err(PolicyError::Conflict);
        }
        if self.journal.requires_v3(path, class) {
            return Ok(());
        }
        let current = self.plan.load_full();
        if !std::ptr::eq(current.as_ref(), plan) {
            return Err(PolicyError::Conflict);
        }
        let floor = FloorRef::new(path, class).into_owned();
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
                        || path.canonical_host.as_ref() != floor.host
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

    /// Synchronous durable edit. UI adapters call this off their render thread.
    pub fn apply_access(&self, config: &impl Routes, update: Apply) -> Result<u64, PolicyError> {
        let mut saved = self.journal.saved.lock();
        let mut next = saved.clone();
        let resets = update.reset_minimum.clone();
        next.bind(update, config)?;
        let mut plan = Plan::compile(
            &next,
            config.scheduler().max_concurrency,
            self.plan.load().auto_default,
        )?;
        self.journal.persist(&next)?;
        *saved = next;
        plan.keep_unchanged(&self.plan.load(), &resets);
        self.plan.store(Arc::new(plan));
        self.changed.notify_one();
        Ok(saved.generation)
    }
}
