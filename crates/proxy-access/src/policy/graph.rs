//! A graph and the authorization of its exact pins share a commit point.
//! Stage only the changed binding in the access file. Atomic replacement of
//! the rules file publishes its random token. On startup a matching token
//! completes the edit, otherwise the old binding is still authoritative.
use std::sync::Arc;

use parking_lot::MutexGuard;
use proxy_core::control::access::Stamp;
use serde::{Deserialize, Serialize};

use super::{Apply, Hop, Plan, PolicyError, Routes, Saved, Store};
use crate::{GraphId, GraphPolicy};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Pending {
    token: String,
    id: GraphId,
    binding: Option<(GraphPolicy, Vec<Hop>)>,
}

impl Pending {
    fn replace(
        self,
        graphs: &mut Vec<GraphPolicy>,
        bindings: &mut Vec<Vec<Hop>>,
    ) -> Result<(), PolicyError> {
        let position = graphs.iter().position(|g| g.id == self.id);
        if let Some(index) = position {
            graphs.remove(index);
            bindings.remove(index);
        }
        if let Some((policy, pins)) = self.binding {
            if policy.id != self.id {
                return Err(PolicyError::Conflict);
            }
            let index = position.unwrap_or(bindings.len());
            graphs.insert(index, policy);
            bindings.insert(index, pins);
        }
        Ok(())
    }
}

impl Saved {
    pub(super) fn recover_graph(&mut self, committed: Option<&str>) -> Result<(), PolicyError> {
        if let Some(edit) = self.pending_graph.take()
            && Some(edit.token.as_str()) == committed
        {
            self.validate()?;
            edit.replace(&mut self.policy.graphs, &mut self.bindings)?;
            self.generation = self
                .generation
                .checked_add(1)
                .ok_or(PolicyError::Conflict)?;
        }
        Ok(())
    }
}

/// Keep policy changes and automatic version promotions serialized with
/// the graph write. Dropping this guard before commit publishes nothing.
#[must_use]
pub struct GraphWrite<'a> {
    store: &'a Store,
    saved: MutexGuard<'a, Saved>,
    token: String,
    next: Saved,
    plan: Plan,
}

impl GraphWrite<'_> {
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Call only after the graph containing this token is durable.
    pub fn commit(self) {
        let Self {
            store,
            mut saved,
            next,
            mut plan,
            ..
        } = self;
        // A failed compaction is recoverable. The staged file and the rules
        // token already represent the complete edit, including after restart.
        if let Err(error) = store.journal.write(&next, next.floors.len()) {
            tracing::warn!(%error, "graph committed, deferring access journal cleanup");
        }
        *saved = next;
        plan.keep_unchanged(&store.plan.load(), &[]);
        store.plan.store(Arc::new(plan));
        store.changed.notify_one();
    }
}

impl Store {
    /// Only the reviewed graph can be rebound. Unrelated stale bindings and
    /// durable service minima survive without granting any new permissions.
    pub fn prepare_graph(
        &self,
        config: &impl Routes,
        id: &GraphId,
        expected_generation: u64,
        policy: Option<GraphPolicy>,
    ) -> Result<Option<GraphWrite<'_>>, PolicyError> {
        let saved = self.journal.saved.lock();
        if saved.generation != expected_generation {
            return Err(PolicyError::Conflict);
        }
        let previous = saved
            .policy
            .graphs
            .iter()
            .zip(&saved.bindings)
            .find(|(p, _)| p.id == *id);
        let binding = match (policy, config.pins(id)) {
            (Some(policy), Some(pins)) if policy.id == *id => {
                Some((policy, pins.cloned().collect()))
            }
            (None, Some(_)) if previous.is_none() => return Ok(None),
            (None, None) => None,
            _ => return Err(PolicyError::Conflict),
        };
        if previous == binding.as_ref().map(|(policy, pins)| (policy, pins)) {
            return Ok(None);
        }
        let token = String::from(Stamp::random());
        let pending = Pending {
            token: token.clone(),
            id: id.clone(),
            binding,
        };
        let mut policy = saved.policy.clone();
        let mut bindings = saved.bindings.clone();
        pending.clone().replace(&mut policy.graphs, &mut bindings)?;
        let mut next = saved.clone();
        next.bind(
            Apply {
                expected_generation,
                policy,
                expected_chains: Some(bindings),
                reset_minimum: Vec::new(),
            },
            config,
        )?;
        let plan = Plan::compile(
            &next,
            config.scheduler().max_concurrency,
            self.plan.load().auto_default,
        )?;
        #[derive(Serialize)]
        struct Staged<'a> {
            #[serde(flatten)]
            current: &'a Saved,
            pending_graph: Pending,
        }
        let staged = Staged {
            current: &saved,
            pending_graph: pending,
        };
        self.journal.write(&staged, saved.floors.len())?;
        Ok(Some(GraphWrite {
            store: self,
            saved,
            token,
            next,
            plan,
        }))
    }
}
