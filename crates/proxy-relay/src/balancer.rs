//! Allocation-free candidate selection for the four relay policies.
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;

use super::{LoadBalanceAlgo, ResolvedTarget, TargetStatus};

pub trait LoadBalancer: Send + Sync {
    fn select(&self) -> Option<ResolvedTarget>;
    fn update_targets(&self, targets: Vec<ResolvedTarget>);
    fn mark_unhealthy(&self, target_id: &str);
    fn mark_healthy(&self, target_id: &str);
    fn on_connect(&self, _target_id: &str) {}
    fn on_disconnect(&self, _target_id: &str) {}
    fn get_statuses(&self) -> Vec<TargetStatus>;
}

struct Entry {
    target: Arc<ResolvedTarget>,
    connections: Option<Arc<AtomicU64>>,
}

impl Entry {
    fn count(&self) -> u64 {
        self.connections
            .as_ref()
            .map_or(0, |c| c.load(Ordering::Relaxed))
    }
}

/// A selection counted through early returns and cancellation. Only least-connection
/// entries allocate counters. A replacement with the same ID after removal gets
/// a new counter, so a late drop cannot decrement an unrelated target.
pub struct TargetLease {
    target: Arc<ResolvedTarget>,
    connections: Option<Arc<AtomicU64>>,
}

impl std::ops::Deref for TargetLease {
    type Target = ResolvedTarget;

    fn deref(&self) -> &Self::Target {
        &self.target
    }
}

impl Drop for TargetLease {
    fn drop(&mut self) {
        if let Some(counter) = &self.connections {
            decrement(counter);
        }
    }
}

fn decrement(counter: &AtomicU64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
}

/// A single target store. The server uses the runtime enum, while callers
/// choosing one concrete policy at compile time keep their original types.
#[derive(Default)]
pub struct Balancer<A = LoadBalanceAlgo> {
    algo: A,
    targets: RwLock<Vec<Entry>>,
    cursor: AtomicU64,
}

macro_rules! fixed_policy {
    ($name:ident, $policy:ident) => {
        #[derive(Default, Clone, Copy)]
        pub struct $policy;
        impl From<$policy> for LoadBalanceAlgo {
            fn from(_: $policy) -> Self {
                Self::$policy
            }
        }
        pub type $name = Balancer<$policy>;
    };
}

fixed_policy!(RoundRobinBalancer, RoundRobin);
fixed_policy!(WeightedBalancer, Weighted);
fixed_policy!(RandomBalancer, Random);
fixed_policy!(LeastConnBalancer, LeastConn);

impl<A: Default> Balancer<A> {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Balancer {
    pub fn with_algorithm(algo: LoadBalanceAlgo) -> Self {
        Self {
            algo,
            ..Self::default()
        }
    }

    /// Reconcile discovery results with the health observed since the last
    /// refresh. Copy under the write lock to avoid losing a concurrent ping.
    pub fn refresh(&self, targets: Vec<ResolvedTarget>) {
        self.replace(targets, true);
    }
}

impl<A: Copy + Into<LoadBalanceAlgo>> Balancer<A> {
    fn replace(&self, targets: Vec<ResolvedTarget>, preserve_health: bool) {
        let mut store = self.targets.write();
        let least = self.algo.into() == LoadBalanceAlgo::LeastConn;
        let mut old = HashMap::new();
        if preserve_health || least {
            old.extend(store.iter().map(|entry| (entry.target.id.as_str(), entry)));
        }
        let next = targets
            .into_iter()
            .map(|mut target| {
                let previous = old.get(target.id.as_str());
                if preserve_health && let Some(entry) = previous {
                    target.healthy = entry.target.healthy;
                }
                Entry {
                    target: Arc::new(target),
                    connections: least.then(|| {
                        previous
                            .and_then(|e| e.connections.clone())
                            .unwrap_or_default()
                    }),
                }
            })
            .collect();
        *store = next;
    }

    fn set_health(&self, id: &str, healthy: bool) {
        for entry in self
            .targets
            .write()
            .iter_mut()
            .filter(|e| e.target.id == id)
        {
            if entry.target.healthy != healthy {
                Arc::make_mut(&mut entry.target).healthy = healthy;
            }
        }
    }

    fn count(&self, id: &str, f: impl FnOnce(&AtomicU64)) {
        if self.algo.into() == LoadBalanceAlgo::LeastConn
            && let Some(entry) = self.targets.read().iter().find(|e| e.target.id == id)
            && let Some(counter) = &entry.connections
        {
            f(counter);
        }
    }

    /// Reserve a target without copying addresses or proxy credentials.
    pub fn acquire(&self) -> Option<TargetLease> {
        self.acquire_if(|_| true)
    }

    /// Check availability without reserving a connection or advancing the cursor.
    pub fn has_eligible(&self, eligible: impl Fn(&ResolvedTarget) -> bool) -> bool {
        self.targets
            .read()
            .iter()
            .any(|e| e.target.healthy && eligible(&e.target))
    }

    /// Apply service eligibility before advancing any policy cursor or
    /// reserving a connection. No temporary list of targets is built.
    pub fn acquire_if(
        &self,
        eligible: impl Fn(&ResolvedTarget) -> bool + Copy,
    ) -> Option<TargetLease> {
        let targets = self.targets.read();
        let selected = self.choose(&targets, eligible)?;
        if let Some(counter) = &selected.connections {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        Some(TargetLease {
            target: Arc::clone(&selected.target),
            connections: selected.connections.clone(),
        })
    }

    fn choose<'a>(
        &self,
        targets: &'a [Entry],
        eligible: impl Fn(&ResolvedTarget) -> bool + Copy,
    ) -> Option<&'a Entry> {
        let mut candidates = targets
            .iter()
            .filter(|e| e.target.healthy && eligible(&e.target));
        match self.algo.into() {
            LoadBalanceAlgo::RoundRobin => {
                let n = candidates.clone().count();
                if n == 0 {
                    return None;
                }
                candidates.nth((self.cursor.fetch_add(1, Ordering::Relaxed) % n as u64) as usize)
            }
            LoadBalanceAlgo::Random => {
                let n = candidates.clone().count();
                if n == 0 {
                    return None;
                }
                candidates.nth(rand::random_range(0..n))
            }
            LoadBalanceAlgo::Weighted => {
                let total: u64 = candidates.clone().map(|e| u64::from(e.target.weight)).sum();
                if total == 0 {
                    return None;
                }
                let mut slot = self.cursor.fetch_add(1, Ordering::Relaxed) % total;
                candidates.find(|e| {
                    let weight = u64::from(e.target.weight);
                    if slot < weight {
                        return true;
                    }
                    slot -= weight;
                    false
                })
            }
            LoadBalanceAlgo::LeastConn => candidates.min_by_key(|e| e.count()),
        }
    }
}

impl<A: Copy + Into<LoadBalanceAlgo> + Send + Sync> LoadBalancer for Balancer<A> {
    fn select(&self) -> Option<ResolvedTarget> {
        self.choose(&self.targets.read(), |_| true)
            .map(|entry| (*entry.target).clone())
    }

    fn update_targets(&self, targets: Vec<ResolvedTarget>) {
        self.replace(targets, false);
    }

    fn mark_unhealthy(&self, id: &str) {
        self.set_health(id, false);
    }

    fn mark_healthy(&self, id: &str) {
        self.set_health(id, true);
    }

    fn on_connect(&self, id: &str) {
        self.count(id, |counter| {
            counter.fetch_add(1, Ordering::Relaxed);
        });
    }

    fn on_disconnect(&self, id: &str) {
        self.count(id, decrement);
    }

    fn get_statuses(&self) -> Vec<TargetStatus> {
        self.targets
            .read()
            .iter()
            .map(|e| TargetStatus {
                addr: e.target.addr.clone(),
                healthy: e.target.healthy,
                weight: e.target.weight,
                connections: e.count(),
            })
            .collect()
    }
}

/// Compatibility entry point for consumers that store trait objects.
pub fn create_balancer(algo: LoadBalanceAlgo) -> Box<dyn LoadBalancer> {
    Box::new(Balancer::with_algorithm(algo))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RelayRoute;

    fn targets() -> Vec<ResolvedTarget> {
        [("a", 1), ("b", 2), ("c", 1)]
            .into_iter()
            .map(|(addr, weight)| ResolvedTarget {
                id: addr.into(),
                addr: addr.into(),
                route: RelayRoute::ProxyServer { addr: addr.into() },
                weight,
                healthy: true,
            })
            .collect()
    }

    #[test]
    fn selection_respects_policy_health_and_catalogue_refresh() {
        for (algo, order) in [
            (LoadBalanceAlgo::RoundRobin, "abca"),
            (LoadBalanceAlgo::Weighted, "abbc"),
        ] {
            let lb = Balancer::with_algorithm(algo);
            lb.update_targets(targets());
            let actual: String = (0..4).map(|_| lb.select().unwrap().id).collect();
            assert_eq!(actual, order);
        }
        for algo in [
            LoadBalanceAlgo::Random,
            LoadBalanceAlgo::Weighted,
            LoadBalanceAlgo::RoundRobin,
            LoadBalanceAlgo::LeastConn,
        ] {
            let lb = Balancer::with_algorithm(algo);
            assert!(lb.select().is_none());
            lb.update_targets(targets());
            for id in ["a", "b", "c"] {
                lb.mark_unhealthy(id);
            }
            lb.refresh(targets());
            assert!(lb.select().is_none());
            lb.mark_healthy("b");
            assert_eq!(lb.select().unwrap().id, "b");
        }
    }

    #[test]
    fn least_connections_survives_refresh_and_late_disconnects() {
        let lb = LeastConnBalancer::new();
        lb.update_targets(targets());
        let first = lb.acquire().unwrap();
        lb.update_targets(targets());
        assert_eq!(lb.select().unwrap().id, "b");
        assert_eq!(lb.get_statuses()[0].connections, 1);
        lb.update_targets(vec![]);
        lb.update_targets(targets());
        let active = lb.acquire().unwrap();
        drop(first);
        assert_eq!(lb.get_statuses()[0].connections, 1);
        drop(active);
        lb.on_disconnect("a");
        assert_eq!(lb.select().unwrap().id, "a");
    }
}
