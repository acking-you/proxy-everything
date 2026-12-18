//! Relay manager for dynamic upstream configuration.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use proxy_core::nodes::NodeStore;
use proxy_core::relay::{
    Balancer, ExternalProxyTarget, LoadBalanceAlgo, LoadBalancer, RelayConfig, RelayRoute,
    RelayStatus, ResolvedTarget, UpstreamTarget,
};
use proxy_core::secure_transport::WireProtocol;
use proxy_core::upstream::UpstreamIo;
use tokio_util::sync::CancellationToken;

const HEALTHY_PING_INTERVAL: Duration = Duration::from_secs(60 * 3);
const UNHEALTHY_PING_INTERVAL: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = Duration::from_secs(3);
const HEALTH_CHECK_TICK: Duration = Duration::from_secs(5);

fn default_config_dir() -> PathBuf {
    proxy_core::config::default_state_dir()
}

/// Relay manager for dynamic upstream selection.
pub struct RelayManager {
    access: RwLock<super::access::Catalog>,
    requested: tokio::sync::Notify,
    initial_health: tokio::sync::watch::Sender<bool>,
    config: RwLock<RelayConfig>,
    balancer: RwLock<Balancer>,
    nodes: Arc<NodeStore>,
    config_path: PathBuf,
}

enum Refresh {
    Membership,
    Config,
    Algorithm,
}

impl RelayManager {
    /// Create a new relay manager.
    pub fn new(nodes: Arc<NodeStore>, config_dir: impl AsRef<Path>) -> Self {
        let config_path = config_dir.as_ref().join("relay.json");
        let config = Self::load_config(&config_path).unwrap_or_default();
        let balancer = Balancer::with_algorithm(config.algo);

        let manager = Self {
            access: RwLock::default(),
            requested: tokio::sync::Notify::new(),
            initial_health: tokio::sync::watch::Sender::new(false),
            config: RwLock::new(config),
            balancer: RwLock::new(balancer),
            nodes,
            config_path,
        };
        manager.refresh_targets(Refresh::Membership);
        manager
    }

    /// Create with default config directory (~/.proxy-everything/).
    pub fn with_default_path(nodes: Arc<NodeStore>) -> Self {
        Self::new(nodes, default_config_dir())
    }

    fn load_config(path: &Path) -> Option<RelayConfig> {
        let content = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&content).ok()
    }

    fn save_config(&self) -> std::io::Result<()> {
        let config = self.config.read();
        let content = serde_json::to_vec_pretty(&*config)?;
        drop(config);
        proxy_state::replace(&self.config_path, &content)
    }

    /// Check if relay is enabled.
    pub fn is_enabled(&self) -> bool {
        self.access.read().enabled()
    }

    /// Select an upstream target.
    pub fn select(&self) -> Option<ResolvedTarget> {
        if !self.is_enabled() {
            return None;
        }
        self.balancer.read().select()
    }

    /// Newly configured targets start optimistically healthy for fixed
    /// traffic. An access query must not mistake that initial value for a
    /// confirmed path. Join the worker once, without dialing from control.
    pub(super) async fn await_initial_health(&self) {
        if *self.initial_health.borrow() || !self.is_enabled() {
            return;
        }
        let mut health = self.initial_health.subscribe();
        let _ = tokio::time::timeout(PING_TIMEOUT, health.wait_for(|ready| *ready)).await;
    }

    pub(super) fn access_snapshot(&self, request: bool) -> super::access::Snapshot {
        let mut catalog = self.access.write();
        let now = tokio::time::Instant::now();
        let mut snapshot = catalog.snapshot(now, request);
        // A control-only offer can still describe a healthy old exit. Only
        // withdraw it when the same selection used for data has no route.
        if request
            && catalog.enabled()
            && !self.balancer.read().has_eligible(|target| {
                [WireProtocol::V3, WireProtocol::Legacy]
                    .into_iter()
                    .any(|wire| catalog.accepts(target, wire, None, now))
            })
        {
            snapshot.withdraw_unavailable();
        }
        if request && catalog.refresh_due(now) {
            self.requested.notify_one();
        }
        snapshot
    }

    /// An empty or incompatible enabled relay must not silently exit locally.
    pub(super) fn acquire_data(
        &self,
        wire: WireProtocol,
        service: Option<proxy_core::ProxyTransport>,
    ) -> std::io::Result<Option<proxy_core::relay::TargetLease>> {
        let catalog = self.access.read();
        if !catalog.enabled() {
            return Ok(None);
        }
        let now = tokio::time::Instant::now();
        self.balancer
            .read()
            .acquire_if(|target| catalog.accepts(target, wire, service, now))
            .map(Some)
            .ok_or_else(|| std::io::ErrorKind::NotConnected.into())
    }

    async fn refresh_access(&self) {
        let Some((generation, targets)) = self.access.write().refresh(tokio::time::Instant::now())
        else {
            return;
        };
        let record =
            |addr: String, sample: Option<super::access::Peer>, reachable: Option<bool>| {
                let mut catalog = self.access.write();
                if !catalog.current(generation) {
                    return;
                }
                match reachable {
                    Some(true) => self.mark_healthy(&addr),
                    Some(false) => self.mark_unhealthy(&addr),
                    None => {}
                }
                catalog.record(generation, &addr, sample);
            };
        let mut tasks = tokio::task::JoinSet::new();
        for addr in targets {
            if !self.access.read().current(generation) {
                return;
            }
            tasks.spawn(async move {
                let deadline = tokio::time::Instant::now() + PING_TIMEOUT;
                let sample = tokio::time::timeout_at(deadline, super::access::verify(&addr))
                    .await
                    .ok()
                    .flatten();
                // A plain Pong or a separately keyed management endpoint
                // can still carry data. Only change health on a real result.
                let reachable = if sample.is_some() {
                    Some(true)
                } else {
                    tokio::time::timeout_at(deadline, ping_target(&addr))
                        .await
                        .ok()
                };
                (addr, sample, reachable)
            });
            if tasks.len() >= 4
                && let Some(Ok((addr, sample, reachable))) = tasks.join_next().await
            {
                record(addr, sample, reachable);
            }
        }
        while let Some(result) = tasks.join_next().await {
            if let Ok((addr, sample, reachable)) = result {
                record(addr, sample, reachable);
            }
        }
    }

    /// Get current config.
    pub fn get_config(&self) -> RelayConfig {
        self.config.read().clone()
    }

    /// Set entire config.
    pub fn set_config(&self, config: RelayConfig) {
        *self.config.write() = config;
        self.refresh_targets(Refresh::Algorithm);
        let _ = self.save_config();
    }

    /// Set relay enabled state.
    pub fn set_enabled(&self, enabled: bool) {
        self.config.write().enabled = enabled;
        self.refresh_targets(Refresh::Config);
        let _ = self.save_config();
    }

    /// Add a target.
    pub fn add_target(&self, target: UpstreamTarget) {
        self.config.write().targets.push(target);
        self.refresh_targets(Refresh::Config);
        let _ = self.save_config();
    }

    /// Remove a target by index.
    pub fn remove_target(&self, index: usize) -> bool {
        let mut config = self.config.write();
        if index >= config.targets.len() {
            return false;
        }
        config.targets.remove(index);
        drop(config);
        self.refresh_targets(Refresh::Config);
        let _ = self.save_config();
        true
    }

    /// Set load balance algorithm.
    pub fn set_algo(&self, algo: LoadBalanceAlgo) {
        self.config.write().algo = algo;
        self.refresh_targets(Refresh::Algorithm);
        let _ = self.save_config();
    }

    /// Get relay status with the latest load balancer snapshot.
    ///
    /// This refreshes the resolved targets before reading the balancer so
    /// the status reflects current node/group membership while preserving
    /// connection counts for existing targets.
    pub fn get_status(&self) -> RelayStatus {
        self.refresh_targets(Refresh::Membership);
        let config = self.config.read();
        let targets = self.balancer.read().get_statuses();
        RelayStatus {
            enabled: config.enabled,
            algo: config.algo,
            targets,
        }
    }

    /// Periodically ping relay targets to update health status.
    ///
    /// Healthy targets are checked every few minutes. Unhealthy targets are
    /// checked every 30 seconds to speed up recovery.
    pub async fn run_health_checks(self: Arc<Self>, cancel_token: CancellationToken) {
        // Discovery can wait on several downstream handshakes. It must never
        // delay ordinary liveness checks or shutdown. Both loops are owned by
        // the listener, and dropping the JoinSet cancels in-flight requests.
        let discovery = async {
            let mut interval = tokio::time::interval(HEALTH_CHECK_TICK);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = interval.tick() => {},
                    _ = self.requested.notified() => {},
                }
                self.refresh_access().await;
            }
        };
        tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {},
            _ = discovery => {},
            _ = self.check_targets() => {},
        }
    }

    async fn check_targets(&self) {
        let mut initial = Some(&self.initial_health);
        let mut finish_startup = || {
            if let Some(ready) = initial.take() {
                ready.send_replace(true);
            }
        };
        let mut last_check: HashMap<String, Instant> = HashMap::new();
        let mut ticker = tokio::time::interval(HEALTH_CHECK_TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;

            if !self.is_enabled() {
                finish_startup();
                continue;
            }

            let status = self.get_status();
            let now = Instant::now();

            let mut current = HashMap::new();
            for target in status.targets {
                let interval = if target.healthy {
                    HEALTHY_PING_INTERVAL
                } else {
                    UNHEALTHY_PING_INTERVAL
                };
                let last = last_check
                    .entry(target.addr.clone())
                    .or_insert_with(|| now - interval);
                current.insert(target.addr.clone(), ());
                if now.duration_since(*last) < interval {
                    continue;
                }
                *last = now;

                let addr = target.addr;
                let ok = ping_target(&addr).await;
                if ok {
                    self.mark_healthy(&addr);
                    finish_startup();
                } else {
                    self.mark_unhealthy(&addr);
                }
            }

            finish_startup();
            last_check.retain(|addr, _| current.contains_key(addr));
        }
    }

    /// Mark a target as unhealthy.
    pub fn mark_unhealthy(&self, addr: &str) {
        self.balancer.read().mark_unhealthy(addr);
    }

    /// Mark a target as healthy.
    pub fn mark_healthy(&self, addr: &str) {
        self.balancer.read().mark_healthy(addr);
    }

    /// Notify connection start (for LeastConn).
    pub fn on_connect(&self, addr: &str) {
        self.balancer.read().on_connect(addr);
    }

    /// Notify connection end (for LeastConn).
    pub fn on_disconnect(&self, addr: &str) {
        self.balancer.read().on_disconnect(addr);
    }

    fn refresh_targets(&self, refresh: Refresh) {
        let config = self.config.read();
        let resolved = self.resolve_targets_inner(&config);
        let mut catalog = self.access.write();
        catalog.replace(
            config.enabled,
            &resolved,
            !matches!(refresh, Refresh::Membership),
        );
        if matches!(refresh, Refresh::Algorithm) {
            let next = Balancer::with_algorithm(config.algo);
            next.refresh(resolved);
            *self.balancer.write() = next;
        } else {
            self.balancer.read().refresh(resolved);
        }
    }

    fn resolve_targets_inner(&self, config: &RelayConfig) -> Vec<ResolvedTarget> {
        let mut resolved = Vec::new();

        for target in &config.targets {
            match target {
                UpstreamTarget::Node { addr, weight } => {
                    let route = RelayRoute::ProxyServer { addr: addr.clone() };
                    resolved.push(ResolvedTarget {
                        id: route.stable_id(),
                        addr: route.display_addr(),
                        route,
                        weight: *weight,
                        healthy: true,
                    });
                }
                UpstreamTarget::NodeRef { node_id, weight } => {
                    if let Some(addr) = self.nodes.peer_addr(node_id) {
                        let route = RelayRoute::ProxyServer { addr };
                        resolved.push(ResolvedTarget {
                            id: route.stable_id(),
                            addr: route.display_addr(),
                            route,
                            weight: *weight,
                            healthy: true,
                        });
                    }
                }
                UpstreamTarget::GroupRef { group_id } => {
                    for addr in self.nodes.get_group_addrs(group_id) {
                        let route = RelayRoute::ProxyServer { addr };
                        resolved.push(ResolvedTarget {
                            id: route.stable_id(),
                            addr: route.display_addr(),
                            route,
                            weight: 1,
                            healthy: true,
                        });
                    }
                }
                UpstreamTarget::ExternalProxy { proxy_url, weight } => {
                    let Ok(proxy) = ExternalProxyTarget::parse(proxy_url) else {
                        tracing::warn!("invalid external relay proxy URL");
                        continue;
                    };
                    let route = RelayRoute::ExternalProxy(proxy);
                    resolved.push(ResolvedTarget {
                        id: route.stable_id(),
                        addr: route.display_addr(),
                        route,
                        weight: *weight,
                        healthy: true,
                    });
                }
            }
        }

        resolved
    }
}

/// Resolves a target's name before its ping is timed.
///
/// Name resolution has its own budget, and a strict endpoint DNS policy with
/// an unreachable resolver spends more of it than [`PING_TIMEOUT`]. Inside the
/// ping that lookup would be cancelled every time and never cached, leaving
/// the target unhealthy with no session to resolve it either. The answer is
/// cached, so the timed ping measures only the target.
async fn resolves(host: &str) -> bool {
    proxy_core::transport::resolve_endpoint_addresses(host)
        .await
        .is_ok()
}

async fn ping_target(addr: &str) -> bool {
    if let Ok(endpoint) = proxy_core::upstream::UpstreamAddress::parse(addr) {
        return resolves(&endpoint.host).await
            && matches!(
                tokio::time::timeout(PING_TIMEOUT, endpoint.probe()).await,
                Ok(Ok(()))
            );
    }
    let Ok(proxy) = ExternalProxyTarget::parse(addr) else {
        return false;
    };
    if !resolves(&proxy.host).await {
        return false;
    }
    let result = tokio::time::timeout(
        PING_TIMEOUT,
        proxy_core::transport::connect_tcp_endpoint(&proxy.host, proxy.port),
    )
    .await;
    match result {
        Ok(Ok(stream)) => {
            drop(stream);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::env::temp_dir;

    use super::*;

    #[tokio::test]
    async fn discovery_recovers_a_reachable_exit_after_an_early_health_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("TCP://{}", listener.local_addr().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let nodes = Arc::new(NodeStore::new(dir.path().join("nodes.json")));
        let manager = RelayManager::new(nodes, dir.path());
        manager.add_target(UpstreamTarget::node(&addr));
        manager.set_enabled(true);
        manager.mark_unhealthy(&addr);
        assert!(manager.select().is_none());
        let unavailable = || {
            super::super::access::Listeners::new(Some(1081), None)
                .answer(
                    proxy_core::control::access::Query::discover(),
                    manager.access_snapshot(true),
                    false,
                    None,
                )
                .no_healthy_exit
        };
        assert!(unavailable());
        // Reproduce a data-only peer which closes management probes. A
        // successful carrier recheck restores eligibility, not capabilities.
        let reject = async {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        };
        tokio::join!(reject, manager.refresh_access());
        assert!(!unavailable());
        assert_eq!(manager.select().unwrap().addr, addr);
        assert!(
            manager
                .acquire_data(WireProtocol::Legacy, None)
                .unwrap()
                .is_some()
        );
        assert!(
            manager
                .acquire_data(WireProtocol::V3, None)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_relay_manager() {
        // Use unique directory for this test
        let test_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let config_dir = temp_dir().join(format!("relay_test_{}", test_id));
        let _ = std::fs::create_dir_all(&config_dir);

        let nodes = Arc::new(NodeStore::new(config_dir.join("nodes.json")));
        let manager = RelayManager::new(nodes, &config_dir);

        // Initially disabled
        assert!(!manager.is_enabled());
        assert!(manager.select().is_none());

        // Add targets and enable
        manager.add_target(UpstreamTarget::node("127.0.0.1:1081"));
        manager.add_target(UpstreamTarget::node("127.0.0.2:1081"));
        manager.set_enabled(true);

        // Should select
        let addr = manager.select();
        assert!(addr.is_some());

        // Cleanup
        let _ = std::fs::remove_dir_all(&config_dir);
    }
}
