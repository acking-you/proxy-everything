//! Shared limits for read-only discovery and full-path tests. Several graphs
//! can use the same QUIC connection. Its sender report is fetched only once
//! per interval, while traffic votes and service decisions stay independent.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use proxy_core::control::ControlClient;
use proxy_core::control::access::{Downlink, Query, Stamp};
use proxy_core::quic::ConnectionRef;
use proxy_core::secure_transport::WireProtocol;
use tokio::sync::{OnceCell, Semaphore, SemaphorePermit};
use tokio::time::{Instant, timeout, timeout_at};

use super::discovery::session_key;
use super::{AccessError, Hop, MAX_GRAPHS, MAX_HOPS, NodeId, UpstreamPolicy};

pub(super) const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
pub(super) struct Report {
    pub revision: Stamp,
    pub sample: Option<Downlink>,
    pub started: Instant,
}

pub(super) struct Window {
    pub until: Instant,
    reply: OnceCell<Option<Report>>,
}

pub(super) struct Checks {
    pub limit: usize,
    all: Semaphore,
    nodes: HashMap<NodeId, Semaphore>,
    reports: Mutex<HashMap<usize, Arc<Window>>>,
}

impl Checks {
    pub fn new(upstream: Option<&UpstreamPolicy>, bindings: &[Vec<Hop>], limit: usize) -> Self {
        let mut nodes = HashMap::new();
        for id in upstream
            .into_iter()
            .map(|up| &up.node_id)
            .chain(bindings.iter().flatten().map(|hop| &hop.node_id))
        {
            nodes.entry(id.clone()).or_insert_with(|| Semaphore::new(2));
        }
        Self {
            limit,
            all: Semaphore::new(limit),
            nodes,
            reports: Mutex::default(),
        }
    }

    pub async fn enter(
        &self,
        id: &NodeId,
        deadline: Instant,
    ) -> Result<(SemaphorePermit<'_>, SemaphorePermit<'_>), AccessError> {
        let node = self.nodes.get(id).ok_or(AccessError::Stale)?;
        // Capacity pressure is local and must not mark a peer unreachable.
        timeout_at(deadline, async {
            let permit = node.acquire().await.map_err(|_| AccessError::Stale)?;
            let global = self.all.acquire().await.map_err(|_| AccessError::Stale)?;
            Ok((permit, global))
        })
        .await
        .map_err(|_| AccessError::Unavailable)?
    }

    /// Every graph schedules its next lookup at the same physical connection's
    /// deadline. Computing it at dispatch (before this slot exists) can return
    /// the old report twice and defer the next measurement by a full interval.
    pub fn window(&self, connection: usize) -> Option<Arc<Window>> {
        let mut reports = self.reports.lock();
        let now = Instant::now();
        reports.retain(|_, slot| slot.until > now);
        if let Some(window) = reports.get(&connection) {
            return Some(window.clone());
        }
        if reports.len() >= MAX_HOPS * (MAX_GRAPHS + 1) {
            return None;
        }
        let window = Arc::new(Window {
            until: now + SAMPLE_INTERVAL,
            reply: OnceCell::new(),
        });
        reports.insert(connection, window.clone());
        Some(window)
    }

    pub async fn sample(
        &self,
        window: &Window,
        id: &NodeId,
        link: &ConnectionRef,
        wire: WireProtocol,
        authorized: impl FnOnce() -> bool,
    ) -> Option<Report> {
        *window
            .reply
            .get_or_init(|| async {
                let started = Instant::now();
                timeout(Duration::from_millis(2800), async {
                    let _permit = self
                        .enter(id, started + Duration::from_secs(1))
                        .await
                        .ok()?;
                    if !authorized() {
                        return None;
                    }
                    let mut client = ControlClient::observe_quic(link, wire, session_key().ok()?)
                        .await
                        .ok()?;
                    let body = client.access(Query::sample()).await.ok()??;
                    Some(Report {
                        revision: body.revision,
                        sample: body.downlink,
                        started,
                    })
                })
                .await
                .ok()
                .flatten()
            })
            .await
    }
}
