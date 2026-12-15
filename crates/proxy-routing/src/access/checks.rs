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
use super::{AccessError, Hop, MAX_GRAPHS, MAX_HOPS, NodeId, Policy};

pub(super) const SAMPLE_MS: u64 = 5000;

#[derive(Clone, Copy)]
pub(super) struct Report {
    pub revision: Stamp,
    pub sample: Option<Downlink>,
    pub started: Instant,
}

struct Shared {
    at: Instant,
    reply: Arc<OnceCell<Option<Report>>>,
}

pub(super) struct Checks {
    pub limit: usize,
    all: Semaphore,
    nodes: HashMap<NodeId, Semaphore>,
    reports: Mutex<HashMap<usize, Shared>>,
}

impl Checks {
    pub fn new(policy: &Policy, bindings: &[Vec<Hop>], limit: usize) -> Self {
        let mut nodes = HashMap::new();
        for id in policy
            .upstream
            .iter()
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

    pub async fn sample(
        &self,
        id: &NodeId,
        link: &ConnectionRef,
        wire: WireProtocol,
        authorized: impl FnOnce() -> bool,
    ) -> Option<Report> {
        let reply = {
            let now = Instant::now();
            let mut reports = self.reports.lock();
            reports
                .retain(|_, slot| now.duration_since(slot.at) < Duration::from_millis(SAMPLE_MS));
            if reports.len() >= MAX_HOPS * (MAX_GRAPHS + 1) && !reports.contains_key(&link.id()) {
                return None;
            }
            reports
                .entry(link.id())
                .or_insert_with(|| Shared {
                    at: now,
                    reply: Arc::new(OnceCell::new()),
                })
                .reply
                .clone()
        };
        *reply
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
