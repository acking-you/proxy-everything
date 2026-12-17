//! Ordinary streams outlive both the first response and discovery TTL.
//! Graph streams use the routing crate's per-pin lease instead.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::RwLock;
use proxy_core::secure_transport::WireProtocol;
use proxy_core::upstream::UpstreamAddress;

use super::{ActiveStreams, Candidate, Class, FixedStreams, MAX_HOPS, Store};

#[derive(Default)]
pub(super) struct StreamCounts {
    v3: AtomicU64,
    legacy: AtomicU64,
}

impl StreamCounts {
    fn counter(&self, wire: WireProtocol) -> &AtomicU64 {
        match wire {
            WireProtocol::V3 => &self.v3,
            WireProtocol::Legacy => &self.legacy,
        }
    }

    fn active(&self) -> Option<ActiveStreams> {
        let v3 = self.v3.load(Ordering::Relaxed);
        let legacy = self.legacy.load(Ordering::Relaxed);
        (v3 != 0 || legacy != 0).then_some(ActiveStreams { v3, legacy })
    }

    fn open(self: &Arc<Self>, wire: WireProtocol) -> UpstreamSession {
        self.counter(wire).fetch_add(1, Ordering::Relaxed);
        UpstreamSession {
            counts: self.clone(),
            wire,
        }
    }
}

impl Candidate {
    fn stream_counts(&self, class: Class) -> Option<&OnceLock<Arc<StreamCounts>>> {
        match class {
            Class::Tcp => Some(&self.streams[0]),
            Class::Dns => Some(&self.streams[1]),
            _ => None,
        }
    }

    pub(super) fn active(&self, class: Class) -> Option<ActiveStreams> {
        self.stream_counts(class)?.get()?.active()
    }

    pub(super) fn open_session(&self, class: Class, wire: WireProtocol) -> Option<UpstreamSession> {
        Some(
            self.stream_counts(class)?
                .get_or_init(Arc::default)
                .open(wire),
        )
    }
}

// Fixed connections have no compiled candidate. Cache the raw runtime
// address so the common path only borrows the host. Parse once per entry.
struct Fixed {
    host: Box<str>,
    endpoint: UpstreamAddress,
    counts: Arc<StreamCounts>,
}

#[derive(Default)]
pub(super) struct FixedSessions(RwLock<Vec<Fixed>>);

impl Store {
    /// Count only completed ordinary TCP setups, never probes, site-specific
    /// overrides or graph candidates. Saturating telemetry must not block use.
    pub fn fixed_session(
        &self,
        host: &str,
        port: u16,
        wire: WireProtocol,
    ) -> Option<UpstreamSession> {
        let lookup = |paths: &[Fixed]| {
            paths
                .iter()
                .find(|p| p.host.as_ref() == host && p.endpoint.port == port)
                .map(|p| p.counts.open(wire))
        };
        if let Some(session) = lookup(&self.fixed.0.read()) {
            return Some(session);
        }
        let endpoint = UpstreamAddress::from_host(host, port).ok()?;
        let mut paths = self.fixed.0.write();
        if let Some(session) = lookup(&paths) {
            return Some(session);
        }
        paths.retain(|p| p.counts.active().is_some());
        if paths.len() >= MAX_HOPS {
            self.skipped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let counts = Arc::<StreamCounts>::default();
        let session = counts.open(wire);
        paths.push(Fixed {
            host: host.into(),
            endpoint,
            counts,
        });
        Some(session)
    }

    pub(super) fn fixed_streams(&self) -> Vec<FixedStreams> {
        self.fixed
            .0
            .read()
            .iter()
            .filter_map(|path| {
                let active = path.counts.active()?;
                Some(FixedStreams {
                    endpoint: path.endpoint.clone(),
                    active,
                })
            })
            .collect()
    }
}

/// Held until the frontend finishes forwarding, including cancellation.
/// A quality sample can settle much earlier or be skipped under load.
#[must_use]
pub struct UpstreamSession {
    counts: Arc<StreamCounts>,
    wire: WireProtocol,
}

impl Drop for UpstreamSession {
    fn drop(&mut self) {
        self.counts
            .counter(self.wire)
            .fetch_sub(1, Ordering::Relaxed);
    }
}
