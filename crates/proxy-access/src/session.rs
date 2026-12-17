//! Ordinary streams outlive both the first response and discovery TTL.
//! Graph streams use the routing crate's per-pin lease instead.
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;
use proxy_core::secure_transport::WireProtocol;
use proxy_core::upstream::UpstreamAddress;

use super::{ActiveStreams, Candidate, Class, FixedStreams, Hop, MAX_HOPS, Selection, Store};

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

    fn open(self: Arc<Self>, wire: WireProtocol) -> UpstreamSession {
        self.counter(wire).fetch_add(1, Ordering::Relaxed);
        UpstreamSession { counts: self, wire }
    }
}

// A manual switch or a new trust epoch must rebuild discovery state, but
// cannot end a successful stream. Only the listener owns the live index.
// Active policies cache the counter, never another candidate's credentials.
enum Binding {
    Fixed {
        host: Box<str>,
        endpoint: UpstreamAddress,
    },
    Adaptive(Hop, Class),
}

struct Entry {
    binding: Binding,
    counts: Arc<StreamCounts>,
}

#[derive(Default)]
pub(super) struct Sessions(RwLock<Vec<Entry>>);

impl Store {
    fn counters(
        &self,
        matches: impl Fn(&Binding) -> bool,
        create: impl FnOnce() -> Option<Binding>,
    ) -> Option<Arc<StreamCounts>> {
        let lookup = |paths: &[Entry]| {
            paths
                .iter()
                .find(|p| matches(&p.binding))
                .map(|p| p.counts.clone())
        };
        if let Some(counts) = lookup(&self.sessions.0.read()) {
            return Some(counts);
        }
        let binding = create()?;
        let mut paths = self.sessions.0.write();
        if let Some(counts) = lookup(&paths) {
            return Some(counts);
        }
        // Both cached candidates and in-flight reservations hold a reference.
        // Leave room for TCP, DNS, fixed addresses and a retiring set.
        paths.retain(|p| Arc::strong_count(&p.counts) > 1);
        if paths.len() >= 4 * MAX_HOPS {
            self.skipped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let counts = Arc::<StreamCounts>::default();
        paths.push(Entry {
            binding,
            counts: counts.clone(),
        });
        Some(counts)
    }

    /// Fixed ordinary dials supply a raw address. Parse it only on insertion.
    pub fn fixed_session(
        &self,
        host: &str,
        port: u16,
        wire: WireProtocol,
    ) -> Option<UpstreamSession> {
        let counts = self.counters(
            |key| matches!(key, Binding::Fixed { host: h, endpoint } if h.as_ref() == host && endpoint.port == port),
            || Some(Binding::Fixed {
                host: host.into(),
                endpoint: UpstreamAddress::from_host(host, port).ok()?,
            }),
        )?;
        Some(counts.open(wire))
    }

    pub(super) fn open_session(
        &self,
        path: &Candidate,
        class: Class,
        wire: WireProtocol,
    ) -> Option<UpstreamSession> {
        let slot = match class {
            Class::Tcp => &path.streams[0],
            Class::Dns => &path.streams[1],
            _ => return None,
        };
        if let Some(counts) = slot.get() {
            return Some(counts.clone().open(wire));
        }
        let counts = self.counters(
            |key| matches!(key, Binding::Adaptive(hop, service) if hop == &path.hop && *service == class),
            || Some(Binding::Adaptive(path.hop.clone(), class)),
        )?;
        Some(slot.get_or_init(|| counts).clone().open(wire))
    }

    /// Report each live counter once. Keep retired streams visible by
    /// address without adding their old endpoints to the candidate list.
    pub(super) fn project_sessions(&self, selections: &mut [Selection]) -> Vec<FixedStreams> {
        let mut fixed: Vec<FixedStreams> = Vec::new();
        for path in self.sessions.0.read().iter() {
            let Some(active) = path.counts.active() else {
                continue;
            };
            let endpoint = match &path.binding {
                Binding::Fixed { endpoint, .. } => endpoint,
                Binding::Adaptive(hop, class) => {
                    if let Some(candidate) = selections
                        .iter_mut()
                        .find(|s| s.graph_id.is_none() && s.service == *class)
                        .and_then(|s| s.candidates.iter_mut().find(|p| p.hop == *hop))
                    {
                        candidate.active = Some(active);
                        continue;
                    }
                    &hop.endpoint
                }
            };
            if let Some(row) = fixed.iter_mut().find(|r| r.endpoint == *endpoint) {
                row.active.v3 += active.v3;
                row.active.legacy += active.legacy;
            } else {
                fixed.push(FixedStreams {
                    endpoint: endpoint.clone(),
                    active,
                });
            }
        }
        fixed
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
