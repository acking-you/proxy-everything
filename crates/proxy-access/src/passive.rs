//! Existing ordered graphs keep their original checks, headers and ordering.
//! Attach quality history lazily to the exact live pin. No discovery request
//! or synthetic reachability proof is needed to observe a fixed session.
use std::sync::Arc;

use parking_lot::Mutex;
use proxy_core::config::runtime::access_epoch;
use proxy_core::secure_transport::{ProxyStream, WireProtocol};
use proxy_path_quality::Snapshot;

use super::{Candidate, Class, Hop, ObservationGuard, Plan, Store, Strategy};

struct History {
    epoch: u64,
    generation: u64,
    path: Arc<Candidate>,
}

impl History {
    fn valid(&self, generation: u64) -> bool {
        self.epoch == access_epoch() && self.generation == generation
    }
}

#[derive(Default)]
pub struct Passive(Mutex<Option<History>>);

impl std::fmt::Debug for Passive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passive").finish_non_exhaustive()
    }
}

impl Passive {
    pub fn clear(&self) {
        self.0.lock().take();
    }

    fn path(&self, hop: &Hop, plan: &Plan) -> Arc<Candidate> {
        let mut history = self.0.lock();
        if let Some(old) = &*history
            && old.valid(plan.generation)
        {
            return old.path.clone();
        }
        let path = Arc::new(Candidate::new(
            hop.clone(),
            Strategy {
                choice: None,
                minimum: None,
                baseline: false,
            },
            0,
        ));
        *history = Some(History {
            epoch: access_epoch(),
            generation: plan.generation,
            path: path.clone(),
        });
        path
    }

    pub fn snapshot(
        &self,
        store: &Store,
        generation: u64,
        class: Class,
        wire: WireProtocol,
    ) -> Option<Snapshot> {
        let slot = self.0.lock();
        let history = slot.as_ref().filter(|h| h.valid(generation))?;
        let info = history.path.info.lock();
        let channel = info.channels.get(&(class, wire))?;
        Some(channel.shared.gate.lock().snapshot(store.now()))
    }

    /// Record an original graph's successful selection without influencing
    /// routing. Call only after the original native handshake has succeeded.
    pub fn observe_fixed(
        &self,
        store: &Arc<Store>,
        hop: &Hop,
        host: &str,
        port: u16,
        stream: &ProxyStream,
    ) -> Option<ObservationGuard> {
        let plan = store.plan.load();
        let path = self.path(hop, &plan);
        let class = if port == 53 { Class::Dns } else { Class::Tcp };
        let wire = if stream.is_secure() {
            WireProtocol::V3
        } else {
            WireProtocol::Legacy
        };
        let target = store.target(host, port);
        let mut guard =
            ObservationGuard::reserve(store, &path, class, wire, Some(target), false).ok()??;
        guard.bind(stream.quic_connection());
        Some(guard)
    }
}
