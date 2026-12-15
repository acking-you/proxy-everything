use std::hash::BuildHasher;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use proxy_core::quic::ConnectionRef;
use proxy_core::secure_transport::WireProtocol;
use proxy_path_quality::{Observation, Quality, Reservation};

use super::{AccessError, Candidate, Channel, Class, Store};

impl Store {
    pub(super) fn target(&self, host: &str, port: u16) -> u64 {
        let name = host.trim_end_matches('.');
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            self.salt.hash_one((name.to_ascii_lowercase(), port))
        } else {
            self.salt.hash_one((name, port))
        }
    }
}

/// One decision, one quality vote. Cancellation and early errors release a
/// half-open trial without recording a synthetic timeout.
pub struct ObservationGuard {
    store: Arc<Store>,
    path: Arc<Candidate>,
    channel: Arc<Channel>,
    reservation: Option<Reservation>,
    // Only user traffic has a target. A controlled test can prove recovery
    // but must never keep the idle scheduler alive.
    target: Option<u64>,
    link: Option<Arc<usize>>,
    class: Class,
    wire: WireProtocol,
}

impl Drop for ObservationGuard {
    fn drop(&mut self) {
        self.store.slots.add_permits(1);
        if let Some(reservation) = self.reservation.take() {
            self.channel.gate.lock().cancel(reservation);
        }
        if self.target.is_some() {
            self.path
                .last_use
                .fetch_max(self.store.now(), Ordering::Release);
            self.channel.active.fetch_sub(1, Ordering::Release);
        }
    }
}

impl ObservationGuard {
    pub(super) fn reserve(
        store: &Arc<Store>,
        path: &Arc<Candidate>,
        class: Class,
        wire: WireProtocol,
        target: Option<u64>,
        enforce: bool,
    ) -> Result<Option<Self>, AccessError> {
        let channel = path.channel(class, wire);
        let mut gate = channel.gate.lock();
        let now = store.now();
        if enforce && !gate.eligible(now) {
            return Err(AccessError::Unavailable);
        }
        let Ok(slot) = store.slots.try_acquire() else {
            store.skipped.fetch_add(1, Ordering::Relaxed);
            return if enforce && gate.quality(now) == Quality::HalfOpen {
                Err(AccessError::Unavailable)
            } else {
                Ok(None)
            };
        };
        let Some(reservation) = gate.reserve(now) else {
            return Ok(None);
        };
        drop(gate);
        if target.is_some() {
            channel.active.fetch_add(1, Ordering::Relaxed);
        }
        let guard = Self {
            store: store.clone(),
            path: path.clone(),
            channel,
            reservation: Some(reservation),
            target,
            link: None,
            class,
            wire,
        };
        // The guard already owns the store that holds the semaphore. Transfer
        // one permit to its Drop only after every fallible reservation succeeds.
        slot.forget();
        Ok(Some(guard))
    }

    pub(super) fn bind(&mut self, link: Option<ConnectionRef>) {
        let Some(link) = link else {
            return;
        };
        let mut info = self.path.info.lock();
        let key = (self.class, self.wire);
        if !info
            .channels
            .get(&key)
            .is_some_and(|c| Arc::ptr_eq(&c.shared, &self.channel))
        {
            return;
        }
        let id = link.id();
        if info.link.as_ref().map(ConnectionRef::id) != Some(id) {
            for channel in info.channels.values_mut() {
                channel.detach();
            }
            info.link = Some(link);
            info.last_sequence = 0;
            info.next_sample = Some(tokio::time::Instant::now() + super::checks::SAMPLE_INTERVAL);
            self.store.changed.notify_one();
        }
        self.link = info.channels.get_mut(&key).map(|c| c.attach(id));
    }

    pub fn class(&self) -> Class {
        self.class
    }

    pub fn success(self, elapsed_ms: u64) {
        self.finish(Observation::Success { elapsed_ms });
    }

    pub fn timeout(self, connection_closed: bool) {
        let Some(target) = self.target else {
            return;
        };
        let event = Observation::Timeout {
            target,
            connection_close: self.link.as_deref().copied().filter(|_| connection_closed),
        };
        self.finish(event);
    }

    /// An authenticated frame failed validation. Retire just the current
    /// binding. A late stream from a replaced proof cannot revoke its successor.
    pub fn invalid_record(self) {
        let mut info = self.path.info.lock();
        if info
            .channels
            .get(&(self.class, self.wire))
            .is_some_and(|c| Arc::ptr_eq(&c.shared, &self.channel))
        {
            info.reject_identity(self.store.now());
            self.store.seq.fetch_add(1, Ordering::Release);
            tracing::warn!(node=%self.path.hop.node_id, carrier=?self.path.hop.endpoint.carrier,
                "invalid upstream record, retired access proof");
        }
    }

    pub fn stalled(self) {
        if let Some(target) = self.target {
            self.finish(Observation::Stalled { target });
        }
    }

    pub(super) fn finish(mut self, event: Observation) {
        // Serialize a weak event with connection replacement. Checking before
        // taking the gate would let an old connection vote on the new link.
        let info = matches!(event, Observation::Stalled { .. }).then(|| self.path.info.lock());
        if let (Some(info), Some(token)) = (&info, &self.link)
            && (info.link.as_ref().map(ConnectionRef::id) != Some(**token)
                || !info
                    .channels
                    .get(&(self.class, self.wire))
                    .and_then(|c| c.link.as_ref())
                    .is_some_and(|current| Arc::ptr_eq(current, token)))
        {
            return;
        }
        let Some(ticket) = self.reservation.take() else {
            return;
        };
        let mut gate = self.channel.gate.lock();
        let now = self.store.now();
        let before = gate.quality(now);
        let jitter = if before == Quality::HalfOpen {
            rand::random_range(0..=3000)
        } else {
            0
        };
        gate.finish(ticket, now, event, jitter);
        let after = gate.quality(now);
        drop(gate);
        drop(info);
        self.store.seq.fetch_add(1, Ordering::Relaxed);
        if before != after {
            tracing::info!(node=%self.path.hop.node_id, carrier=?self.path.hop.endpoint.carrier,
                service=?self.class, ?before, ?after, "forwarding quality changed");
        }
        if (after == Quality::Degraded && before != after)
            || matches!(event, Observation::Stalled { .. })
        {
            self.path.recheck.store(true, Ordering::Release);
            self.store.changed.notify_one();
        }
    }
}
