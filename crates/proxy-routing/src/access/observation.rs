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
    target: u64,
    link_id: Option<usize>,
    class: Class,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for ObservationGuard {
    fn drop(&mut self) {
        if let Some(reservation) = self.reservation.take() {
            self.channel.gate.lock().cancel(reservation);
        }
        self.channel.active.fetch_sub(1, Ordering::Relaxed);
        self.path
            .last_use
            .fetch_max(self.store.now(), Ordering::Release);
    }
}

impl ObservationGuard {
    pub(super) fn reserve(
        store: &Arc<Store>,
        path: &Arc<Candidate>,
        class: Class,
        wire: WireProtocol,
        target: u64,
        enforce: bool,
    ) -> Result<Option<Self>, AccessError> {
        let channel = path.channel(class, wire);
        let mut gate = channel.gate.lock();
        let now = store.now();
        if enforce && !gate.eligible(now) {
            return Err(AccessError::Unavailable);
        }
        let Ok(slot) = store.slots.clone().try_acquire_owned() else {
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
        channel.active.fetch_add(1, Ordering::Relaxed);
        Ok(Some(Self {
            store: store.clone(),
            path: path.clone(),
            channel,
            reservation: Some(reservation),
            target,
            link_id: None,
            class,
            _slot: slot,
        }))
    }

    pub(super) fn bind(&mut self, link: Option<ConnectionRef>) {
        let Some(link) = link else {
            return;
        };
        let mut info = self.path.info.lock();
        self.link_id = Some(link.id());
        if info.link.as_ref().map(ConnectionRef::id) != self.link_id {
            for channel in info.channels.values() {
                channel.gate.lock().reset_connection();
            }
            info.link = Some(link);
            info.last_sequence = 0;
            info.next_sample = self.store.now() + super::checks::SAMPLE_MS;
            self.store.changed.notify_one();
        }
    }

    pub fn class(&self) -> Class {
        self.class
    }

    pub fn success(self, elapsed_ms: u64) {
        self.finish(Observation::Success { elapsed_ms });
    }

    pub fn timeout(self, connection_closed: bool) {
        let event = Observation::Timeout {
            target: self.target,
            connection_close: self.link_id.filter(|_| connection_closed),
        };
        self.finish(event);
    }

    /// An authenticated frame failed validation. Retire just the current
    /// binding. A late stream from a replaced proof cannot revoke its successor.
    pub fn invalid_record(self) {
        let mut info = self.path.info.lock();
        if info
            .channels
            .values()
            .any(|c| Arc::ptr_eq(c, &self.channel))
        {
            info.reject_identity(self.store.now());
            self.store.seq.fetch_add(1, Ordering::Release);
            tracing::warn!(node=%self.path.hop.node_id, carrier=?self.path.hop.endpoint.carrier,
                "invalid upstream record, retired access proof");
        }
    }

    pub fn stalled(self) {
        let event = Observation::Stalled {
            target: self.target,
        };
        self.finish(event);
    }

    pub(super) fn finish(mut self, event: Observation) {
        // Serialize a weak event with connection replacement. Checking before
        // taking the gate would let an old connection vote on the new link.
        let info = matches!(event, Observation::Stalled { .. }).then(|| self.path.info.lock());
        if let Some(info) = &info
            && self.link_id.is_some()
            && self.link_id != info.link.as_ref().map(ConnectionRef::id)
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
