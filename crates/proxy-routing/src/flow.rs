//! Per-graph counters follow the exact pin across edits. Health can be shared
//! across graphs, but a successful stream belongs to just one of them.
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;

use proxy_core::secure_transport::WireProtocol;
use serde::Serialize;

use super::Hop;

const WINDOW: usize = 60;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize)]
pub struct HopFlow {
    #[serde(flatten)]
    pub hop: Hop,
    /// Selected streams that are still open, including older streams.
    pub active_connections: u64,
    /// Actual open sessions, even when a refresh has changed the preferred wire.
    pub active_v3: u64,
    pub active_legacy: u64,
    /// Successful stream selections in the current and previous 59 seconds.
    pub routes_60s: u64,
    /// At least one successful selection in this or the previous two
    /// one-second buckets, including streams shorter than a UI poll.
    pub recent_selection: bool,
}

#[derive(Debug)]
pub(super) struct Flow {
    active: [AtomicU64; 3],
    // Keep the second and count in one word so a delayed writer cannot
    // reset a newer bucket. A profile's monotonic epoch spans 136 years.
    seconds: [AtomicU64; WINDOW],
}

impl Default for Flow {
    fn default() -> Self {
        Self {
            active: [const { AtomicU64::new(0) }; 3],
            seconds: [const { AtomicU64::new(0) }; WINDOW],
        }
    }
}

impl Flow {
    fn counter(&self, wire: Option<WireProtocol>) -> &AtomicU64 {
        match wire {
            Some(WireProtocol::V3) => &self.active[0],
            Some(WireProtocol::Legacy) => &self.active[1],
            None => &self.active[2],
        }
    }

    pub fn open(&self, now_ms: u64, wire: Option<WireProtocol>) {
        self.counter(wire).fetch_add(1, Relaxed);
        let second = now_ms / 1000;
        let slot = &self.seconds[(second % WINDOW as u64) as usize];
        let _ = slot.try_update(Relaxed, Relaxed, |word| match (word >> 32).cmp(&second) {
            std::cmp::Ordering::Less => Some((second << 32) | 1),
            std::cmp::Ordering::Equal if word as u32 != u32::MAX => Some(word + 1),
            _ => None,
        });
    }

    pub fn close(&self, wire: Option<WireProtocol>) {
        self.counter(wire).fetch_sub(1, Relaxed);
    }

    pub fn snapshot(&self, hop: &Hop, now_ms: u64) -> Option<HopFlow> {
        let [active_v3, active_legacy, unknown] = self.active.each_ref().map(|n| n.load(Relaxed));
        let active_connections = active_v3 + active_legacy + unknown;
        let second = now_ms / 1000;
        // Read each bucket once. An extra write on every stream would be
        // wasteful when no traffic view is open.
        let mut routes_60s = 0;
        let mut recent_selection = false;
        for slot in &self.seconds {
            let word = slot.load(Relaxed);
            let age = second.saturating_sub(word >> 32);
            if age < WINDOW as u64 {
                let count = u64::from(word as u32);
                routes_60s += count;
                recent_selection |= age < 3 && count != 0;
            }
        }
        (active_connections != 0 || routes_60s != 0).then(|| HopFlow {
            hop: hop.clone(),
            active_connections,
            active_v3,
            active_legacy,
            routes_60s,
            recent_selection,
        })
    }
}
