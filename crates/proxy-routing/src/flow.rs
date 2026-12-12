//! Per-graph counters follow the exact pin across edits. Health can be shared
//! across graphs, but a successful stream belongs to just one of them.
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;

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
    /// Successful stream selections in the current and previous 59 seconds.
    pub routes_60s: u64,
}

#[derive(Debug)]
pub(super) struct Flow {
    active: AtomicU64,
    // Keep the second and count in one word so a delayed writer cannot
    // reset a newer bucket. A profile's monotonic epoch spans 136 years.
    seconds: [AtomicU64; WINDOW],
}

impl Default for Flow {
    fn default() -> Self {
        Self {
            active: AtomicU64::new(0),
            seconds: [const { AtomicU64::new(0) }; WINDOW],
        }
    }
}

impl Flow {
    pub fn open(&self, now_ms: u64) {
        self.active.fetch_add(1, Relaxed);
        let second = now_ms / 1000;
        let slot = &self.seconds[(second % WINDOW as u64) as usize];
        let _ = slot.try_update(Relaxed, Relaxed, |word| match (word >> 32).cmp(&second) {
            std::cmp::Ordering::Less => Some((second << 32) | 1),
            std::cmp::Ordering::Equal if word as u32 != u32::MAX => Some(word + 1),
            _ => None,
        });
    }

    pub fn close(&self) {
        self.active.fetch_sub(1, Relaxed);
    }

    pub fn snapshot(&self, hop: &Hop, now_ms: u64) -> Option<HopFlow> {
        let active_connections = self.active.load(Relaxed);
        let second = now_ms / 1000;
        let routes_60s = self
            .seconds
            .iter()
            .map(|slot| slot.load(Relaxed))
            .filter(|word| second.saturating_sub(word >> 32) < WINDOW as u64)
            .map(|word| u64::from(word as u32))
            .sum();
        (active_connections != 0 || routes_60s != 0).then(|| HopFlow {
            hop: hop.clone(),
            active_connections,
            routes_60s,
        })
    }
}
