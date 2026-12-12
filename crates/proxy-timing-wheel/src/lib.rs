//! Monotonic, keyed deadlines for the proxy's background work.
//!
//! The caller supplies integral ticks. Each key has at most one ticket. Buckets
//! are indexed by six bits at each level and cascaded on wrap. A suspended
//! machine skips missed ticks in one bounded pass over the resident tickets.
use std::collections::HashMap;
use std::hash::Hash;

const BITS: u32 = 6;
const WIDTH: u64 = 1 << BITS;
const LEVELS: usize = 3;

#[derive(Clone, Copy)]
struct Deadline {
    tick: u64,
    sequence: u64,
}

type Bucket<K> = HashMap<K, Deadline>;

pub struct TimingWheel<K> {
    now: u64,
    sequence: u64,
    slots: Box<[Bucket<K>]>,
    locations: HashMap<K, usize>,
}

impl<K: Eq + Hash + Clone> TimingWheel<K> {
    pub fn new(now: u64) -> Self {
        Self {
            now,
            sequence: 0,
            slots: std::iter::repeat_with(HashMap::new)
                .take(LEVELS * WIDTH as usize)
                .collect(),
            locations: HashMap::new(),
        }
    }

    /// Replace any previous deadline. Already-due work runs on the next tick.
    pub fn schedule(&mut self, key: K, tick: u64) {
        self.cancel(&key);
        self.sequence = self.sequence.wrapping_add(1);
        self.insert(
            key,
            Deadline {
                tick: tick.max(self.now.saturating_add(1)),
                sequence: self.sequence,
            },
        );
    }

    pub fn deadline(&self, key: &K) -> Option<u64> {
        let slot = self.locations.get(key)?;
        self.slots.get(*slot)?.get(key).map(|d| d.tick)
    }

    pub fn cancel(&mut self, key: &K) {
        if let Some(slot) = self.locations.remove(key) {
            self.slots[slot].remove(key);
        }
    }

    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            slot.clear();
        }
        self.locations.clear();
    }

    fn index(tick: u64, level: usize) -> usize {
        // Level is always in 0..LEVELS. The low six bits address its bucket.
        level * WIDTH as usize + ((tick >> (level as u32 * BITS)) & (WIDTH - 1)) as usize
    }

    fn insert(&mut self, key: K, deadline: Deadline) {
        let distance = deadline.tick.saturating_sub(self.now);
        let level = if distance < WIDTH {
            0
        } else if distance < WIDTH * WIDTH {
            1
        } else {
            2
        };
        let index = Self::index(deadline.tick, level);
        self.locations.insert(key.clone(), index);
        self.slots[index].insert(key, deadline);
    }

    fn drain(&mut self, index: usize, due: &mut Vec<(K, Deadline)>) {
        let entries = std::mem::take(&mut self.slots[index]);
        for (key, deadline) in entries {
            if deadline.tick <= self.now {
                self.locations.remove(&key);
                due.push((key, deadline));
            } else {
                self.insert(key, deadline);
            }
        }
    }

    /// Emit each expired key once, ordered by deadline then original enqueue order.
    pub fn advance(&mut self, now: u64) -> impl Iterator<Item = K> + use<K> {
        let mut due = Vec::new();
        if now.saturating_sub(self.now) >= WIDTH {
            self.now = now;
            // Rebucket future deadlines only after the scan, so they cannot
            // be visited twice or land in a slot already passed by the cursor.
            let pending: Vec<_> = self.slots.iter_mut().flat_map(HashMap::drain).collect();
            self.locations.clear();
            for (key, deadline) in pending {
                if deadline.tick <= now {
                    due.push((key, deadline));
                } else {
                    self.insert(key, deadline);
                }
            }
        } else {
            while self.now < now {
                self.now += 1;
                if self.now.is_multiple_of(WIDTH * WIDTH) {
                    self.drain(Self::index(self.now, 2), &mut due);
                }
                if self.now.is_multiple_of(WIDTH) {
                    self.drain(Self::index(self.now, 1), &mut due);
                }
                self.drain(Self::index(self.now, 0), &mut due);
            }
        }
        due.sort_unstable_by_key(|(_, d)| (d.tick, d.sequence));
        due.into_iter().map(|(key, _)| key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping_replacement_and_suspend_match_a_sorted_reference() {
        let mut wheel = TimingWheel::new(0);
        let mut expected = Vec::new();
        for (key, tick) in [1, 64, 64, 65, 4096, 4097, 8194, 310_000]
            .into_iter()
            .enumerate()
        {
            wheel.schedule(key, tick);
            expected.push((tick, key));
        }
        wheel.cancel(&0);
        wheel.schedule(3, 4096);
        expected.retain(|(_, k)| !matches!(*k, 0 | 3));
        expected.push((4096, 3));
        expected.sort_by_key(|e| e.0);
        for now in (1..=4100).chain([5100, 300_000, 310_000, 310_000]) {
            let n = expected.partition_point(|(tick, _)| *tick <= now);
            assert!(wheel.advance(now).eq(expected.drain(..n).map(|(_, k)| k)));
        }
        assert!(expected.is_empty());
    }
}
