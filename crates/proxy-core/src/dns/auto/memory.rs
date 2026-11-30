//! What earlier `auto` lookups learned about this network.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use moka::sync::Cache;
use tokio::time::Instant;

use super::Verdict;

/// How long a resolver sits out after it failed or stalled, doubling with
/// each consecutive strike. The cap bounds how long a network change goes
/// unnoticed.
pub(super) const BENCH_BASE: Duration = Duration::from_secs(30);
pub(super) const BENCH_CAP: Duration = Duration::from_secs(10 * 60);
const VERDICT_CAPACITY: u64 = 1024;
pub(super) const CLEAN_FOR: Duration = Duration::from_secs(10 * 60);
pub(super) const UNOBSERVED_FOR: Duration = Duration::from_secs(2 * 60);
pub(super) const INJECTED_FOR: Duration = Duration::from_secs(60);
/// The least time between two warnings of one kind; lookups repeat for as
/// long as the network stays the way it is.
pub(super) const NOTICE_EVERY: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Copy, Debug, Default)]
struct Health {
    strikes: u32,
    benched_until: Option<Instant>,
}

#[derive(Clone, Copy)]
pub(super) enum Notice {
    Injected,
    Corroborated,
    SystemFallback,
}

/// What earlier lookups learned about this network: which resolvers do not
/// answer here, and which names are being forged.
pub(crate) struct Memory {
    health: Mutex<Vec<Health>>,
    verdicts: Cache<String, (Verdict, Instant)>,
    notices: Mutex<[Option<Instant>; 3]>,
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section is a few assignments; none can leave the value
    // half-updated.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Memory {
    pub(crate) fn new() -> Self {
        Self {
            health: Mutex::new(Vec::new()),
            verdicts: Cache::builder().max_capacity(VERDICT_CAPACITY).build(),
            notices: Mutex::new([None; 3]),
        }
    }

    /// Resolvers to launch, in order, and the benched ones left out.
    /// `everyone` ignores the bench.
    pub(super) fn launch_order(
        &self,
        count: usize,
        now: Instant,
        everyone: bool,
    ) -> (VecDeque<usize>, Vec<usize>) {
        let health = lock(&self.health);
        let benched = |index: usize| {
            health
                .get(index)
                .and_then(|health| health.benched_until)
                .is_some_and(|until| now < until)
        };
        let (launch, sit_out): (Vec<usize>, Vec<usize>) =
            (0..count).partition(|index| everyone || !benched(*index));
        (launch.into(), sit_out)
    }

    pub(super) fn penalize(&self, index: usize, now: Instant) {
        let mut health = lock(&self.health);
        if health.len() <= index {
            health.resize(index + 1, Health::default());
        }
        let entry = health
            .get_mut(index)
            .expect("health was resized to cover index");
        entry.strikes = entry.strikes.saturating_add(1);
        let doublings = (entry.strikes - 1).min(16);
        let bench = BENCH_BASE.saturating_mul(1 << doublings).min(BENCH_CAP);
        entry.benched_until = Some(now + bench);
    }

    pub(super) fn reward(&self, index: usize) {
        if let Some(entry) = lock(&self.health).get_mut(index) {
            *entry = Health::default();
        }
    }

    pub(super) fn verdict(&self, name: &str, now: Instant) -> Option<Verdict> {
        let (verdict, until) = self.verdicts.get(name)?;
        (now < until).then_some(verdict)
    }

    pub(super) fn remember(&self, name: &str, verdict: &Verdict, now: Instant) {
        let keep = match verdict {
            Verdict::Clean { .. } => CLEAN_FOR,
            Verdict::Unobserved => UNOBSERVED_FOR,
            Verdict::Injected { .. } => INJECTED_FOR,
        };
        self.verdicts
            .insert(name.to_owned(), (verdict.clone(), now + keep));
    }

    /// Whether a warning of this kind is due, and if so counts it as given.
    pub(super) fn due(&self, notice: Notice, now: Instant) -> bool {
        let mut notices = lock(&self.notices);
        let last = &mut notices[notice as usize];
        if last.is_some_and(|last| now < last + NOTICE_EVERY) {
            return false;
        }
        *last = Some(now);
        true
    }
}
