//! Forwarding quality for one endpoint, service and wire version. All times
//! are monotonic milliseconds supplied by the owner. A control Pong cannot
//! enter this state machine.
use std::collections::VecDeque;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

const VOTE_MS: u64 = 15_000;
const SAMPLE_MS: u64 = 60_000;
const SIGNAL_MS: u64 = 5_000;
const PROOF_GAP_MS: u64 = 2_000;
const LIMIT: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Downlink {
    pub seq: u64,
    pub window_ms: u32,
    pub age_ms: u32,
    pub sent: u64,
    pub lost: u64,
    pub congestion_events: u64,
    pub cwnd_bytes: u32,
    pub mtu_bytes: u16,
    pub rtt_ms: u32,
}

impl Downlink {
    pub fn valid(self) -> bool {
        self.mtu_bytes != 0
            && [self.seq, self.sent, self.lost, self.congestion_events]
                .into_iter()
                .all(|v| v < 1 << 53)
    }

    /// Loss declarations can refer to packets sent before this window.
    pub fn congested(self, control_ms: u64) -> bool {
        self.valid()
            && (4000..=6000).contains(&self.window_ms)
            && control_ms.saturating_add(u64::from(self.age_ms)) <= 3000
            && self.sent >= 32
            && self.lost <= self.sent
            && 100 * self.lost >= 8 * self.sent
            && self.congestion_events >= 2
            && self.cwnd_bytes <= 6 * u32::from(self.mtu_bytes)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Quality {
    Healthy,
    #[default]
    Unknown,
    Degraded,
    Isolated,
    HalfOpen,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub quality: Quality,
    pub failures: usize,
    pub distinct_targets: usize,
    pub retry_in_ms: Option<u64>,
    pub congested: bool,
    pub trial_pending: bool,
    pub samples: usize,
    pub timeouts: usize,
    pub p90_ms: Option<u64>,
}

impl Snapshot {
    /// Only compare like traffic over a complete observation interval.
    pub fn beats(self, incumbent: Self, minimum: usize) -> bool {
        if self.samples < minimum || incumbent.samples < minimum || minimum == 0 {
            return false;
        }
        let losses = self.timeouts as u128 * incumbent.samples as u128;
        let baseline = incumbent.timeouts as u128 * self.samples as u128;
        let improvement = baseline.saturating_sub(losses);
        improvement.saturating_mul(10) >= self.samples as u128 * incumbent.samples as u128
            || (losses <= baseline
                && matches!((self.p90_ms, incumbent.p90_ms), (Some(a), Some(b)) if b > 0 && u128::from(a) * 4 <= u128::from(b) * 3))
    }
}

#[derive(Debug)]
struct Vote {
    at: u64,
    target: u64,
    connection_close: Option<usize>,
    relied_on_signal: bool,
}

#[derive(Debug)]
struct Sample {
    at: u64,
    elapsed_ms: Option<u64>,
}

/// A reservation consumes at most one outcome. The owner releases unused
/// reservations on cancellation. Epochs invalidate old streams after isolation.
#[derive(Debug)]
pub struct Reservation(Epoch);

// Keep an optional, single-use reservation one word wide in every stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Epoch(NonZeroU64);

impl Default for Epoch {
    fn default() -> Self {
        Self(NonZeroU64::MIN)
    }
}

impl Epoch {
    fn advance(&mut self) {
        self.0 = self.0.checked_add(1).unwrap_or(NonZeroU64::MIN);
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Observation {
    Success {
        elapsed_ms: u64,
    },
    /// Verified fixed-size sample. Its latency belongs to a separate series.
    Verified,
    /// The owner must exclude upload, application cancellation and local backpressure.
    Timeout {
        target: u64,
        connection_close: Option<usize>,
    },
    /// Opaque stream with no application progress. Never counts without
    /// independent corroboration on this exact path.
    Stalled {
        target: u64,
    },
}

#[derive(Debug, Default)]
pub struct Gate {
    state: Quality,
    epoch: Epoch,
    until: u64,
    backoff: u8,
    reserved: bool,
    proof: Option<u64>,
    last_bad: Option<u64>,
    last_sample: Option<u64>,
    signal: Option<u64>,
    corroboration: Option<u64>,
    pending: VecDeque<(u64, u64)>,
    votes: VecDeque<Vote>,
    samples: VecDeque<Sample>,
}

fn recent(now: u64, start: Option<u64>, span: u64) -> bool {
    start.is_some_and(|t| now.saturating_sub(t) < span)
}

fn push<T>(queue: &mut VecDeque<T>, value: T) {
    if queue.len() == LIMIT {
        queue.pop_front();
    }
    queue.push_back(value);
}

impl Gate {
    pub fn quality(&self, now: u64) -> Quality {
        match self.state {
            Quality::Isolated if now >= self.until => Quality::HalfOpen,
            Quality::Healthy | Quality::Degraded if !recent(now, self.last_sample, SAMPLE_MS) => {
                Quality::Unknown
            }
            other => other,
        }
    }

    pub fn eligible(&self, now: u64) -> bool {
        match self.quality(now) {
            Quality::Isolated => false,
            Quality::HalfOpen => !self.reserved && !recent(now, self.proof, PROOF_GAP_MS),
            Quality::Healthy | Quality::Unknown | Quality::Degraded => true,
        }
    }

    fn advance(&mut self, now: u64) {
        let current = self.quality(now);
        if current != self.state {
            self.state = current;
            self.proof = None;
            self.reset_connection();
            self.last_bad = None;
            self.votes.clear();
            self.samples.clear();
        }
        self.pending
            .retain(|(at, _)| recent(now, Some(*at), SIGNAL_MS));
        self.votes.retain(|v| recent(now, Some(v.at), VOTE_MS));
        self.samples.retain(|s| recent(now, Some(s.at), SAMPLE_MS));
        if !recent(now, self.proof, SAMPLE_MS) {
            self.proof = None;
        }
    }

    pub fn reserve(&mut self, now: u64) -> Option<Reservation> {
        self.advance(now);
        if !self.eligible(now) {
            return None;
        }
        self.reserved = self.state == Quality::HalfOpen;
        Some(Reservation(self.epoch))
    }

    pub fn cancel(&mut self, ticket: Reservation) {
        if self.epoch == ticket.0 {
            self.reserved = false;
        }
    }

    pub fn awaiting_evidence(&self, now: u64) -> bool {
        self.pending
            .back()
            .is_some_and(|(at, _)| recent(now, Some(*at), SIGNAL_MS))
    }

    /// Never use another physical connection's report to confirm a weak stall.
    pub fn reset_connection(&mut self) {
        self.pending.clear();
        self.signal = None;
        self.corroboration = None;
    }

    /// A sender report alone can prompt a recheck, never an isolation.
    pub fn congestion(&mut self, now: u64, jitter_ms: u64) {
        self.advance(now);
        if self.state == Quality::Isolated {
            return;
        }
        self.signal = Some(now);
        self.last_bad = Some(now);
        self.last_sample = Some(now);
        self.proof = None;
        if self.state != Quality::HalfOpen {
            self.state = Quality::Degraded;
        }
        self.corroborate(now, jitter_ms);
    }

    /// Independent forwarding evidence can arrive just after a stall timer.
    /// Keep its original second for deduplication and the cross-second rule.
    pub fn corroborate(&mut self, now: u64, jitter_ms: u64) {
        self.advance(now);
        if self.state == Quality::Isolated {
            return;
        }
        self.corroboration = Some(now);
        while let Some((at, target)) = self.pending.pop_front() {
            self.record(at, target, None, true);
        }
        if !self.votes.is_empty() {
            self.evaluate(now, jitter_ms);
        }
    }

    pub fn finish(&mut self, ticket: Reservation, now: u64, event: Observation, jitter_ms: u64) {
        self.advance(now);
        if ticket.0 != self.epoch || self.state == Quality::Isolated {
            return;
        }
        self.reserved = false;
        let (target, close, weak) = match event {
            Observation::Success { .. } | Observation::Verified => {
                self.last_sample = Some(now);
                if let Observation::Success { elapsed_ms } = event {
                    push(
                        &mut self.samples,
                        Sample {
                            at: now,
                            elapsed_ms: Some(elapsed_ms),
                        },
                    );
                }
                match self.state {
                    Quality::Degraded | Quality::HalfOpen => {
                        let first = *self.proof.get_or_insert(now);
                        if now.saturating_sub(first) >= PROOF_GAP_MS
                            && !recent(now, self.last_bad, SIGNAL_MS)
                        {
                            self.state = Quality::Healthy;
                            self.backoff = 0;
                            self.votes.clear();
                            self.reset_connection();
                            self.proof = None;
                        }
                    }
                    Quality::Unknown | Quality::Healthy => self.state = Quality::Healthy,
                    Quality::Isolated => {}
                }
                return;
            }
            Observation::Timeout {
                target,
                connection_close,
            } => (target, connection_close, false),
            Observation::Stalled { target } => {
                if !recent(now, self.corroboration, SIGNAL_MS) {
                    if !self
                        .pending
                        .iter()
                        .any(|(at, t)| *t == target && *at / 1000 == now / 1000)
                    {
                        push(&mut self.pending, (now, target));
                    }
                    return;
                }
                (target, None, true)
            }
        };
        if self.record(now, target, close, weak) {
            if weak {
                self.evaluate(now, jitter_ms);
            } else {
                self.corroborate(now, jitter_ms);
            }
        }
    }

    fn record(&mut self, now: u64, target: u64, close: Option<usize>, weak: bool) -> bool {
        if self.votes.iter().any(|v| {
            (v.target == target && v.at / 1000 == now / 1000)
                || (close.is_some() && v.connection_close == close)
        }) {
            return false;
        }
        self.last_bad = Some(self.last_bad.unwrap_or_default().max(now));
        self.last_sample = Some(self.last_sample.unwrap_or_default().max(now));
        self.proof = None;
        push(
            &mut self.votes,
            Vote {
                at: now,
                target,
                connection_close: close,
                relied_on_signal: weak,
            },
        );
        push(
            &mut self.samples,
            Sample {
                at: now,
                elapsed_ms: None,
            },
        );
        true
    }

    fn evaluate(&mut self, now: u64, jitter_ms: u64) {
        let repeated = self.votes.len() >= 3
            && self.votes.front().is_some_and(|first| {
                self.votes.iter().any(|v| v.target != first.target)
                    && (self.votes.iter().any(|v| v.at / 1000 != first.at / 1000)
                        || (recent(now, self.signal, SIGNAL_MS)
                            && !self.votes.iter().any(|v| v.relied_on_signal)))
            });
        if self.state == Quality::HalfOpen || repeated {
            let cooldown = 30_000u64 << self.backoff;
            self.until = now.saturating_add(
                cooldown
                    + if self.backoff == 0 {
                        0
                    } else {
                        jitter_ms.min(3000)
                    },
            );
            self.backoff = (self.backoff + 1).min(2);
            self.epoch.advance();
            self.state = Quality::Isolated;
            self.reserved = false;
            self.proof = None;
        } else if self.votes.len() >= 2 {
            self.state = Quality::Degraded;
        }
    }

    pub fn snapshot(&self, now: u64) -> Snapshot {
        self.recent_snapshot(now, SAMPLE_MS)
    }

    pub fn recent_snapshot(&self, now: u64, window: u64) -> Snapshot {
        let mut targets = [0; LIMIT];
        let mut distinct_targets = 0;
        let mut failures = 0;
        for v in self
            .votes
            .iter()
            .filter(|v| recent(now, Some(v.at), VOTE_MS))
        {
            failures += 1;
            if !targets[..distinct_targets].contains(&v.target) {
                targets[distinct_targets] = v.target;
                distinct_targets += 1;
            }
        }
        let mut durations = [0; LIMIT];
        let mut successes = 0;
        let mut timeouts = 0;
        for s in self
            .samples
            .iter()
            .filter(|s| recent(now, Some(s.at), window.min(SAMPLE_MS)))
        {
            if let Some(elapsed) = s.elapsed_ms {
                durations[successes] = elapsed;
                successes += 1;
            } else {
                timeouts += 1;
            }
        }
        let p90_ms = (successes > 0).then(|| {
            let index = (successes * 9).div_ceil(10) - 1;
            *durations[..successes].select_nth_unstable(index).1
        });
        Snapshot {
            quality: self.quality(now),
            failures,
            distinct_targets,
            retry_in_ms: (self.until > now).then(|| self.until - now),
            congested: recent(now, self.signal, SIGNAL_MS),
            trial_pending: self.reserved,
            samples: successes + timeouts,
            timeouts,
            p90_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observe(gate: &mut Gate, now: u64, event: Observation) {
        let ticket = gate.reserve(now).expect("eligible");
        gate.finish(ticket, now, event, 0);
    }
    fn timeout(target: u64) -> Observation {
        Observation::Timeout {
            target,
            connection_close: None,
        }
    }
    const SUCCESS: Observation = Observation::Success { elapsed_ms: 100 };

    #[test]
    fn isolation_survives_late_success_and_recovery_is_serial_and_cancellable() {
        let mut g = Gate::default();
        let late = g.reserve(0).unwrap();
        observe(&mut g, 0, timeout(1));
        observe(&mut g, 500, SUCCESS);
        observe(&mut g, 1000, timeout(2));
        assert_eq!(g.quality(1000), Quality::Degraded);
        observe(&mut g, 2000, timeout(1));
        g.finish(late, 4000, SUCCESS, 0);
        assert_eq!(g.snapshot(4000).retry_in_ms, Some(28_000));
        assert!(g.reserve(31_999).is_none());
        let trial = g.reserve(32_000).unwrap();
        assert!(g.reserve(32_000).is_none());
        g.cancel(trial);
        observe(&mut g, 33_000, SUCCESS);
        assert!(g.reserve(34_999).is_none());
        observe(&mut g, 35_000, timeout(2));
        assert_eq!(g.snapshot(35_000).retry_in_ms, Some(60_000));
        observe(&mut g, 95_000, timeout(1));
        assert_eq!(g.snapshot(95_000).retry_in_ms, Some(120_000));
        observe(&mut g, 215_000, SUCCESS);
        observe(&mut g, 217_000, SUCCESS);
        assert_eq!(g.quality(217_000), Quality::Healthy);
        assert_eq!(g.snapshot(217_000).failures, 0);
        assert_eq!(g.quality(277_000), Quality::Unknown);
    }

    #[test]
    fn late_or_unrelated_corroboration_cannot_promote_a_weak_stall() {
        let mut g = Gate::default();
        observe(&mut g, 0, Observation::Stalled { target: 1 });
        g.reset_connection();
        g.congestion(1000, 0);
        assert_eq!(g.snapshot(1000).failures, 0);
        g.reset_connection();
        observe(&mut g, 2000, Observation::Stalled { target: 2 });
        g.corroborate(7000, 0);
        assert_eq!(g.snapshot(7000).failures, 0);
        observe(&mut g, 7100, Observation::Stalled { target: 3 });
        assert_eq!(g.snapshot(7100).failures, 1);
        let mut g = Gate::default();
        for i in 0..3 {
            observe(&mut g, i * 1000, Observation::Stalled { target: i });
        }
        g.corroborate(3000, 0);
        assert_eq!(g.quality(3000), Quality::Isolated);
    }

    #[test]
    fn one_outage_and_one_target_do_not_evict_a_node() {
        let mut g = Gate::default();
        for i in 0..15 {
            observe(
                &mut g,
                i * 100,
                Observation::Timeout {
                    target: i,
                    connection_close: Some(9),
                },
            );
        }
        assert_eq!(g.snapshot(1500).failures, 1);
        for i in 2..8 {
            observe(&mut g, i * 1000, timeout(0));
            observe(&mut g, i * 1000, timeout(0));
        }
        assert_eq!(g.snapshot(7000).failures, 7);
        assert_eq!(g.snapshot(7000).distinct_targets, 1);
        observe(&mut g, 22_000, timeout(2));
        assert_eq!(g.snapshot(22_000).failures, 1);
        observe(&mut g, 24_000, SUCCESS);
        observe(&mut g, 27_000, SUCCESS);
        assert_eq!(g.quality(27_000), Quality::Healthy);
        assert_eq!(g.snapshot(27_000).p90_ms, Some(100));
    }

    #[test]
    fn weak_stalls_need_a_recent_signal_and_an_independent_time_bucket() {
        let mut g = Gate::default();
        for target in 0..3 {
            observe(&mut g, 0, Observation::Stalled { target });
        }
        assert_eq!(g.snapshot(0).failures, 0);
        g.congestion(1000, 0);
        assert_eq!(g.snapshot(1000).failures, 3);
        assert_eq!(g.quality(1000), Quality::Degraded);
        observe(&mut g, 2000, Observation::Stalled { target: 0 });
        assert_eq!(g.quality(2000), Quality::Isolated);
        let mut g = Gate::default();
        for i in 0..3 {
            observe(&mut g, 0, timeout(i));
        }
        assert_eq!(g.quality(0), Quality::Degraded);
        g.congestion(500, 0);
        assert_eq!(g.quality(500), Quality::Isolated);
    }
}
