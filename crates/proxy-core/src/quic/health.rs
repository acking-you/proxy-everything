//! Connection-level liveness, independent of application response deadlines.
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use proxy_path_quality::Downlink;
use quinn::{Connection, ConnectionError, ConnectionStats, FrameStats, Side};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const HISTORY_LEN: usize = 6;
const ACK_RECHECK_AFTER: Duration = Duration::from_secs(2);
const ACK_STALL_TIMEOUT: Duration = Duration::from_secs(10);
static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

fn ack_eliciting_frames(frames: &FrameStats) -> u64 {
    // All QUIC frames except ACK, PADDING and CONNECTION_CLOSE elicit ACKs.
    // In particular, Quinn's PTO probes can contain only IMMEDIATE_ACK, with
    // neither a retransmitted STREAM nor PING, even during a one-way black hole.
    [
        frames.ack_frequency,
        frames.crypto,
        frames.data_blocked,
        frames.datagram,
        u64::from(frames.handshake_done),
        frames.immediate_ack,
        frames.max_data,
        frames.max_stream_data,
        frames.max_streams_bidi,
        frames.max_streams_uni,
        frames.new_connection_id,
        frames.new_token,
        frames.path_challenge,
        frames.path_response,
        frames.ping,
        frames.reset_stream,
        frames.retire_connection_id,
        frames.stream_data_blocked,
        frames.streams_blocked_bidi,
        frames.streams_blocked_uni,
        frames.stop_sending,
        frames.stream,
    ]
    .into_iter()
    .fold(0, u64::wrapping_add)
}

pub(super) struct Health {
    pub id: usize,
    pub isolated: CancellationToken,
    pub released: CancellationToken,
    pub faulted: AtomicBool,
    ack_delayed: AtomicBool,
    side: Side,
    local_addr: Option<SocketAddr>,
    started: Instant,
    progress: Mutex<Progress>,
}

type Reading = (Instant, quinn::PathStats);

#[derive(Default)]
struct Window {
    path: Option<SocketAddr>,
    history: std::collections::VecDeque<Reading>,
    reply: Option<(Instant, Downlink)>,
    sequence: u64,
    congested: bool,
}

impl Window {
    fn check_baseline(&mut self, now: Instant, path: SocketAddr, stats: &quinn::PathStats) {
        if self.path != Some(path)
            || self.history.back().is_some_and(|(at, prev)| {
                now.duration_since(*at) > Duration::from_secs(2)
                    || stats.sent_packets < prev.sent_packets
                    || stats.lost_packets < prev.lost_packets
                    || stats.congestion_events < prev.congestion_events
            })
        {
            self.history.clear();
            self.reply = None;
            self.path = Some(path);
            self.congested = false;
        }
    }

    fn push(&mut self, now: Instant, path: SocketAddr, stats: quinn::PathStats) {
        self.check_baseline(now, path, &stats);
        self.reply = None;
        if self.history.len() == HISTORY_LEN {
            self.history.pop_front();
        }
        self.history.push_back((now, stats));
        self.sequence = self.sequence.wrapping_add(1);
    }

    fn sample(&self, now: Instant, path: SocketAddr) -> Option<Downlink> {
        if self.path != Some(path) || self.history.len() < HISTORY_LEN {
            return None;
        }
        Self::delta(
            self.sequence,
            now,
            self.history.front()?,
            self.history.back()?,
        )
    }

    /// End the report at the first query in this tick. Using the previous tick
    /// can miss a burst until the next client poll, five seconds later. Repeated
    /// queries see the same sequence and counters with an updated age.
    fn report(
        &mut self,
        now: Instant,
        path: SocketAddr,
        stats: quinn::PathStats,
    ) -> Option<Downlink> {
        // Concurrent reads can reach this lock out of order. A late query
        // must not discard the newer baseline or reuse a future report.
        if self.history.back().is_some_and(|(at, _)| *at > now)
            || self.reply.as_ref().is_some_and(|(end, _)| *end > now)
        {
            return None;
        }
        self.check_baseline(now, path, &stats);
        if self.history.len() < HISTORY_LEN {
            return None;
        }
        if let Some((end, mut reply)) = self.reply {
            reply.age_ms = now.duration_since(end).as_millis().try_into().ok()?;
            return Some(reply);
        }
        // Use a full window without carrying an extra second of old traffic.
        let start = self
            .history
            .iter()
            .rev()
            .find(|(at, _)| now.duration_since(*at) >= Duration::from_secs(4))?;
        let reply = Self::delta(self.sequence.wrapping_add(1), now, start, &(now, stats))?;
        self.sequence = reply.seq;
        self.reply = Some((now, reply));
        Some(reply)
    }

    fn delta(seq: u64, now: Instant, (start, a): &Reading, (end, b): &Reading) -> Option<Downlink> {
        let window_ms = end.duration_since(*start).as_millis().try_into().ok()?;
        if !(4000..=6000).contains(&window_ms) {
            return None;
        }
        let value = Downlink {
            seq,
            window_ms,
            age_ms: now.duration_since(*end).as_millis().try_into().ok()?,
            sent: b.sent_packets.checked_sub(a.sent_packets)?,
            lost: b.lost_packets.checked_sub(a.lost_packets)?,
            congestion_events: b.congestion_events.checked_sub(a.congestion_events)?,
            cwnd_bytes: b.cwnd.try_into().ok()?,
            mtu_bytes: b.current_mtu,
            rtt_ms: b.rtt.as_millis().try_into().ok()?,
        };
        value.valid().then_some(value)
    }
}

struct Progress {
    window: Window,
    previous: ConnectionStats,
    last_rx: Instant,
    last_ack: Instant,
    awaiting_ack: Option<Instant>,
}

impl Progress {
    fn new(now: Instant, stats: ConnectionStats) -> Self {
        Self {
            window: Window::default(),
            previous: stats,
            last_rx: now,
            last_ack: now,
            awaiting_ack: None,
        }
    }

    fn ack_overdue(&self, now: Instant, minimum: Duration) -> bool {
        let budget = minimum.max(self.previous.path.rtt.saturating_mul(8));
        self.awaiting_ack
            .is_some_and(|since| now.duration_since(since) >= budget)
    }

    fn observe(&mut self, now: Instant, stats: ConnectionStats) {
        if stats.udp_rx.datagrams != self.previous.udp_rx.datagrams {
            self.last_rx = now;
        }
        // Raw UDP receipt is not proof of a working QUIC connection. Only
        // authenticated ACK progress clears a pending transmission's deadline.
        if stats.frame_rx.acks != self.previous.frame_rx.acks {
            self.last_ack = now;
            self.awaiting_ack = None;
        } else if ack_eliciting_frames(&stats.frame_tx)
            != ack_eliciting_frames(&self.previous.frame_tx)
        {
            // Retransmissions and new requests must not keep extending it.
            self.awaiting_ack.get_or_insert(now);
        }
        // Sending only ACKs (e.g. a download) needs no ACK from the peer.
        // An application waiting on a slow backend needs no response deadline.
        self.previous = stats;
    }
}

impl Health {
    pub fn start(connection: &Connection, local_addr: Option<SocketAddr>, side: Side) -> Arc<Self> {
        let now = Instant::now();
        let health = Arc::new(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            isolated: CancellationToken::new(),
            released: CancellationToken::new(),
            faulted: AtomicBool::new(false),
            ack_delayed: AtomicBool::new(false),
            side,
            local_addr,
            started: now,
            progress: Mutex::new(Progress::new(now, connection.stats())),
        });
        // Do not retain SharedConnection or EndpointOwner: the pool's idle
        // reaper and normal stream drops still control the UDP driver's lifetime.
        tokio::spawn(Arc::clone(&health).monitor(connection.clone()));
        health
    }

    pub fn downlink(&self, connection: &Connection) -> Option<Downlink> {
        let path = connection.remote_address();
        let stats = connection.stats().path;
        let now = Instant::now();
        // Quinn exposes the address and counters separately. Discard a sample
        // spanning a path change and never hold its locks with the monitor lock.
        if connection.remote_address() != path {
            return None;
        }
        self.progress.lock().window.report(now, path, stats)
    }

    pub(super) fn ack_delayed(&self, connection: &Connection) -> bool {
        // Healthy dials need neither monitor nor Quinn locks. A completed
        // check can deliver an ACK before the next one-second sample.
        if !self.ack_delayed.load(Ordering::Relaxed) || self.isolated.is_cancelled() {
            return false;
        }
        let previous = self.progress.lock().previous.frame_rx.acks;
        connection.stats().frame_rx.acks == previous
    }

    async fn monitor(self: Arc<Self>, connection: Connection) {
        let mut ticks = tokio::time::interval(SAMPLE_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                reason = connection.closed() => {
                    let (cause, code, normal) = close_details(&reason);
                    if !normal {
                        self.faulted.store(true, Ordering::Release);
                    }
                    self.record(&connection, if normal { tracing::Level::INFO } else { tracing::Level::WARN }, "closed", cause, code);
                    self.isolated.cancel();
                    return;
                }
                _ = self.released.cancelled() => return,
                _ = ticks.tick() => {
                    let now = Instant::now();
                    let stats = connection.stats();
                    let stalled = {
                        let mut progress = self.progress.lock();
                        // Observe ACKs before deciding: a late but valid reply
                        // wins over the sampling timer at the deadline.
                        progress.observe(now, stats);
                        if self.side == Side::Server {
                            let path = connection.remote_address();
                            let window = &mut progress.window;
                            window.push(now, path, stats.path);
                            if let Some(sample) = window.sample(now, path) {
                                let congested = sample.congested(0);
                                if congested != window.congested {
                                    window.congested = congested;
                                    tracing::info!(carrier = "quic", direction = "downlink",
                                        connection_id = self.id, congested, ?sample, "QUIC send quality changed");
                                }
                            }
                        } else {
                            self.ack_delayed.store(progress.ack_overdue(now, ACK_RECHECK_AFTER), Ordering::Relaxed);
                        }
                        progress.ack_overdue(now, ACK_STALL_TIMEOUT)
                    };
                    if self.side == Side::Client && stalled && !self.isolated.is_cancelled() {
                        // Publish faulted before waking waiters parked on `isolated`.
                        self.faulted.store(true, Ordering::Release);
                        self.isolated.cancel();
                        self.record(&connection, tracing::Level::WARN, "isolated", "ack_progress_timeout", None);
                    }
                }
            }
        }
    }

    pub fn record(
        &self,
        connection: &Connection,
        level: tracing::Level,
        observation: &str,
        cause: &str,
        close_code: Option<u64>,
    ) {
        let stats = connection.stats();
        let now = Instant::now();
        // Only the monitor advances liveness. Concurrent stream diagnostics
        // must not apply older snapshots or change admission decisions.
        let progress = self.progress.lock();
        // One event per isolation/close, plus explicit debug observations. No
        // payloads, credentials or peer-supplied close reason text are logged.
        macro_rules! record {
            ($level:expr) => {
                tracing::event!($level,
                    carrier = "quic", connection_id = self.id, side = ?self.side,
                    local_addr = ?self.local_addr, peer = %connection.remote_address(),
                    observation, cause, close_code,
                    age_ms = now.duration_since(self.started).as_millis() as u64,
                    last_rx_ms = now.duration_since(progress.last_rx).as_millis() as u64,
                    last_ack_ms = now.duration_since(progress.last_ack).as_millis() as u64,
                    awaiting_ack_ms = progress.awaiting_ack.map(|t| now.duration_since(t).as_millis() as u64),
                    ack_stall_budget_ms = ACK_STALL_TIMEOUT.max(stats.path.rtt.saturating_mul(8)).as_millis() as u64,
                    isolated = self.isolated.is_cancelled(),
                    rtt_us = stats.path.rtt.as_micros() as u64,
                    cwnd = stats.path.cwnd, mtu = stats.path.current_mtu,
                    sent_packets = stats.path.sent_packets, lost_packets = stats.path.lost_packets,
                    congestion_events = stats.path.congestion_events,
                    mtu_black_holes = stats.path.black_holes_detected,
                    tx_bytes = stats.udp_tx.bytes, rx_bytes = stats.udp_rx.bytes,
                    tx_datagrams = stats.udp_tx.datagrams, rx_datagrams = stats.udp_rx.datagrams,
                    tx_ios = stats.udp_tx.ios, rx_ios = stats.udp_rx.ios,
                    tx_acks = stats.frame_tx.acks, rx_acks = stats.frame_rx.acks,
                    tx_ack_eliciting_frames = ack_eliciting_frames(&stats.frame_tx),
                    tx_immediate_acks = stats.frame_tx.immediate_ack,
                    tx_stream_frames = stats.frame_tx.stream, rx_stream_frames = stats.frame_rx.stream,
                    tx_pings = stats.frame_tx.ping, rx_pings = stats.frame_rx.ping,
                    peer_stream_blocked = stats.frame_rx.stream_data_blocked,
                    peer_connection_blocked = stats.frame_rx.data_blocked,
                    local_streams_blocked = stats.frame_tx.streams_blocked_bidi,
                    "QUIC connection diagnostics"
                )
            };
        }
        match level {
            tracing::Level::WARN => record!(tracing::Level::WARN),
            tracing::Level::INFO => record!(tracing::Level::INFO),
            _ => record!(tracing::Level::DEBUG),
        }
    }
}

pub(super) fn is_normal_close(reason: &ConnectionError) -> bool {
    close_details(reason).2
}

fn close_details(reason: &ConnectionError) -> (&'static str, Option<u64>, bool) {
    match reason {
        ConnectionError::VersionMismatch => ("version_mismatch", None, false),
        ConnectionError::TransportError(error) => {
            ("transport_error", Some(error.code.into()), false)
        }
        ConnectionError::ConnectionClosed(close) => {
            ("peer_transport_close", Some(close.error_code.into()), false)
        }
        ConnectionError::ApplicationClosed(close) => (
            "peer_application_close",
            Some(close.error_code.into()),
            close.error_code == 0u32.into(),
        ),
        ConnectionError::Reset => ("stateless_reset", None, false),
        ConnectionError::TimedOut => ("idle_timeout", None, false),
        ConnectionError::LocallyClosed => ("local_close", None, true),
        ConnectionError::CidsExhausted => ("connection_ids_exhausted", None, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_samples_are_connection_local_fresh_and_reset_on_migration() {
        let start = Instant::now();
        let path = "127.0.0.1:1234".parse().unwrap();
        let mut window = Window::default();
        let mut stats = quinn::PathStats::default();
        stats.cwnd = 4300;
        stats.current_mtu = 1452;
        for i in 0..6 {
            stats.sent_packets += 10;
            stats.lost_packets += 2;
            stats.congestion_events += 1;
            window.push(start + Duration::from_secs(i), path, stats);
        }
        let now = start + Duration::from_secs(6);
        let sample = window.sample(now, path).unwrap();
        assert_eq!((sample.sent, sample.lost, sample.age_ms), (50, 10, 1000));
        assert!(sample.congested(2000));
        assert!(!sample.congested(2001));
        let new_path = "127.0.0.1:2234".parse().unwrap();
        assert!(window.sample(now, new_path).is_none());
        // A migration between monitor ticks must invalidate the old window
        // even if the address changes back before the next tick.
        assert!(window.report(now, new_path, stats).is_none());
        assert!(window.report(now, path, stats).is_none());
        for i in 0..6 {
            window.push(now + Duration::from_secs(i), new_path, stats);
        }
        let end = now + Duration::from_secs(5);
        assert!(window.report(end, new_path, stats).is_some());
        let late = end + Duration::from_secs(3);
        assert!(window.report(late, new_path, stats).is_none());
        window.push(late, new_path, stats);
        assert!(window.sample(late, new_path).is_none());
    }

    #[test]
    fn report_includes_losses_after_the_tick_and_reuses_its_sequence_until_the_next_tick() {
        let start = Instant::now();
        let path = "127.0.0.1:1234".parse().unwrap();
        let mut window = Window::default();
        let mut stats = quinn::PathStats::default();
        stats.cwnd = 4300;
        stats.current_mtu = 1452;
        for i in 0..6 {
            stats.sent_packets += 20;
            window.push(start + Duration::from_secs(i), path, stats);
        }
        let now = start + Duration::from_millis(5500);
        let previous = window.sample(now, path).unwrap();
        assert!(!previous.congested(0));
        stats.sent_packets += 10;
        stats.lost_packets += 9;
        stats.congestion_events += 3;
        let report = window.report(now, path, stats).unwrap();
        assert!(report.seq > previous.seq && report.congested(3000));
        assert_eq!((report.window_ms, report.sent, report.lost), (4500, 90, 9));
        stats.sent_packets += 40;
        let duplicate = window
            .report(now + Duration::from_millis(250), path, stats)
            .unwrap();
        assert_eq!(
            duplicate,
            Downlink {
                age_ms: 250,
                ..report
            }
        );
        let next = start + Duration::from_secs(6);
        window.push(next, path, stats);
        let fresh = window.report(next, path, stats).unwrap();
        assert!(fresh.seq > report.seq);
        assert_eq!(fresh.sent, 110);
        let mut regressed = stats;
        regressed.sent_packets = 0;
        assert!(window.report(now, path, regressed).is_none());
        assert_eq!(window.report(next, path, stats), Some(fresh));
        assert!(window.report(next, path, regressed).is_none());
        assert!(window.report(next, path, stats).is_none());
    }

    #[test]
    fn missing_acks_isolate_transmissions_without_treating_udp_or_retries_as_progress() {
        let start = Instant::now();
        let mut stats = ConnectionStats::default();
        let mut progress = Progress::new(start, stats);
        stats.frame_tx.immediate_ack += 1;
        progress.observe(start, stats);
        assert!(!progress.ack_overdue(start + SAMPLE_INTERVAL, ACK_RECHECK_AFTER));
        assert!(progress.ack_overdue(start + ACK_RECHECK_AFTER, ACK_RECHECK_AFTER));
        assert!(!progress.ack_overdue(start + ACK_RECHECK_AFTER, ACK_STALL_TIMEOUT));
        let deadline = start + ACK_STALL_TIMEOUT;
        stats.frame_tx.stream += 8;
        stats.udp_rx.datagrams += 20;
        progress.observe(deadline, stats);
        assert!(progress.ack_overdue(deadline, ACK_STALL_TIMEOUT));
        stats.frame_rx.acks += 1;
        progress.observe(deadline, stats);
        assert!(!progress.ack_overdue(deadline, ACK_RECHECK_AFTER));
    }

    #[test]
    fn ack_only_traffic_and_slow_application_responses_do_not_isolate_a_live_connection() {
        let start = Instant::now();
        let mut stats = ConnectionStats::default();
        let mut progress = Progress::new(start, stats);
        stats.frame_tx.acks += 100;
        stats.frame_rx.stream += 100;
        progress.observe(start, stats);
        assert!(!progress.ack_overdue(start + ACK_STALL_TIMEOUT * 2, ACK_RECHECK_AFTER));
        stats.frame_tx.ping += 1;
        progress.observe(start, stats);
        stats.frame_rx.acks += 1;
        progress.observe(start + Duration::from_secs(1), stats);
        assert!(!progress.ack_overdue(start + ACK_STALL_TIMEOUT * 2, ACK_RECHECK_AFTER));
        stats.path.rtt = Duration::from_secs(2);
        stats.frame_tx.stream += 1;
        progress.observe(start + ACK_STALL_TIMEOUT, stats);
        assert!(!progress.ack_overdue(start + ACK_STALL_TIMEOUT * 2, ACK_RECHECK_AFTER));
    }
}
