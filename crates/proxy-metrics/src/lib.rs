//! Memory-bounded metrics storage with fixed shards.
//!
//! Provides time-bucketed aggregation and top-N tracking for proxy metrics.
//!
//! # Data Flow
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │                        Metrics Data Flow                                │
//! │                                                                         │
//! │  Connection ──► record_connection() ──┬──► shard[hash(dest_host)]      │
//! │   Completed                           │         │                       │
//! │                                       │         ├──► recent_visits      │
//! │                                       │         ├──► current_minute     │
//! │                                       │         ├──► top_ips            │
//! │                                       │         └──► top_hosts          │
//! │                                       │                                 │
//! │  Query ──────► get_*() ──────────────►│ merge all shards               │
//! └─────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Memory Bounds
//!
//! - Recent visits: FIFO eviction per shard (default 10,000 total)
//! - Minute buckets: Rolling window per shard (default 60 minutes)
//! - Hour buckets: Rolling window per shard (default 24 hours)
//! - Day buckets: Rolling window per shard (default 7 days)
//! - Top-N entries: Trimmed when exceeding 2x limit per shard

mod shard;
mod types;

use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::RwLock;
use shard::ShardData;
use types::shard_index;
pub use types::{
    ConnectionRecord, Granularity, MetricsConfig, RealtimeSnapshot, RealtimeStats, SiteVisit,
    SystemStats, TimeBucket, TopCategory, TrafficStats, current_time_ms,
};

/// Memory-bounded metrics storage with fixed shards.
pub struct MetricsStore {
    config: MetricsConfig,
    /// Shards indexed by hash(dest_host) % shard_count.
    shards: Box<[RwLock<ShardData>]>,
    /// Global visit count for eviction trigger.
    total_visits: AtomicUsize,
    /// Realtime stats (global, lock-free).
    pub realtime: RealtimeStats,
}

impl MetricsStore {
    pub fn new(mut config: MetricsConfig) -> Self {
        config.shard_count = config.shard_count.max(1);
        config.evict_per_shard = config.evict_per_shard.max(1);
        let shards = (0..config.shard_count)
            .map(|_| RwLock::new(ShardData::default()))
            .collect();
        Self {
            config,
            shards,
            total_visits: AtomicUsize::new(0),
            realtime: RealtimeStats::default(),
        }
    }

    pub fn with_default_config() -> Self {
        Self::new(MetricsConfig::default())
    }

    /// Initialize realtime stats (call on startup).
    pub fn init_realtime(&self) {
        self.realtime
            .started_at_ms
            .store(current_time_ms() as u64, Ordering::Relaxed);
    }

    /// Record a completed connection.
    pub fn record_connection(&self, record: ConnectionRecord) {
        let now_ms = current_time_ms();
        let minute_ts = (now_ms / 60_000) * 60_000;
        let shard_idx = shard_index(&record.dest_host, self.config.shard_count);
        let Some(lock) = self.shards.get(shard_idx) else {
            return;
        };
        let mut shard = lock.write();
        shard.maybe_rotate_minute(
            minute_ts as u64,
            self.config.max_minute_buckets,
            self.config.max_hour_buckets,
            self.config.max_day_buckets,
        );
        shard.record_visit(record, now_ms);
        shard.trim_top_n(self.config.max_top_entries);
        // Publish the count before allowing a concurrent eviction on this shard.
        let prev = self.total_visits.fetch_add(1, Ordering::Relaxed);
        drop(shard);
        if prev + 1 > self.config.max_recent_visits {
            self.evict();
        }
    }

    /// Evict oldest visits across shards.
    fn evict(&self) {
        let target = self.config.max_recent_visits.saturating_mul(9) / 10;

        loop {
            let current = self.total_visits.load(Ordering::Relaxed);
            if current <= target {
                break;
            }

            let mut evicted_this_round = 0;

            for shard_ref in &self.shards {
                let mut shard = shard_ref.write();
                let evicted = shard.evict(self.config.evict_per_shard);
                evicted_this_round += evicted;
                self.total_visits.fetch_sub(evicted, Ordering::Relaxed);
            }

            if evicted_this_round == 0 {
                break;
            }
        }
    }

    /// Get recent connections (merged from all shards).
    pub fn get_recent_connections(&self, limit: usize) -> Vec<ConnectionRecord> {
        if limit == 0 {
            return Vec::new();
        }
        let mut records = Vec::new();
        for shard in &self.shards {
            let shard = shard.read();
            records.extend(shard.recent_visits.iter().cloned());
        }
        records.sort_by_key(|r| std::cmp::Reverse(r.ended_at_ms));
        records.truncate(limit);
        for (index, record) in records.iter_mut().enumerate() {
            record.id = index as u64;
        }
        records
    }

    /// Get time buckets by granularity (merged from all shards).
    pub fn get_time_buckets(&self, granularity: Granularity, count: usize) -> Vec<TimeBucket> {
        use std::collections::HashMap;

        let mut merged: HashMap<i64, TimeBucket> = HashMap::new();

        for shard_ref in &self.shards {
            let shard = shard_ref.read();
            let buckets = match granularity {
                Granularity::Minute => &shard.minute_buckets,
                Granularity::Hour => &shard.hour_buckets,
                Granularity::Day => &shard.day_buckets,
            };

            for bucket in buckets.iter() {
                merged
                    .entry(bucket.timestamp_ms)
                    .or_insert_with(|| TimeBucket {
                        timestamp_ms: bucket.timestamp_ms,
                        ..Default::default()
                    })
                    .merge(bucket);
            }
        }

        let mut result: Vec<_> = merged.into_values().collect();
        result.sort_by_key(|b| std::cmp::Reverse(b.timestamp_ms));
        result.truncate(count);
        result
    }

    /// Get top-N entries (merged from all shards).
    pub fn get_top_n(&self, category: TopCategory, limit: usize) -> Vec<(String, TrafficStats)> {
        use std::collections::HashMap;

        let mut merged: HashMap<String, TrafficStats> = HashMap::new();

        for shard_ref in &self.shards {
            let shard = shard_ref.read();
            let map = match category {
                TopCategory::Ips => &shard.top_ips,
                TopCategory::Hosts => &shard.top_hosts,
            };

            for (key, stats) in map.iter() {
                let entry = merged.entry(key.clone()).or_default();
                entry.connections += stats.connections;
                entry.bytes_up += stats.bytes_up;
                entry.bytes_down += stats.bytes_down;
                if stats.last_seen_ms > entry.last_seen_ms {
                    entry.last_seen_ms = stats.last_seen_ms;
                }
            }
        }

        let mut entries: Vec<_> = merged.into_iter().collect();
        entries.sort_by(|a, b| {
            let a_total = a.1.bytes_up + a.1.bytes_down;
            let b_total = b.1.bytes_up + b.1.bytes_down;
            b_total.cmp(&a_total)
        });
        entries.truncate(limit);
        entries
    }

    /// Get realtime stats snapshot.
    pub fn get_realtime_snapshot(&self) -> RealtimeSnapshot {
        RealtimeSnapshot::from(&self.realtime)
    }

    /// Update process-level stats (call periodically).
    pub fn update_process_stats(&self, cpu_percent: f32, memory_bytes: u64) {
        self.realtime
            .cpu_percent_x1000
            .store((cpu_percent * 1000.0) as u32, Ordering::Relaxed);
        self.realtime
            .memory_bytes
            .store(memory_bytes, Ordering::Relaxed);
    }

    /// Update system-level stats (call periodically).
    pub fn update_system_stats(&self, stats: SystemStats) {
        self.realtime
            .sys_cpu_percent_x1000
            .store((stats.cpu_percent * 1000.0) as u32, Ordering::Relaxed);
        self.realtime
            .sys_memory_used
            .store(stats.memory_used, Ordering::Relaxed);
        self.realtime
            .sys_memory_total
            .store(stats.memory_total, Ordering::Relaxed);
        self.realtime
            .sys_net_recv_bytes
            .store(stats.net_recv_bytes, Ordering::Relaxed);
        self.realtime
            .sys_net_sent_bytes
            .store(stats.net_sent_bytes, Ordering::Relaxed);
        self.realtime
            .sys_net_recv_rate
            .store(stats.net_recv_rate, Ordering::Relaxed);
        self.realtime
            .sys_net_sent_rate
            .store(stats.net_sent_rate, Ordering::Relaxed);
        self.realtime
            .sys_disk_used
            .store(stats.disk_used, Ordering::Relaxed);
        self.realtime
            .sys_disk_total
            .store(stats.disk_total, Ordering::Relaxed);
    }

    /// Increment active connections.
    pub fn inc_active(&self) {
        self.realtime
            .active_connections
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement active connections.
    pub fn dec_active(&self) {
        self.realtime
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_history_keeps_latest_connections_and_cumulative_totals() {
        let store = MetricsStore::new(MetricsConfig {
            shard_count: 1,
            max_recent_visits: 3,
            evict_per_shard: 1,
            ..Default::default()
        });
        for (i, host) in ["a", "b", "a", "b", "a"].into_iter().enumerate() {
            store.record_connection(ConnectionRecord {
                id: 0,
                client_ip: "127.0.0.1".into(),
                dest_host: host.into(),
                dest_port: 443,
                bytes_up: 100,
                bytes_down: 200,
                latency_ms: None,
                duration_ms: 50,
                started_at_ms: 0,
                ended_at_ms: i as i64,
                error: None,
            });
        }
        let recent = store.get_recent_connections(10);
        assert_eq!(
            recent.iter().map(|r| r.ended_at_ms).collect::<Vec<_>>(),
            [4, 3, 2]
        );
        assert_eq!(store.total_visits.load(Ordering::Relaxed), recent.len());
        let top = store.get_top_n(TopCategory::Hosts, 1);
        assert!(matches!(top.as_slice(), [(host, stats)] if host == "a" && stats.connections == 3));
    }
}
