//! Local calendar-day traffic history. A meter follows a successful dial, even
//! if the selected route changes while that stream is still transferring data.
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use chrono::{DateTime, Local, NaiveDate, TimeZone, Utc};
use parking_lot::Mutex;
use proxy_core::upstream::UpstreamAddress;
use proxy_route_policy::NodeId;
use serde::{Deserialize, Serialize};
use snafu::Snafu;

mod archive;
use archive::Archive;

pub const RETAINED_DAYS: u64 = 30;
const MAX_NODES: usize = 512;
const MAX_HOST_BYTES: usize = 255;
// Crossing the date line west can move local time back by up to 26 hours.
// Hide those days until the clock catches up, preserving their counters.
const FUTURE_DAYS: i64 = 2;
const DIRECTORY: &str = "traffic-usage-v1";

#[derive(Debug, Snafu)]
pub enum Error {
    #[snafu(display("Cannot read traffic history"))]
    Read { source: io::Error },
    #[snafu(display("Cannot replace traffic history"))]
    Save { source: io::Error },
    #[snafu(display("Invalid traffic history JSON"))]
    Json { source: serde_json::Error },
    #[snafu(display("Traffic history exceeds its limits or has duplicate entries"))]
    Invalid,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq, Deserialize, Serialize)]
struct Node {
    #[serde(skip_serializing_if = "Option::is_none")]
    node_id: Option<NodeId>,
    // The empty identity is reserved for excess nodes. Never retain a URL,
    // destination, credential or user payload in the counter file.
    endpoint: Option<UpstreamAddress>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct Row {
    #[serde(flatten)]
    node: Node,
    pub upload: u64,
    pub download: u64,
}

impl Row {
    pub fn endpoint(&self) -> Option<&UpstreamAddress> {
        self.node.endpoint.as_ref()
    }

    pub fn node_id(&self) -> Option<&NodeId> {
        self.node.node_id.as_ref()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct Day {
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub date: NaiveDate,
    pub nodes: Vec<Row>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
pub struct Snapshot {
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub today: NaiveDate,
    pub retained_days: u64,
    pub days: Vec<Day>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub save_failed: bool,
}

#[derive(Debug, Default)]
struct Counts {
    upload: AtomicU64,
    download: AtomicU64,
}

impl Counts {
    fn total(&self) -> u128 {
        u128::from(self.upload.load(Ordering::Relaxed))
            + u128::from(self.download.load(Ordering::Relaxed))
    }
}

impl Day {
    fn total(&self) -> u128 {
        self.nodes
            .iter()
            .map(|row| u128::from(row.upload) + u128::from(row.download))
            .sum()
    }

    fn snapshot(date: NaiveDate, entries: &Counters) -> Self {
        let mut nodes = Vec::with_capacity(entries.len());
        for (node, counts) in entries {
            let upload = counts.upload.load(Ordering::Relaxed);
            let download = counts.download.load(Ordering::Relaxed);
            if upload != 0 || download != 0 {
                nodes.push(Row {
                    node: (**node).clone(),
                    upload,
                    download,
                });
            }
        }
        Self { date, nodes }
    }
}

type Counters = HashMap<Arc<Node>, Arc<Counts>>;

#[derive(Debug)]
struct Calendar {
    days: BTreeMap<NaiveDate, Counters>,
    window: Arc<Window>,
}

#[derive(Debug)]
struct Window {
    date: NaiveDate,
    start: i64,
    end: i64,
    offset: chrono::FixedOffset,
    current: AtomicBool,
}

impl Window {
    fn new(now: DateTime<Local>) -> Self {
        let date = now.date_naive();
        // Consecutive local midnights can be 23 or 25 hours apart. For a
        // skipped midnight briefly use the current instant as a safe bound.
        let midnight = |day: NaiveDate| {
            Local
                .from_local_datetime(&day.and_time(chrono::NaiveTime::MIN))
                .earliest()
                .map(|value| value.timestamp())
        };
        Self {
            date,
            start: midnight(date).unwrap_or_else(|| now.timestamp()),
            end: date
                .succ_opt()
                .and_then(midnight)
                .unwrap_or_else(|| now.timestamp() + 1),
            offset: *now.offset(),
            current: AtomicBool::new(true),
        }
    }

    fn contains(&self, timestamp: i64) -> bool {
        (self.start..self.end).contains(&timestamp) && self.current.load(Ordering::Relaxed)
    }
}

impl Calendar {
    fn refresh(&mut self, now: DateTime<Local>) {
        let date = now.date_naive();
        if self.window.date != date
            || &self.window.offset != now.offset()
            || !self.window.contains(now.timestamp())
        {
            self.window.current.store(false, Ordering::Relaxed);
            self.window = Arc::new(Window::new(now));
        }
        self.days.retain(|day, _| {
            (-FUTURE_DAYS..RETAINED_DAYS as i64).contains(&(date - *day).num_days())
        });
    }
}

/// One writer per profile. Opening and flushing perform blocking filesystem
/// work. Readers only take the calendar lock to copy nonempty counters.
#[derive(Debug)]
pub struct History {
    calendar: Mutex<Calendar>,
    writer: Mutex<Archive>,
    save_failed: AtomicBool,
}

impl History {
    pub fn open(directory: &Path) -> Result<Self, Error> {
        Self::open_directory(directory.join(DIRECTORY))
    }

    /// CLI profiles can share a parent directory and name their own sidecar.
    pub fn open_directory(path: PathBuf) -> Result<Self, Error> {
        Self::open_at(path, Local::now())
    }

    fn open_at(path: PathBuf, now: DateTime<Local>) -> Result<Self, Error> {
        let mut days = BTreeMap::new();
        let archive = Archive::load(path, now.date_naive(), &mut days)?;
        Ok(Self {
            calendar: Mutex::new(Calendar {
                days,
                window: Arc::new(Window::new(now)),
            }),
            writer: Mutex::new(archive),
            save_failed: AtomicBool::new(false),
        })
    }

    /// Bind to the exact successful hop. TCP and QUIC pins remain distinct.
    pub fn meter(self: &Arc<Self>, endpoint: UpstreamAddress, node_id: Option<NodeId>) -> Meter {
        let node = if endpoint.host.len() <= MAX_HOST_BYTES && endpoint.port != 0 {
            Node {
                endpoint: Some(endpoint),
                node_id,
            }
        } else {
            Node::default()
        };
        Meter {
            history: self.clone(),
            node: Arc::new(node),
            active: None,
        }
    }

    fn bind(&self, node: &Arc<Node>, now: DateTime<Local>) -> (Arc<Window>, Arc<Counts>) {
        let mut calendar = self.calendar.lock();
        // A write timestamped just before midnight can reach this lock after
        // the first write of the new day. Never roll the whole calendar back.
        let window = if now.date_naive() < calendar.window.date {
            Arc::new(Window::new(now))
        } else {
            if !calendar.window.contains(now.timestamp()) {
                calendar.refresh(now);
            }
            calendar.window.clone()
        };
        let nodes = calendar.days.entry(window.date).or_default();
        let counts = if let Some(counts) = nodes.get(node) {
            counts.clone()
        } else if nodes.len() >= MAX_NODES {
            nodes.entry(Arc::default()).or_default().clone()
        } else {
            nodes.entry(node.clone()).or_default().clone()
        };
        (window, counts)
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snapshot_since(None)
    }

    /// After the first read a visible chart needs only the current local day.
    /// A midnight or timezone rollover automatically returns the full window.
    pub fn snapshot_since(&self, known_today: Option<&str>) -> Snapshot {
        let known = known_today.and_then(|s| s.parse::<NaiveDate>().ok());
        let mut calendar = self.calendar.lock();
        self.collect(&mut calendar, Local::now(), known)
    }

    #[cfg(test)]
    fn snapshot_at(&self, now: DateTime<Local>) -> Snapshot {
        self.collect(&mut self.calendar.lock(), now, None)
    }

    fn collect(
        &self,
        calendar: &mut Calendar,
        now: DateTime<Local>,
        known: Option<NaiveDate>,
    ) -> Snapshot {
        calendar.refresh(now);
        let mut days = Vec::with_capacity(calendar.days.len());
        for (date, entries) in &calendar.days {
            if *date > now.date_naive()
                || (known == Some(now.date_naive()) && *date != now.date_naive())
            {
                continue;
            }
            let day = Day::snapshot(*date, entries);
            if !day.nodes.is_empty() {
                days.push(day);
            }
        }
        Snapshot {
            today: now.date_naive(),
            retained_days: RETAINED_DAYS,
            days,
            save_failed: self.save_failed.load(Ordering::Relaxed),
        }
    }

    /// Flush only changed data, or expired days after an idle midnight.
    /// A failed replacement leaves the previous file intact and is retried.
    pub fn flush(&self) -> Result<(), Error> {
        self.flush_using(Local::now)
    }

    fn flush_using(&self, clock: impl FnOnce() -> DateTime<Local>) -> Result<(), Error> {
        let mut writer = self.writer.lock();
        let mut calendar = self.calendar.lock();
        let now = clock();
        calendar.refresh(now);
        let changes = writer.changes(&calendar.days);
        drop(calendar);
        let result = writer.save(now.date_naive(), changes);
        self.save_failed.store(result.is_err(), Ordering::Relaxed);
        result
    }
}

/// Each direction caches its day bucket. Steady state requires no allocation,
/// formatting, disk I/O, timezone conversion or calendar lock.
#[derive(Clone)]
pub struct Meter {
    history: Arc<History>,
    node: Arc<Node>,
    active: Option<(Arc<Window>, Arc<Counts>)>,
}

impl Meter {
    pub fn record(&mut self, upload: u64, download: u64) {
        self.record_at(upload, download, Utc::now());
    }

    fn record_at(&mut self, upload: u64, download: u64, time: DateTime<Utc>) {
        if upload == 0 && download == 0 {
            return;
        }
        if self
            .active
            .as_ref()
            .is_some_and(|(window, _)| !window.contains(time.timestamp()))
        {
            self.active = None;
        }
        let (_, counts) = self
            .active
            .get_or_insert_with(|| self.history.bind(&self.node, time.into()));
        if upload != 0 {
            counts.upload.fetch_add(upload, Ordering::Relaxed);
        }
        if download != 0 {
            counts.download.fetch_add(download, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests;
