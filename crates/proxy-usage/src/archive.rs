//! Each date is replaced independently. A checkpoint during a busy session
//! never rewrites yesterday's node list.
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use chrono::NaiveDate;
use snafu::{ResultExt, ensure};

use super::{
    Counters, Counts, Day, Error, FUTURE_DAYS, InvalidSnafu, JsonSnafu, MAX_HOST_BYTES, MAX_NODES,
    Node, RETAINED_DAYS, ReadSnafu, SaveSnafu,
};

const MAX_DAY_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct Archive {
    directory: PathBuf,
    saved: BTreeMap<NaiveDate, u128>,
}

impl Archive {
    pub fn load(
        directory: PathBuf,
        today: NaiveDate,
        days: &mut BTreeMap<NaiveDate, Counters>,
    ) -> Result<Self, Error> {
        let mut archive = Self {
            directory,
            saved: BTreeMap::new(),
        };
        let entries = match fs::read_dir(&archive.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(archive),
            Err(source) => return Err(Error::Read { source }),
        };
        for entry in entries {
            let entry = entry.context(ReadSnafu)?;
            let name = entry.file_name();
            let Some(date) = name
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .and_then(|date| date.parse::<NaiveDate>().ok())
            else {
                continue;
            };
            if name != format!("{date}.json").as_str()
                || !entry.file_type().context(ReadSnafu)?.is_file()
            {
                continue;
            }
            if (today - date).num_days() >= RETAINED_DAYS as i64 {
                remove(&entry.path())?;
                continue;
            }
            // Travelling west can briefly make a saved date lie in the future.
            if (date - today).num_days() > FUTURE_DAYS {
                continue;
            }
            let day = Self::read(&entry.path(), date)?;
            archive.saved.insert(date, day.total());
            let mut nodes = Counters::with_capacity(day.nodes.len());
            for row in day.nodes {
                ensure!(
                    match &row.node.endpoint {
                        Some(ep) => ep.host.len() <= MAX_HOST_BYTES,
                        None => row.node.node_id.is_none(),
                    },
                    InvalidSnafu
                );
                let counts = Counts {
                    upload: AtomicU64::new(row.upload),
                    download: AtomicU64::new(row.download),
                };
                ensure!(
                    nodes.insert(Arc::new(row.node), Arc::new(counts)).is_none(),
                    InvalidSnafu
                );
            }
            ensure!(
                nodes.len() <= MAX_NODES || nodes.contains_key(&Node::default()),
                InvalidSnafu
            );
            days.insert(date, nodes);
        }
        Ok(archive)
    }

    fn read(path: &Path, date: NaiveDate) -> Result<Day, Error> {
        let file = File::open(path).context(ReadSnafu)?;
        let mut bytes = Vec::new();
        file.take(MAX_DAY_BYTES + 1)
            .read_to_end(&mut bytes)
            .context(ReadSnafu)?;
        ensure!(bytes.len() as u64 <= MAX_DAY_BYTES, InvalidSnafu);
        let day: Day = serde_json::from_slice(&bytes).context(JsonSnafu)?;
        ensure!(
            day.date == date && day.nodes.len() <= MAX_NODES + 1,
            InvalidSnafu
        );
        Ok(day)
    }

    /// Counters only grow. Comparing their sum avoids contending on a global
    /// dirty bit for every write. Save the sum of the actual snapshot, so any
    /// bytes arriving during serialization are picked up on the next tick.
    pub fn changes(&self, days: &BTreeMap<NaiveDate, Counters>) -> Vec<Day> {
        days.iter()
            .filter_map(|(date, nodes)| {
                let total = nodes.values().map(|counts| counts.total()).sum::<u128>();
                (total != self.saved.get(date).copied().unwrap_or(0))
                    .then(|| Day::snapshot(*date, nodes))
            })
            .collect()
    }

    pub fn save(&mut self, today: NaiveDate, changes: Vec<Day>) -> Result<(), Error> {
        for day in changes {
            let bytes = serde_json::to_vec(&day).context(JsonSnafu)?;
            ensure!(bytes.len() as u64 <= MAX_DAY_BYTES, InvalidSnafu);
            let path = self.directory.join(format!("{}.json", day.date));
            proxy_state::replace(&path, &bytes).context(SaveSnafu)?;
            self.saved.insert(day.date, day.total());
        }
        while let Some(&date) = self.saved.keys().next() {
            if (today - date).num_days() < RETAINED_DAYS as i64 {
                break;
            }
            remove(&self.directory.join(format!("{date}.json")))?;
            self.saved.remove(&date);
        }
        Ok(())
    }
}

fn remove(path: &Path) -> Result<(), Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::Save { source }),
    }
}
