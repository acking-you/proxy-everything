use std::fs;

use chrono::{Days, TimeZone};

use super::*;

fn endpoint() -> UpstreamAddress {
    UpstreamAddress::parse("quic://example.test:1081").unwrap()
}

#[test]
fn live_stream_splits_at_local_midnight_and_expiry_survives_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(DIRECTORY);
    let before = Local
        .with_ymd_and_hms(2026, 12, 31, 23, 59, 59)
        .single()
        .unwrap();
    let after = before + chrono::Duration::seconds(1);
    let history = Arc::new(History::open_at(path.clone(), before).unwrap());
    let mut meter = history.meter(endpoint(), Some("one".to_owned().try_into().unwrap()));
    meter.record_at(3, 5, before.into());
    let mut download = meter.clone();
    history.flush_using(|| before).unwrap();
    assert!(
        history
            .writer
            .lock()
            .changes(&history.calendar.lock().days)
            .is_empty()
    );
    meter.record_at(11, 0, after.into());
    let changes = history.writer.lock().changes(&history.calendar.lock().days);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].date, after.date_naive());
    download.record_at(0, 17, after.into());
    history.flush_using(|| after).unwrap();
    // Changing time zones across midnight must not overwrite the newer day.
    let west = Arc::new(History::open_at(path.clone(), before).unwrap());
    assert_eq!(west.snapshot_at(before).days.len(), 1);
    west.meter(endpoint(), Some("one".to_owned().try_into().unwrap()))
        .record_at(1, 1, after.into());
    west.flush_using(|| after).unwrap();
    let at_limit = before + Days::new(RETAINED_DAYS - 1);
    let restored = History::open_at(path.clone(), at_limit).unwrap();
    let snapshot = restored.snapshot_at(at_limit);
    assert_eq!(snapshot.days.len(), 2);
    let row = &snapshot.days[0].nodes[0];
    assert_eq!((row.upload, row.download), (3, 5));
    assert_eq!(row.endpoint(), Some(&endpoint()));
    assert_eq!(row.node_id().unwrap().as_str(), "one");
    let later = before + Days::new(RETAINED_DAYS);
    let _ = History::open_at(path.clone(), later).unwrap();
    assert!(!path.join("2026-12-31.json").exists());
    let saved: Day =
        serde_json::from_slice(&fs::read(path.join("2027-01-01.json")).unwrap()).unwrap();
    let row = &saved.nodes[0];
    assert_eq!((row.upload, row.download), (12, 18));
    let empty = later + Days::new(1);
    let reopened = History::open_at(path, empty).unwrap();
    assert!(reopened.snapshot_at(empty).days.is_empty());
}

#[test]
fn invalid_files_stay_intact_and_failed_checkpoints_retry_without_losing_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let folder = directory.path().join(DIRECTORY);
    fs::create_dir(&folder).unwrap();
    let path = folder.join(format!("{}.json", Local::now().date_naive()));
    fs::write(&path, b"broken").unwrap();
    assert!(History::open(directory.path()).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"broken");
    fs::remove_file(&path).unwrap();
    let history = Arc::new(History::open(directory.path()).unwrap());
    let mut meter = history.meter(endpoint(), None);
    fs::create_dir(&path).unwrap();
    meter.record(1, 2);
    assert!(history.flush().is_err());
    assert!(history.snapshot().save_failed);
    fs::remove_dir(&path).unwrap();
    meter.record(4, 8);
    history.flush().unwrap();
    let snapshot = History::open(directory.path()).unwrap().snapshot();
    assert!(!snapshot.save_failed);
    let row = &snapshot.days[0].nodes[0];
    assert_eq!((row.upload, row.download), (5, 10));
    // Only the last committed name is authoritative, even if an abandoned
    // temporary file contains a parseable checkpoint from the same day.
    fs::copy(&path, folder.join(".tmp-checkpoint")).unwrap();
    meter.record(3, 6);
    history.flush().unwrap();
    drop((history, meter));
    let reopened = History::open(directory.path()).unwrap().snapshot();
    let row = &reopened.days[0].nodes[0];
    assert_eq!((row.upload, row.download), (8, 16));
}

#[test]
fn excess_nodes_keep_daily_totals_bounded_and_do_not_displace_existing_pins() {
    let directory = tempfile::tempdir().unwrap();
    let history = Arc::new(History::open(directory.path()).unwrap());
    for port in 1..=(MAX_NODES as u16 + 3) {
        let mut node = endpoint();
        node.port = port;
        history.meter(node, None).record(1, 2);
    }
    let mut first = endpoint();
    first.port = 1;
    history.meter(first.clone(), None).record(7, 0);
    history.flush().unwrap();
    let snapshot = History::open(directory.path()).unwrap().snapshot();
    let rows = &snapshot.days[0].nodes;
    assert_eq!(rows.len(), MAX_NODES + 1);
    let overflow = rows.iter().find(|row| row.endpoint().is_none()).unwrap();
    assert_eq!((overflow.upload, overflow.download), (3, 6));
    assert_eq!(
        rows.iter()
            .find(|row| row.endpoint() == Some(&first))
            .unwrap()
            .upload,
        8
    );
}
