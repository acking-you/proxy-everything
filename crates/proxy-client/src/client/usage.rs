//! The listener owns checkpoint scheduling. The profile owner performs the
//! final flush after all its connections, including UDP, have drained.
use std::sync::Arc;
use std::time::Duration;

use proxy_core::upstream::UpstreamAddress;
use proxy_core::util::error_report;
use proxy_usage::{History, Meter};

pub type HistoryRef<'a> = Option<&'a Arc<History>>;

pub(super) fn meter(history: HistoryRef<'_>, host: &str, port: u16) -> Option<Meter> {
    let history = history?;
    let endpoint = UpstreamAddress::from_host(host, port).ok()?;
    Some(history.meter(endpoint, None))
}

pub(super) async fn checkpoints(history: HistoryRef<'_>) {
    if let Some(history) = history {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            flush(history.clone()).await;
        }
    }
    std::future::pending::<()>().await
}

pub async fn flush(history: Arc<History>) {
    match tokio::task::spawn_blocking(move || history.flush()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::warn!(error = %error_report(&error), "cannot save traffic history")
        }
        Err(error) => tracing::warn!(%error, "traffic history checkpoint task failed"),
    }
}
