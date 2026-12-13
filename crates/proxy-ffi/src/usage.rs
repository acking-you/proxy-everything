//! The dashboard and the listener share a single writer per profile. A query
//! after stop can reopen history without starting a proxy or owning its handle.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use proxy_usage::{Error, History};

pub(crate) fn open(directory: &Path) -> Result<Arc<History>, Error> {
    static PROFILES: LazyLock<Mutex<HashMap<PathBuf, Weak<History>>>> =
        LazyLock::new(Mutex::default);
    let mut profiles = PROFILES.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(history) = profiles.get(directory).and_then(Weak::upgrade) {
        return Ok(history);
    }
    profiles.retain(|_, history| history.strong_count() != 0);
    let history = Arc::new(History::open(directory)?);
    profiles.insert(directory.to_owned(), Arc::downgrade(&history));
    Ok(history)
}
