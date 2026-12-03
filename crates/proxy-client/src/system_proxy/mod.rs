//! The on-disk journal is authoritative until every system write succeeds.
//! A separate, stable file lock protects it across CLI and GUI processes.
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

mod legacy;
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "windows", path = "windows.rs")]
mod platform;

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Record {
    Current(Saved<platform::Snapshot>),
    Legacy(legacy::LegacyRestorePoint),
}
#[derive(Deserialize, Serialize)]
struct Saved<T> {
    platform_proxy: T,
}

struct Journal {
    path: PathBuf,
    _lock: File,
}
impl Journal {
    fn lock(path: PathBuf) -> Result<Self> {
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        lock.try_lock()
            .context("another process owns system proxy settings, stop it before restoring")?;
        Ok(Self { path, _lock: lock })
    }

    fn recover(&self) -> Result<bool> {
        let bytes = match fs::read(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            result => result?,
        };
        match serde_json::from_slice(&bytes).context("read saved system proxy settings")? {
            Record::Current(saved) => saved.platform_proxy.restore()?,
            Record::Legacy(snapshot) => snapshot.apply()?,
        }
        fs::remove_file(&self.path)?;
        Ok(true)
    }

    fn store(&self, snapshot: &platform::Snapshot) -> Result<()> {
        let mut tmp = tempfile::NamedTempFile::new_in(
            self.path.parent().context("missing journal directory")?,
        )?;
        serde_json::to_writer(
            &mut tmp,
            &Saved {
                platform_proxy: snapshot,
            },
        )?;
        tmp.flush()?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(&self.path)?;
        Ok(())
    }
}
fn journal_path() -> PathBuf {
    proxy_core::config::default_state_dir().join("system-proxy-restore.json")
}

fn recover_at(path: &Path) -> Result<bool> {
    if !path.try_exists()? {
        return Ok(false);
    }
    Journal::lock(path.to_owned())?.recover()
}

/// Replay an abandoned journal. Active owners retain their settings.
pub fn recover() -> Result<bool> {
    recover_at(&journal_path())
}

/// Restore abandoned desktop settings after the caller has stopped its own session.
pub async fn restore_system_settings() -> Result<bool> {
    let proxy = recover();
    #[cfg(target_os = "macos")]
    {
        let dns = crate::client::macos_tun::recover_dns().await;
        Ok(proxy? | dns?)
    }
    #[cfg(not(target_os = "macos"))]
    proxy
}

pub fn restore_orphaned_system_proxy() -> bool {
    recover().unwrap_or_else(|error| {
        tracing::warn!(%error, "system proxy recovery deferred");
        false
    })
}

type Lease = Mutex<Option<Journal>>;
// Windows may receive WM_ENDSESSION after Dart's event loop has stopped.
static OWNER: Mutex<Weak<Lease>> = Mutex::new(Weak::new());

fn release(lease: &Lease) -> Result<bool> {
    let mut lease = lease
        .lock()
        .map_err(|_| anyhow::anyhow!("system proxy lease unavailable"))?;
    let Some(journal) = lease.as_ref() else {
        return Ok(false);
    };
    let restored = journal.recover()?;
    *lease = None;
    Ok(restored)
}

/// Called only at native session end, when the owning UI can no longer stop.
pub fn release_process_proxy() -> Result<bool> {
    let owner = OWNER
        .lock()
        .map_err(|_| anyhow::anyhow!("system proxy owner unavailable"))?
        .upgrade();
    owner.map_or(Ok(false), |lease| release(&lease))
}

pub struct SystemProxyGuard(Arc<Lease>);
impl SystemProxyGuard {
    pub fn new(port: u16) -> Option<Self> {
        Self::try_new(port)
            .map_err(|error| tracing::error!(%error, "could not enable system proxy"))
            .ok()
    }

    pub fn try_new(port: u16) -> Result<Self> {
        let path = journal_path();
        fs::create_dir_all(path.parent().context("missing journal directory")?)?;
        let journal = Journal::lock(path)?;
        journal.recover()?;
        let snapshot = platform::Snapshot::capture()?;
        journal.store(&snapshot)?;
        let guard = Self(Arc::new(Mutex::new(Some(journal))));
        snapshot.enable(port)?;
        *OWNER
            .lock()
            .map_err(|_| anyhow::anyhow!("system proxy owner unavailable"))? =
            Arc::downgrade(&guard.0);
        Ok(guard)
    }

    pub fn restore(&mut self) -> Result<()> {
        release(&self.0).map(|_| ())
    }
}
impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            tracing::error!(%error, "system proxy restore pending");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_cannot_take_an_active_lease_or_consume_a_damaged_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("restore.json");
        assert!(!recover_at(&path).unwrap());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        let owner = Journal::lock(path.clone()).unwrap();
        fs::write(&path, b"incomplete").unwrap();
        assert!(recover_at(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"incomplete");
        drop(owner);
        assert!(recover_at(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"incomplete");
    }
}
