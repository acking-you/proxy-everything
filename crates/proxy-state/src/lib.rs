//! Process state paths and same-directory durable replacement for profile files.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Optional override for the persisted server state directory.
pub fn proxy_data_dir() -> Option<PathBuf> {
    std::env::var_os("PROXY_DATA_DIR").and_then(|value| {
        if value.is_empty() {
            None
        } else {
            Some(PathBuf::from(value))
        }
    })
}

/// Default directory used to store relay and node state.
pub fn default_state_dir() -> PathBuf {
    proxy_data_dir().unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".proxy-everything")
    })
}

/// Leave the previous file intact on any error before the atomic rename.
/// On Unix, also request persistence of the new directory entry.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_with(path, |file| file.write_all(bytes))
}

/// Stream a replacement through a temporary file with the same durability as [`replace`].
pub fn replace_with(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    write(file.as_file_mut())?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    // Syncing the temporary inode alone can leave the old name in place
    // after a restart. A successful rename is already visible to readers,
    // so returning an error here would split the disk and in-memory states.
    #[cfg(unix)]
    if let Err(error) = std::fs::File::open(parent).and_then(|dir| dir.sync_all()) {
        tracing::warn!(%error, "state file replaced but directory sync failed");
    }
    Ok(())
}
