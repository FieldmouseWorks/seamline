//! Crash-safe atomic file persistence, bounded reads, and exclusive process
//! directory locking (100% safe Rust, `#![forbid(unsafe_code)]`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use uuid::Uuid;

/// Errors from crash-safe atomic writes.
///
/// Crucially distinguishes failures BEFORE the atomic rename (previous file
/// remains intact) from a parent-directory `sync_all()` failure AFTER the
/// rename already succeeded on the filesystem (caller MUST NOT assume rollback
/// and SHOULD block further writes pending operator recovery).
#[derive(Debug, Error)]
pub enum AtomicWriteError {
    #[error("atomic write failed before commit for {}: {source}", path.display())]
    BeforeCommit {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "atomic rename succeeded for {} but parent directory fsync failed (state uncertain; recovery required): {source}",
        path.display()
    )]
    DirSyncAfterRename {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error(transparent)]
    AtomicWrite(#[from] AtomicWriteError),
    #[error("I/O error on {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("file {} exceeds maximum permitted size of {limit} bytes", path.display())]
    TooLarge { path: PathBuf, limit: usize },
    #[error("corrupt or unreadable checkpoint/JSON at {}: {source}", path.display())]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("unsupported checkpoint format version {found} at {} (expected {expected})", path.display())]
    UnsupportedVersion {
        path: PathBuf,
        found: u32,
        expected: u32,
    },
}

/// Exclusive process-level lock held over a state or exchange directory using
/// Rust's standard `File::lock()` (no `unsafe`).
#[derive(Debug)]
pub struct ProcessLock {
    _file: File,
    path: PathBuf,
}

impl ProcessLock {
    /// Acquires an exclusive lock on `<dir>/.seamline-six-<name>.lock`, creating
    /// `dir` if absent. Blocks until the lock is obtained.
    pub fn acquire_named(dir: &Path, name: &str) -> Result<Self, StorageError> {
        fs::create_dir_all(dir).map_err(|source| StorageError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let safe_name: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let lock_path = dir.join(format!(".seamline-six-{safe_name}.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|source| StorageError::Io {
                path: lock_path.clone(),
                source,
            })?;
        set_restrictive_permissions(&lock_path, &file).map_err(|source| StorageError::Io {
            path: lock_path.clone(),
            source,
        })?;
        file.lock().map_err(|source| StorageError::Io {
            path: lock_path.clone(),
            source,
        })?;
        Ok(Self {
            _file: file,
            path: lock_path,
        })
    }

    /// Acquires an exclusive lock on `<dir>/.seamline-six-default.lock`.
    pub fn acquire(dir: &Path) -> Result<Self, StorageError> {
        Self::acquire_named(dir, "default")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Normalizes `Path::parent()` so bare relative filenames such as `"feed.json"`
/// (whose `parent()` is `Some("")`) resolve to `"."` instead of failing on
/// `File::open("")`.
fn normalize_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Writes `bytes` to `path` via same-directory temporary file, optional `0o600`
/// restrictive permissions, `file.sync_all()`, atomic `fs::rename()`, and parent
/// directory `sync_all()`.
pub fn atomic_write_bytes(
    path: &Path,
    bytes: &[u8],
    restrictive_mode: bool,
) -> Result<(), AtomicWriteError> {
    let parent = normalize_parent(path);
    fs::create_dir_all(parent).map_err(|source| AtomicWriteError::BeforeCommit {
        path: path.to_path_buf(),
        source,
    })?;

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("seamline-six");
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        if restrictive_mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        if restrictive_mode {
            set_restrictive_permissions(&tmp_path, &file)?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AtomicWriteError::BeforeCommit {
            path: path.to_path_buf(),
            source,
        });
    }

    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AtomicWriteError::BeforeCommit {
            path: path.to_path_buf(),
            source,
        });
    }

    // Rename succeeded; fsync parent directory so durability survives power loss.
    let dir_sync = File::open(parent).and_then(|dir| dir.sync_all());
    if let Err(source) = dir_sync {
        return Err(AtomicWriteError::DirSyncAfterRename {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Serializes `value` as pretty UTF-8 JSON (with trailing newline) and writes
/// it atomically, failing BEFORE touching disk if the serialized bytes exceed
/// `max_bytes` so durable files can never be written larger than their reload
/// ceiling.
pub fn atomic_write_json_bounded<T: Serialize>(
    path: &Path,
    value: &T,
    max_bytes: usize,
    restrictive_mode: bool,
) -> Result<(), StorageError> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|source| StorageError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    bytes.push(b'\n');
    if bytes.len() > max_bytes {
        return Err(StorageError::TooLarge {
            path: path.to_path_buf(),
            limit: max_bytes,
        });
    }
    atomic_write_bytes(path, &bytes, restrictive_mode)?;
    Ok(())
}

/// Serializes `value` as pretty UTF-8 JSON (with trailing newline) and writes
/// it atomically with `0o600` permissions on Unix.
pub fn atomic_write_json<T: Serialize>(
    path: &Path,
    value: &T,
    restrictive_mode: bool,
) -> Result<(), StorageError> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|source| StorageError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    bytes.push(b'\n');
    atomic_write_bytes(path, &bytes, restrictive_mode)?;
    Ok(())
}

/// Reads at most `max_bytes` from `path`, failing cleanly before parsing if the
/// file exceeds `max_bytes`.
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, StorageError> {
    let file = File::open(path).map_err(|source| StorageError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let cap = max_bytes.saturating_add(1) as u64;
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|source| StorageError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > max_bytes {
        return Err(StorageError::TooLarge {
            path: path.to_path_buf(),
            limit: max_bytes,
        });
    }
    Ok(buf)
}

/// Reads and deserializes a bounded JSON checkpoint file. Returns `Ok(None)`
/// only when `path` does not exist; corrupt or oversized files always return
/// `Err` rather than silently resetting state.
pub fn read_optional_json<T: DeserializeOwned>(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<T>, StorageError> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = read_bounded_file(path, max_bytes)?;
    let parsed: T = serde_json::from_slice(&bytes).map_err(|source| StorageError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(Some(parsed))
}

#[cfg(unix)]
fn set_restrictive_permissions(_path: &Path, file: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_restrictive_permissions(_path: &Path, _file: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_sets_restrictive_mode_and_bounded_read_enforces_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("checkpoint.json");
        atomic_write_bytes(&path, b"{\"ok\":true}\n", true).expect("atomic write");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let got = read_bounded_file(&path, 12).expect("exact limit read");
        assert_eq!(got, b"{\"ok\":true}\n");
        let err = read_bounded_file(&path, 11).expect_err("limit+1 rejected");
        assert!(matches!(err, StorageError::TooLarge { .. }));
    }

    #[test]
    fn corrupt_checkpoint_fails_visibly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("corrupt.json");
        fs::write(&path, b"{truncated").expect("write");
        let err = read_optional_json::<serde_json::Value>(&path, 1024).expect_err("corrupt");
        assert!(matches!(err, StorageError::Json { .. }));
    }

    #[test]
    fn normalize_parent_maps_bare_filename_to_dot_and_bounded_write_preserves_existing() {
        assert_eq!(normalize_parent(Path::new("feed.json")), Path::new("."));
        assert_eq!(normalize_parent(Path::new("")), Path::new("."));
        assert_eq!(
            normalize_parent(Path::new("out/feed.json")),
            Path::new("out")
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        atomic_write_json_bounded(&path, &serde_json::json!({"ok": 1}), 1024, true)
            .expect("initial write");
        let err = atomic_write_json_bounded(
            &path,
            &serde_json::json!({"blob": "x".repeat(512)}),
            64,
            true,
        )
        .expect_err("oversized write must fail before touching disk");
        assert!(matches!(err, StorageError::TooLarge { limit: 64, .. }));
        // Existing durable file MUST remain untouched and readable.
        let preserved: serde_json::Value = read_optional_json(&path, 1024)
            .expect("reload")
            .expect("present");
        assert_eq!(preserved["ok"], 1);
    }
}
