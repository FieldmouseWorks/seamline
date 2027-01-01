//! External SQLite portability reference implementing every public
//! `seamline-six` persistence and audit contract (`ReceiverBackend`,
//! `PublisherBackend`, `PublishedBundleReader`, `ExchangeBackend`,
//! `AuditOutbox`, and `AuditSink`).
//!
//! Security & operational boundary note:
//! SQLite here is a safe-Rust portability reference with **no encryption,
//! certification, or forensic-erasure claim**. Physical file deletion, WAL
//! journals, and backup retention require separate operational treatment
//! (see SQLite `PRAGMA secure_delete` documentation).

pub mod audit;
pub mod exchange;
pub mod publisher;
pub mod receiver;
pub mod schema;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{Connection, OpenFlags};
use seamline_six::{AuditOutboxLimits, BackendError, StoreResult};

pub use audit::SqliteAuditSink;
pub use receiver::{IncidentQuery, IndexedIncidentSummary};
pub use schema::SQLITE_SCHEMA_VERSION;

/// Safe, synchronous, `Send + Sync` SQLite implementation of every
/// `seamline-six` storage backend and outbox contract.
pub struct SqliteStore {
    path: PathBuf,
    canonical_path: PathBuf,
    conn: Mutex<Connection>,
    audit_limits: AuditOutboxLimits,
    protective_audit_gaps: AtomicU64,
}

impl SqliteStore {
    /// Opens or initializes a SQLite store at `path` using WAL mode,
    /// `synchronous = FULL`, `foreign_keys = ON`, restrictive `0o600` file
    /// permissions on Unix, and versioned schema migrations.
    pub fn open(path: impl Into<PathBuf>) -> StoreResult<Self> {
        Self::open_with_audit_limits(path, AuditOutboxLimits::default())
    }

    /// Opens or initializes a SQLite store with explicit [`AuditOutboxLimits`].
    pub fn open_with_audit_limits(
        path: impl Into<PathBuf>,
        audit_limits: AuditOutboxLimits,
    ) -> StoreResult<Self> {
        let path = path.into();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|_| BackendError::Unavailable)?;
        }

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut conn = Connection::open_with_flags(&path, flags).map_err(map_sqlite_open_err)?;

        restrict_permissions(&path);
        schema::configure_and_migrate(&mut conn)?;
        restrict_permissions(&path);
        let canonical_path = std::fs::canonicalize(&path).map_err(|_| BackendError::Unavailable)?;

        Ok(Self {
            path,
            canonical_path,
            conn: Mutex::new(conn),
            audit_limits,
            protective_audit_gaps: AtomicU64::new(0),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn audit_limits(&self) -> AuditOutboxLimits {
        self.audit_limits
    }

    /// Number of protective mutation audit events that overflowed outbox caps
    /// without blocking the protective state mutation.
    pub fn protective_audit_gaps(&self) -> u64 {
        self.protective_audit_gaps.load(Ordering::Relaxed)
    }

    /// Creates a separate [`SqliteAuditSink`] targeting the `audit_journal`
    /// table in the same SQLite database file (proving external `AuditSink`).
    pub fn open_audit_sink(&self) -> StoreResult<SqliteAuditSink> {
        SqliteAuditSink::open(&self.path)
    }

    pub(crate) fn lock_conn(&self) -> StoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| BackendError::Unavailable)
    }

    pub(crate) fn record_protective_gaps(&self, count: u64) {
        if count > 0 {
            self.protective_audit_gaps
                .fetch_add(count, Ordering::Relaxed);
        }
    }
}

#[cfg(unix)]
pub(crate) fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        if !suffix.is_empty() {
            os.push(suffix);
        }
        let target = PathBuf::from(os);
        let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
    }
}

#[cfg(not(unix))]
pub(crate) fn restrict_permissions(_path: &Path) {}

pub(crate) fn map_sqlite_open_err(err: rusqlite::Error) -> BackendError {
    match err {
        rusqlite::Error::SqliteFailure(code, _) => match code.code {
            rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt => {
                BackendError::Corrupt
            }
            _ => BackendError::Unavailable,
        },
        _ => BackendError::Unavailable,
    }
}

pub(crate) fn map_sqlite_err(err: rusqlite::Error) -> BackendError {
    match err {
        rusqlite::Error::SqliteFailure(code, _) => match code.code {
            rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt => {
                BackendError::Corrupt
            }
            rusqlite::ErrorCode::ConstraintViolation => BackendError::IdentityConflict,
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                BackendError::Unavailable
            }
            _ => BackendError::NotCommitted,
        },
        _ => BackendError::NotCommitted,
    }
}
