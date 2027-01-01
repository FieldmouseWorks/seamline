//! SQLite transactional [`AuditOutbox`] and external [`AuditSink`]
//! implementation.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use seamline_six::{
    AuditError, AuditEvent, AuditEventId, AuditOutbox, AuditOutboxLimits, AuditSink, BackendError,
    CommitAudit, StoreResult,
};
use time::format_description::well_known::Rfc3339;

use crate::{SqliteStore, map_sqlite_open_err, restrict_permissions, schema};

/// Enqueues [`CommitAudit`] events inside an already-open `BEGIN IMMEDIATE`
/// SQLite transaction so state mutation and audit acceptance commit atomically.
///
/// Returns the number of dropped overflow events if a `Protective` commit
/// proceeded under outbox saturation.
pub(crate) fn tx_enqueue_commit_audit(
    tx: &Transaction<'_>,
    audit: CommitAudit<'_>,
    limits: AuditOutboxLimits,
) -> StoreResult<u64> {
    let events = audit.events();
    if events.is_empty() {
        return Ok(0);
    }

    let (current_events, current_bytes): (i64, i64) = tx
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(payload_bytes), 0) FROM audit_outbox",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| BackendError::Audit(AuditError::PersistenceFailed))?;

    let mut used_events = usize::try_from(current_events.max(0)).unwrap_or(usize::MAX);
    let mut used_bytes = usize::try_from(current_bytes.max(0)).unwrap_or(usize::MAX);

    let mut encoded: Vec<(String, usize, bool)> = Vec::with_capacity(events.len());
    let mut incoming_total_bytes = 0usize;
    for ev in events {
        let line = ev.to_json_line().map_err(BackendError::Audit)?;
        let sz = line.len();
        incoming_total_bytes = incoming_total_bytes
            .checked_add(sz)
            .ok_or(BackendError::Audit(AuditError::Full))?;
        encoded.push((line, sz, ev.protective.unwrap_or(audit.is_protective())));
    }

    let all_fit = used_events.saturating_add(events.len()) <= limits.max_events
        && used_bytes.saturating_add(incoming_total_bytes) <= limits.max_bytes;

    match audit {
        CommitAudit::BestEffort => Ok(0),
        CommitAudit::Required(_) => {
            if !all_fit {
                return Err(BackendError::Audit(AuditError::Full));
            }
            let mut stmt = tx
                .prepare(
                    "INSERT OR IGNORE INTO audit_outbox (event_id, payload_bytes, protective, event_json)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|_| BackendError::Audit(AuditError::PersistenceFailed))?;
            for (ev, (line, sz, prot)) in events.iter().zip(encoded) {
                stmt.execute(params![ev.id.as_str(), sz as i64, i64::from(prot), line])
                    .map_err(|_| BackendError::Audit(AuditError::PersistenceFailed))?;
            }
            Ok(0)
        }
        CommitAudit::Protective(_) => {
            let mut stmt = tx
                .prepare(
                    "INSERT OR IGNORE INTO audit_outbox (event_id, payload_bytes, protective, event_json)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|_| BackendError::Audit(AuditError::PersistenceFailed))?;
            let mut dropped = 0u64;
            for (ev, (line, sz, prot)) in events.iter().zip(encoded) {
                if used_events.saturating_add(1) <= limits.max_events
                    && used_bytes.saturating_add(sz) <= limits.max_bytes
                {
                    let inserted = stmt
                        .execute(params![ev.id.as_str(), sz as i64, i64::from(prot), line])
                        .map_err(|_| BackendError::Audit(AuditError::PersistenceFailed))?;
                    if inserted > 0 {
                        used_events += 1;
                        used_bytes += sz;
                    }
                } else {
                    dropped += 1;
                }
            }
            Ok(dropped)
        }
    }
}

impl AuditOutbox for SqliteStore {
    fn enqueue(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let mut conn = self.conn.lock().map_err(|_| AuditError::Unavailable)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AuditError::PersistenceFailed)?;

        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM audit_outbox WHERE event_id = ?1",
                params![event.id.as_str()],
                |_| Ok(true),
            )
            .ok()
            .unwrap_or(false);
        if exists {
            tx.commit().map_err(|_| AuditError::PersistenceFailed)?;
            return Ok(());
        }

        let line = event.to_json_line()?;
        let sz = line.len();

        let (current_events, current_bytes): (i64, i64) = tx
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(payload_bytes), 0) FROM audit_outbox",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| AuditError::PersistenceFailed)?;

        let used_events = usize::try_from(current_events.max(0)).unwrap_or(usize::MAX);
        let used_bytes = usize::try_from(current_bytes.max(0)).unwrap_or(usize::MAX);
        if used_events.saturating_add(1) > self.audit_limits.max_events
            || used_bytes.saturating_add(sz) > self.audit_limits.max_bytes
        {
            return Err(AuditError::Full);
        }

        let prot = i64::from(event.protective.unwrap_or(false));
        tx.execute(
            "INSERT INTO audit_outbox (event_id, payload_bytes, protective, event_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![event.id.as_str(), sz as i64, prot, line],
        )
        .map_err(|_| AuditError::PersistenceFailed)?;
        tx.commit().map_err(|_| AuditError::PersistenceFailed)?;
        Ok(())
    }

    fn pending(&self, limit: usize) -> Result<Vec<AuditEvent>, AuditError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().map_err(|_| AuditError::Unavailable)?;
        let mut stmt = conn
            .prepare("SELECT event_json FROM audit_outbox ORDER BY seq ASC LIMIT ?1")
            .map_err(|_| AuditError::PersistenceFailed)?;
        let rows = stmt
            .query_map(params![limit as i64], |r| r.get::<_, String>(0))
            .map_err(|_| AuditError::PersistenceFailed)?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|_| AuditError::Corrupt)?;
            let ev: AuditEvent = serde_json::from_str(&json).map_err(|_| AuditError::Corrupt)?;
            out.push(ev);
        }
        Ok(out)
    }

    fn acknowledge(&self, id: AuditEventId) -> Result<(), AuditError> {
        let mut conn = self.conn.lock().map_err(|_| AuditError::Unavailable)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AuditError::PersistenceFailed)?;
        tx.execute(
            "DELETE FROM audit_outbox WHERE event_id = ?1",
            params![id.as_str()],
        )
        .map_err(|_| AuditError::PersistenceFailed)?;
        tx.commit().map_err(|_| AuditError::PersistenceFailed)?;
        Ok(())
    }
}

/// External SQLite [`AuditSink`] writing deduplicated audit events into the
/// `audit_journal` table (`INSERT OR IGNORE` keyed by `event_id`).
pub struct SqliteAuditSink {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl SqliteAuditSink {
    pub fn open(path: impl Into<PathBuf>) -> StoreResult<Self> {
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
        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads all delivered audit events stored in `audit_journal` in sequence order.
    pub fn list_events(&self) -> Result<Vec<AuditEvent>, AuditError> {
        let conn = self.conn.lock().map_err(|_| AuditError::Unavailable)?;
        let mut stmt = conn
            .prepare("SELECT event_json FROM audit_journal ORDER BY seq ASC")
            .map_err(|_| AuditError::PersistenceFailed)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|_| AuditError::PersistenceFailed)?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|_| AuditError::Corrupt)?;
            let ev: AuditEvent = serde_json::from_str(&json).map_err(|_| AuditError::Corrupt)?;
            out.push(ev);
        }
        Ok(out)
    }
}

impl AuditSink for SqliteAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let mut conn = self.conn.lock().map_err(|_| AuditError::Unavailable)?;
        let line = event.to_json_line()?;
        let at = event.at.format(&Rfc3339).map_err(|_| AuditError::Corrupt)?;
        let family = serde_json::to_string(&event.family).map_err(|_| AuditError::Corrupt)?;
        let operation = serde_json::to_string(&event.operation).map_err(|_| AuditError::Corrupt)?;
        let outcome = serde_json::to_string(&event.outcome).map_err(|_| AuditError::Corrupt)?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| AuditError::DeliveryFailed)?;
        tx.execute(
            "INSERT OR IGNORE INTO audit_journal (event_id, at, family, operation, outcome, event_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![event.id.as_str(), at, family, operation, outcome, line],
        )
        .map_err(|_| AuditError::DeliveryFailed)?;
        tx.commit().map_err(|_| AuditError::DeliveryFailed)?;
        Ok(())
    }
}
