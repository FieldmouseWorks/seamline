//! Versioned SQLite schema DDL, pragmas, and transactional migrations.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use seamline_six::{BackendError, StoreResult};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::map_sqlite_err;

/// Current SQLite schema version understood by `seamline-six-sqlite`.
pub const SQLITE_SCHEMA_VERSION: u32 = 1;

const SCHEMA_V1_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

-- Receiver state & recipient-partitioned structured incident index
CREATE TABLE IF NOT EXISTS receiver_feeds (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    commit_version INTEGER NOT NULL,
    generation TEXT,
    sequence INTEGER,
    payload_sha256 TEXT,
    source_verified_at TEXT,
    quarantined_generation TEXT,
    quarantined_sequence INTEGER,
    protocol_errors INTEGER NOT NULL DEFAULT 0,
    critical_rejections INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (publisher, feed)
);

CREATE TABLE IF NOT EXISTS receiver_retired_generations (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    generation TEXT NOT NULL,
    PRIMARY KEY (publisher, feed, generation),
    FOREIGN KEY (publisher, feed)
        REFERENCES receiver_feeds(publisher, feed)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS receiver_incidents (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    raw_revision INTEGER NOT NULL,
    raw_wire_sha256 TEXT NOT NULL,
    source_mode TEXT NOT NULL,
    source_closures TEXT NOT NULL,
    queue TEXT NOT NULL,
    priority_common INTEGER,
    place_name TEXT,
    city TEXT,
    updated_at TEXT,
    incident_json TEXT NOT NULL,
    PRIMARY KEY (publisher, feed, incident_id),
    FOREIGN KEY (publisher, feed)
        REFERENCES receiver_feeds(publisher, feed)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_recv_inc_queue_prio
    ON receiver_incidents(publisher, feed, queue, priority_common);
CREATE INDEX IF NOT EXISTS idx_recv_inc_city
    ON receiver_incidents(publisher, feed, city);
CREATE INDEX IF NOT EXISTS idx_recv_inc_place
    ON receiver_incidents(publisher, feed, place_name);

CREATE TABLE IF NOT EXISTS receiver_incident_agencies (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    agency TEXT NOT NULL,
    discipline TEXT,
    beat TEXT,
    dispatch_group TEXT,
    PRIMARY KEY (publisher, feed, incident_id, agency),
    FOREIGN KEY (publisher, feed, incident_id)
        REFERENCES receiver_incidents(publisher, feed, incident_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_recv_ag_beat
    ON receiver_incident_agencies(publisher, feed, beat);

CREATE TABLE IF NOT EXISTS receiver_incident_units (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    assignment_id TEXT NOT NULL,
    agency TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    callsign TEXT NOT NULL,
    active INTEGER NOT NULL,
    PRIMARY KEY (publisher, feed, incident_id, assignment_id),
    FOREIGN KEY (publisher, feed, incident_id)
        REFERENCES receiver_incidents(publisher, feed, incident_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_recv_units_lookup
    ON receiver_incident_units(publisher, feed, agency, unit_id, active);
CREATE INDEX IF NOT EXISTS idx_recv_units_callsign
    ON receiver_incident_units(publisher, feed, callsign);

CREATE TABLE IF NOT EXISTS receiver_watermarks (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    max_revision INTEGER NOT NULL,
    redacted_revision INTEGER,
    max_detail_revision INTEGER,
    rejected_detail_revision INTEGER,
    purged_revision INTEGER,
    ever_worked INTEGER NOT NULL,
    terminal_closed INTEGER NOT NULL,
    first_terminal_at TEXT,
    PRIMARY KEY (publisher, feed, incident_id),
    FOREIGN KEY (publisher, feed)
        REFERENCES receiver_feeds(publisher, feed)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS receiver_quarantined_incidents (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    quarantined_revision INTEGER NOT NULL,
    PRIMARY KEY (publisher, feed, incident_id),
    FOREIGN KEY (publisher, feed)
        REFERENCES receiver_feeds(publisher, feed)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS receiver_resources (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    agency TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    raw_revision INTEGER NOT NULL,
    raw_wire_sha256 TEXT NOT NULL,
    resource_json TEXT NOT NULL,
    PRIMARY KEY (publisher, feed, agency, resource_id),
    FOREIGN KEY (publisher, feed)
        REFERENCES receiver_feeds(publisher, feed)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS receiver_resource_watermarks (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    agency TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    max_revision INTEGER NOT NULL,
    last_wire_sha256 TEXT NOT NULL,
    withdrawn INTEGER NOT NULL,
    PRIMARY KEY (publisher, feed, agency, resource_id),
    FOREIGN KEY (publisher, feed)
        REFERENCES receiver_feeds(publisher, feed)
        ON DELETE CASCADE
);

-- Publisher identities, canonical state, read-only published bundles, pending exports
CREATE TABLE IF NOT EXISTS publisher_identities (
    publisher TEXT NOT NULL,
    scope_kind TEXT NOT NULL,
    scope_issuer TEXT NOT NULL,
    source_id TEXT NOT NULL,
    canonical_id TEXT NOT NULL,
    PRIMARY KEY (publisher, scope_kind, scope_issuer, source_id),
    UNIQUE (publisher, scope_kind, scope_issuer, canonical_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pub_id_eido_unique
    ON publisher_identities(scope_issuer, canonical_id)
    WHERE scope_kind = 'eido';

CREATE TABLE IF NOT EXISTS publisher_feeds (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    commit_version INTEGER NOT NULL,
    agency TEXT NOT NULL,
    mode TEXT,
    generation TEXT NOT NULL,
    next_sequence INTEGER NOT NULL,
    last_batch_revision INTEGER,
    last_batch_sha256 TEXT,
    observation_agencies_json TEXT NOT NULL,
    PRIMARY KEY (publisher, feed)
);

CREATE TABLE IF NOT EXISTS publisher_retired_generations (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    generation TEXT NOT NULL,
    PRIMARY KEY (publisher, feed, generation),
    FOREIGN KEY (publisher, feed)
        REFERENCES publisher_feeds(publisher, feed)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS publisher_records (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    source_id TEXT NOT NULL,
    six_id TEXT NOT NULL,
    record_json TEXT NOT NULL,
    PRIMARY KEY (publisher, feed, source_id),
    FOREIGN KEY (publisher, feed)
        REFERENCES publisher_feeds(publisher, feed)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS publisher_published (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    bundle_json TEXT NOT NULL,
    PRIMARY KEY (publisher, feed),
    FOREIGN KEY (publisher, feed)
        REFERENCES publisher_feeds(publisher, feed)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS publisher_pending (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    pending_json TEXT NOT NULL,
    PRIMARY KEY (publisher, feed),
    FOREIGN KEY (publisher, feed)
        REFERENCES publisher_feeds(publisher, feed)
        ON DELETE CASCADE
);

-- Exchange heads & metadata-only fenced tombstones
CREATE TABLE IF NOT EXISTS exchange_heads (
    publisher TEXT NOT NULL,
    feed TEXT NOT NULL,
    commit_version INTEGER NOT NULL,
    agency TEXT NOT NULL,
    kind TEXT NOT NULL,
    generation TEXT NOT NULL,
    sequence INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    state TEXT NOT NULL,
    raw_body TEXT,
    identity_etag TEXT NOT NULL,
    expired_at TEXT,
    retired_generations_json TEXT NOT NULL,
    PRIMARY KEY (publisher, feed)
);

-- Transactional audit outbox & external SQLite audit sink journal
CREATE TABLE IF NOT EXISTS audit_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    payload_bytes INTEGER NOT NULL,
    protective INTEGER NOT NULL,
    event_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_journal (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    at TEXT NOT NULL,
    family TEXT NOT NULL,
    operation TEXT NOT NULL,
    outcome TEXT NOT NULL,
    event_json TEXT NOT NULL
);
"#;

pub(crate) fn configure_and_migrate(conn: &mut Connection) -> StoreResult<()> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(map_sqlite_err)?;

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;

    let table_exists: bool = tx
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
            [],
            |_| Ok(true),
        )
        .optional()
        .map_err(map_sqlite_err)?
        .unwrap_or(false);

    let current_version: u32 = if table_exists {
        let max_v: Option<i64> = tx
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })
            .map_err(map_sqlite_err)?;
        match max_v {
            Some(v) if v < 0 => return Err(BackendError::Corrupt),
            Some(v) => u32::try_from(v).map_err(|_| BackendError::UnsupportedVersion)?,
            None => 0,
        }
    } else {
        0
    };

    if current_version > SQLITE_SCHEMA_VERSION {
        return Err(BackendError::UnsupportedVersion);
    }

    if current_version < 1 {
        tx.execute_batch(SCHEMA_V1_DDL).map_err(map_sqlite_err)?;
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(|_| BackendError::Corrupt)?;
        tx.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            rusqlite::params![1i64, now],
        )
        .map_err(map_sqlite_err)?;
    }

    // Ensure issuer-wide EIDO URN uniqueness index exists even on existing v1 DBs.
    tx.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_pub_id_eido_unique
             ON publisher_identities(scope_issuer, canonical_id)
             WHERE scope_kind = 'eido';",
    )
    .map_err(map_sqlite_err)?;

    // Ensure `redacted_revision` column exists on existing v1 DBs.
    let has_redacted_col: bool = {
        let mut stmt = tx
            .prepare("PRAGMA table_info(receiver_watermarks)")
            .map_err(map_sqlite_err)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_err)?;
        let mut found = false;
        while let Some(row) = rows.next().map_err(map_sqlite_err)? {
            let name: String = row.get(1).map_err(map_sqlite_err)?;
            if name == "redacted_revision" {
                found = true;
                break;
            }
        }
        found
    };
    if !has_redacted_col {
        tx.execute(
            "ALTER TABLE receiver_watermarks ADD COLUMN redacted_revision INTEGER",
            [],
        )
        .map_err(map_sqlite_err)?;
    }

    tx.commit().map_err(map_sqlite_err)?;
    Ok(())
}
