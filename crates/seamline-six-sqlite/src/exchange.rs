//! SQLite [`ExchangeBackend`] implementation supporting live payloads,
//! metadata-only fenced tombstones, CAS concurrency, and transactional audit.

use std::collections::BTreeSet;

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use seamline_six::{
    BackendError, CommitAudit, CommitReceipt, CommitVersion, ExchangeBackend, ExchangeHead,
    ExchangeHeadState, FeedKey, FeedKind, Loaded, StoreResult,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::audit::tx_enqueue_commit_audit;
use crate::{SqliteStore, map_sqlite_err};

struct ExchangeHeadRow {
    commit_ver: i64,
    agency: String,
    kind_s: String,
    generation: String,
    seq: i64,
    updated_s: String,
    state_s: String,
    raw_body: Option<String>,
    identity_etag: String,
    expired_s: Option<String>,
    retired_json: String,
}

impl ExchangeBackend for SqliteStore {
    fn load_head(&self, key: &FeedKey) -> StoreResult<Loaded<ExchangeHead>> {
        let conn = self.lock_conn()?;
        let row: Option<ExchangeHeadRow> = conn
            .query_row(
                "SELECT commit_version, agency, kind, generation, sequence, updated_at,
                        state, raw_body, identity_etag, expired_at, retired_generations_json
                 FROM exchange_heads
                 WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| {
                    Ok(ExchangeHeadRow {
                        commit_ver: r.get(0)?,
                        agency: r.get(1)?,
                        kind_s: r.get(2)?,
                        generation: r.get(3)?,
                        seq: r.get(4)?,
                        updated_s: r.get(5)?,
                        state_s: r.get(6)?,
                        raw_body: r.get(7)?,
                        identity_etag: r.get(8)?,
                        expired_s: r.get(9)?,
                        retired_json: r.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some(ExchangeHeadRow {
            commit_ver,
            agency,
            kind_s,
            generation,
            seq,
            updated_s,
            state_s,
            raw_body,
            identity_etag,
            expired_s,
            retired_json,
        }) = row
        else {
            return Ok(Loaded {
                version: CommitVersion::UNINITIALIZED,
                state: None,
            });
        };

        let version = CommitVersion(u64::try_from(commit_ver).map_err(|_| BackendError::Corrupt)?);
        let kind: FeedKind = serde_json::from_str(&kind_s).map_err(|_| BackendError::Corrupt)?;
        let sequence = u64::try_from(seq).map_err(|_| BackendError::Corrupt)?;
        let updated_at =
            OffsetDateTime::parse(&updated_s, &Rfc3339).map_err(|_| BackendError::Corrupt)?;
        let retired_generations: BTreeSet<String> =
            serde_json::from_str(&retired_json).map_err(|_| BackendError::Corrupt)?;

        let body = match state_s.as_str() {
            "live" => {
                let raw_body = raw_body.ok_or(BackendError::Corrupt)?;
                ExchangeHeadState::Live {
                    raw_body,
                    identity_etag,
                }
            }
            "tombstone" => {
                let exp_str = expired_s.ok_or(BackendError::Corrupt)?;
                let expired_at =
                    OffsetDateTime::parse(&exp_str, &Rfc3339).map_err(|_| BackendError::Corrupt)?;
                ExchangeHeadState::Tombstone {
                    expired_at,
                    last_identity_etag: identity_etag,
                }
            }
            _ => return Err(BackendError::Corrupt),
        };

        Ok(Loaded {
            version,
            state: Some(ExchangeHead {
                publisher: key.publisher.clone(),
                agency,
                feed: key.feed.clone(),
                kind,
                generation,
                sequence,
                retired_generations,
                updated_at,
                body,
            }),
        })
    }

    fn compare_and_swap(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        next: &ExchangeHead,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt> {
        if next.publisher != key.publisher || next.feed != key.feed {
            return Err(BackendError::Corrupt);
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        let existing_ver: Option<i64> = tx
            .query_row(
                "SELECT commit_version FROM exchange_heads WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let current_version = match existing_ver {
            Some(v) => u64::try_from(v).map_err(|_| BackendError::Corrupt)?,
            None => 0,
        };
        if current_version != expected.0 {
            return Err(BackendError::Conflict {
                actual: CommitVersion(current_version),
            });
        }
        let next_version = CommitVersion(current_version).next()?;
        let next_ver_i64 =
            i64::try_from(next_version.0).map_err(|_| BackendError::LimitExceeded)?;
        let seq_i64 = i64::try_from(next.sequence).map_err(|_| BackendError::LimitExceeded)?;
        let kind_s = serde_json::to_string(&next.kind).map_err(|_| BackendError::Corrupt)?;
        let updated_s = next
            .updated_at
            .format(&Rfc3339)
            .map_err(|_| BackendError::Corrupt)?;
        let retired_json =
            serde_json::to_string(&next.retired_generations).map_err(|_| BackendError::Corrupt)?;

        let (state_s, raw_body, identity_etag, expired_s) = match &next.body {
            ExchangeHeadState::Live {
                raw_body,
                identity_etag,
            } => (
                "live",
                Some(raw_body.as_str()),
                identity_etag.as_str(),
                None,
            ),
            ExchangeHeadState::Tombstone {
                expired_at,
                last_identity_etag,
            } => (
                "tombstone",
                None,
                last_identity_etag.as_str(),
                Some(
                    expired_at
                        .format(&Rfc3339)
                        .map_err(|_| BackendError::Corrupt)?,
                ),
            ),
        };

        tx.execute(
            "INSERT INTO exchange_heads
             (publisher, feed, commit_version, agency, kind, generation, sequence,
              updated_at, state, raw_body, identity_etag, expired_at, retired_generations_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(publisher, feed) DO UPDATE SET
                 commit_version = excluded.commit_version,
                 agency = excluded.agency,
                 kind = excluded.kind,
                 generation = excluded.generation,
                 sequence = excluded.sequence,
                 updated_at = excluded.updated_at,
                 state = excluded.state,
                 raw_body = excluded.raw_body,
                 identity_etag = excluded.identity_etag,
                 expired_at = excluded.expired_at,
                 retired_generations_json = excluded.retired_generations_json",
            params![
                key.publisher,
                key.feed,
                next_ver_i64,
                next.agency,
                kind_s,
                next.generation,
                seq_i64,
                updated_s,
                state_s,
                raw_body,
                identity_etag,
                expired_s,
                retired_json,
            ],
        )
        .map_err(map_sqlite_err)?;

        let gaps = tx_enqueue_commit_audit(&tx, audit, self.audit_limits)?;
        tx.commit().map_err(map_sqlite_err)?;
        self.record_protective_gaps(gaps);
        Ok(CommitReceipt::new(next_version, gaps))
    }
}
