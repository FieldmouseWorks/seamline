//! SQLite [`PublisherBackend`] and read-only [`PublishedBundleReader`]
//! implementations.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use seamline_six::{
    AgencyEntry, BackendError, CommitAudit, CommitReceipt, CommitVersion, FeedKey, IdentityReader,
    IdentityRequest, IdentityScope, Loaded, PendingPublication, ProcessLock, PublishedBundle,
    PublishedBundleReader, PublishedIncidentRecord, PublisherBackend, PublisherChanges,
    PublisherState, ResolvedIdentity, SourceMode, StoreResult, opaque_audit_incident_id,
};
use uuid::Uuid;

use crate::audit::tx_enqueue_commit_audit;
use crate::{SqliteStore, map_sqlite_err};

impl PublisherBackend for SqliteStore {
    fn resolve_ids(
        &self,
        requests: &[IdentityRequest],
        audit: CommitAudit<'_>,
    ) -> StoreResult<Vec<ResolvedIdentity>> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        let mut results = Vec::with_capacity(requests.len());
        let mut any_allocated = false;

        for req in requests {
            let (scope_kind, scope_issuer) = scope_columns(&req.scope);
            let existing: Option<String> = tx
                .query_row(
                    "SELECT canonical_id FROM publisher_identities
                     WHERE publisher = ?1 AND scope_kind = ?2 AND scope_issuer = ?3 AND source_id = ?4",
                    params![req.publisher, scope_kind, scope_issuer, req.source_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(map_sqlite_err)?;

            if let Some(existing_id) = existing {
                if let Some(proposed) = &req.proposed_id
                    && proposed != &existing_id
                {
                    return Err(BackendError::IdentityConflict);
                }
                results.push(ResolvedIdentity {
                    publisher: req.publisher.clone(),
                    scope: req.scope.clone(),
                    source_id: req.source_id.clone(),
                    canonical_id: existing_id,
                    newly_allocated: false,
                });
            } else {
                let canonical_id = match &req.proposed_id {
                    Some(proposed) => proposed.clone(),
                    None => match &req.scope {
                        IdentityScope::SixIncident => format!("six-{}", Uuid::new_v4().simple()),
                        IdentityScope::EidoIncident { .. } => {
                            return Err(BackendError::IdentityConflict);
                        }
                    },
                };
                // UNIQUE(publisher, scope_kind, scope_issuer, canonical_id) rejects collisions.
                tx.execute(
                    "INSERT INTO publisher_identities
                     (publisher, scope_kind, scope_issuer, source_id, canonical_id)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        req.publisher,
                        scope_kind,
                        scope_issuer,
                        req.source_id,
                        canonical_id,
                    ],
                )
                .map_err(map_sqlite_err)?;
                any_allocated = true;
                results.push(ResolvedIdentity {
                    publisher: req.publisher.clone(),
                    scope: req.scope.clone(),
                    source_id: req.source_id.clone(),
                    canonical_id,
                    newly_allocated: true,
                });
            }
        }

        let gaps = if any_allocated {
            tx_enqueue_commit_audit(&tx, audit, self.audit_limits)?
        } else {
            0
        };
        tx.commit().map_err(map_sqlite_err)?;
        self.record_protective_gaps(gaps);
        Ok(results)
    }

    fn load(&self, key: &FeedKey) -> StoreResult<Loaded<PublisherState>> {
        let mut conn = self.lock_conn()?;
        // Wrap the entire multi-table publisher load in ONE deferred read
        // transaction so WAL snapshots stay consistent across all SELECTs.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(map_sqlite_err)?;
        struct PubFeedRow {
            commit_ver: i64,
            agency: String,
            mode_s: Option<String>,
            generation: String,
            next_seq: i64,
            last_batch_rev: Option<i64>,
            last_batch_sha: Option<String>,
            obs_ag_json: String,
        }
        let row: Option<PubFeedRow> = tx
            .query_row(
                "SELECT commit_version, agency, mode, generation, next_sequence,
                        last_batch_revision, last_batch_sha256, observation_agencies_json
                 FROM publisher_feeds
                 WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| {
                    Ok(PubFeedRow {
                        commit_ver: r.get(0)?,
                        agency: r.get(1)?,
                        mode_s: r.get(2)?,
                        generation: r.get(3)?,
                        next_seq: r.get(4)?,
                        last_batch_rev: r.get(5)?,
                        last_batch_sha: r.get(6)?,
                        obs_ag_json: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some(PubFeedRow {
            commit_ver,
            agency,
            mode_s,
            generation,
            next_seq,
            last_batch_rev,
            last_batch_sha,
            obs_ag_json,
        }) = row
        else {
            return Ok(Loaded {
                version: CommitVersion::UNINITIALIZED,
                state: None,
            });
        };

        let version = CommitVersion(u64::try_from(commit_ver).map_err(|_| BackendError::Corrupt)?);
        let mode: Option<SourceMode> = mode_s
            .as_deref()
            .map(|s| serde_json::from_str(s).map_err(|_| BackendError::Corrupt))
            .transpose()?;
        let next_sequence = u64::try_from(next_seq).map_err(|_| BackendError::Corrupt)?;
        let last_batch_revision = last_batch_rev
            .map(|v| u64::try_from(v).map_err(|_| BackendError::Corrupt))
            .transpose()?;
        let observation_agencies: BTreeMap<String, AgencyEntry> =
            serde_json::from_str(&obs_ag_json).map_err(|_| BackendError::Corrupt)?;

        let mut retired_generations = BTreeSet::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT generation FROM publisher_retired_generations
                     WHERE publisher = ?1 AND feed = ?2",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![key.publisher, key.feed], |r| r.get::<_, String>(0))
                .map_err(map_sqlite_err)?;
            for r in rows {
                retired_generations.insert(r.map_err(map_sqlite_err)?);
            }
        }

        let mut records = BTreeMap::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT source_id, record_json FROM publisher_records
                     WHERE publisher = ?1 AND feed = ?2",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![key.publisher, key.feed], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(map_sqlite_err)?;
            for r in rows {
                let (sid, json) = r.map_err(map_sqlite_err)?;
                let rec: PublishedIncidentRecord =
                    serde_json::from_str(&json).map_err(|_| BackendError::Corrupt)?;
                records.insert(sid, rec);
            }
        }

        let published: Option<PublishedBundle> = tx
            .query_row(
                "SELECT bundle_json FROM publisher_published WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(map_sqlite_err)?
            .map(|j| serde_json::from_str(&j).map_err(|_| BackendError::Corrupt))
            .transpose()?;

        let pending_publication: Option<PendingPublication> = tx
            .query_row(
                "SELECT pending_json FROM publisher_pending WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(map_sqlite_err)?
            .map(|j| serde_json::from_str(&j).map_err(|_| BackendError::Corrupt))
            .transpose()?;

        Ok(Loaded {
            version,
            state: Some(PublisherState {
                publisher: key.publisher.clone(),
                agency,
                feed: key.feed.clone(),
                mode,
                generation,
                next_sequence,
                retired_generations,
                last_batch_revision,
                last_batch_sha256: last_batch_sha,
                records,
                observation_agencies,
                published,
                pending_publication,
            }),
        })
    }

    fn commit(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        changes: &PublisherChanges,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        let existing_ver: Option<i64> = tx
            .query_row(
                "SELECT commit_version FROM publisher_feeds WHERE publisher = ?1 AND feed = ?2",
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
        let next_seq_i64 =
            i64::try_from(changes.next_sequence).map_err(|_| BackendError::LimitExceeded)?;
        let last_batch_rev = changes
            .last_batch_revision
            .map(|v| i64::try_from(v).map_err(|_| BackendError::LimitExceeded))
            .transpose()?;
        let mode_s = changes
            .mode
            .map(|m| serde_json::to_string(&m).map_err(|_| BackendError::Corrupt))
            .transpose()?;
        let obs_ag_json = serde_json::to_string(&changes.observation_agencies)
            .map_err(|_| BackendError::Corrupt)?;

        if existing_ver.is_some() {
            tx.execute(
                "UPDATE publisher_feeds
                 SET commit_version = ?3, agency = ?4, mode = ?5, generation = ?6,
                     next_sequence = ?7, last_batch_revision = ?8, last_batch_sha256 = ?9,
                     observation_agencies_json = ?10
                 WHERE publisher = ?1 AND feed = ?2",
                params![
                    key.publisher,
                    key.feed,
                    next_ver_i64,
                    changes.agency,
                    mode_s,
                    changes.generation,
                    next_seq_i64,
                    last_batch_rev,
                    changes.last_batch_sha256,
                    obs_ag_json,
                ],
            )
            .map_err(map_sqlite_err)?;
        } else {
            tx.execute(
                "INSERT INTO publisher_feeds
                 (publisher, feed, commit_version, agency, mode, generation, next_sequence,
                  last_batch_revision, last_batch_sha256, observation_agencies_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    key.publisher,
                    key.feed,
                    next_ver_i64,
                    changes.agency,
                    mode_s,
                    changes.generation,
                    next_seq_i64,
                    last_batch_rev,
                    changes.last_batch_sha256,
                    obs_ag_json,
                ],
            )
            .map_err(map_sqlite_err)?;
        }

        // Retired generations
        for g in &changes.retired_generations {
            tx.execute(
                "INSERT OR IGNORE INTO publisher_retired_generations (publisher, feed, generation)
                 VALUES (?1, ?2, ?3)",
                params![key.publisher, key.feed, g],
            )
            .map_err(map_sqlite_err)?;
        }

        // Records
        for sid in &changes.remove_record_source_ids {
            tx.execute(
                "DELETE FROM publisher_records WHERE publisher = ?1 AND feed = ?2 AND source_id = ?3",
                params![key.publisher, key.feed, sid],
            )
            .map_err(map_sqlite_err)?;
        }
        for rec in &changes.upsert_records {
            let rec_json = serde_json::to_string(rec).map_err(|_| BackendError::Corrupt)?;
            tx.execute(
                "INSERT OR REPLACE INTO publisher_records
                 (publisher, feed, source_id, six_id, record_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![key.publisher, key.feed, rec.source_id, rec.six_id, rec_json],
            )
            .map_err(map_sqlite_err)?;
        }

        // Authorized published bundle (stored in separate table for read-only boundary).
        if let Some(opt_bundle) = &changes.published {
            match opt_bundle {
                Some(bundle) => {
                    let json = serde_json::to_string(bundle).map_err(|_| BackendError::Corrupt)?;
                    tx.execute(
                        "INSERT OR REPLACE INTO publisher_published (publisher, feed, bundle_json)
                         VALUES (?1, ?2, ?3)",
                        params![key.publisher, key.feed, json],
                    )
                    .map_err(map_sqlite_err)?;
                }
                None => {
                    tx.execute(
                        "DELETE FROM publisher_published WHERE publisher = ?1 AND feed = ?2",
                        params![key.publisher, key.feed],
                    )
                    .map_err(map_sqlite_err)?;
                }
            }
        }

        // Pending publication export state.
        if let Some(opt_pending) = &changes.pending_publication {
            match opt_pending {
                Some(pending) => {
                    let json = serde_json::to_string(pending).map_err(|_| BackendError::Corrupt)?;
                    tx.execute(
                        "INSERT OR REPLACE INTO publisher_pending (publisher, feed, pending_json)
                         VALUES (?1, ?2, ?3)",
                        params![key.publisher, key.feed, json],
                    )
                    .map_err(map_sqlite_err)?;
                }
                None => {
                    tx.execute(
                        "DELETE FROM publisher_pending WHERE publisher = ?1 AND feed = ?2",
                        params![key.publisher, key.feed],
                    )
                    .map_err(map_sqlite_err)?;
                }
            }
        }

        let gaps = tx_enqueue_commit_audit(&tx, audit, self.audit_limits)?;
        tx.commit().map_err(map_sqlite_err)?;
        self.record_protective_gaps(gaps);
        Ok(CommitReceipt::new(next_version, gaps))
    }

    fn acquire_feed_export_lock(&self, key: &FeedKey) -> StoreResult<Option<Box<dyn Send + Sync>>> {
        let lock_dir = self
            .canonical_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(".seamline-locks");
        let db_id = self.canonical_path.to_string_lossy();
        let digest =
            opaque_audit_incident_id(&format!("{}\0{}\0{}", db_id, key.publisher, key.feed));
        let hex = digest.strip_prefix("sha256:").unwrap_or(&digest);
        let lock = ProcessLock::acquire_named(&lock_dir, &format!("pub-export-{}", &hex[..24]))
            .map_err(|_| BackendError::Unavailable)?;
        Ok(Some(Box::new(lock)))
    }

    fn published(&self, key: &FeedKey) -> StoreResult<Option<PublishedBundle>> {
        // Strictly queries ONLY `publisher_published`, never reading canonical
        // `publisher_records` observations.
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT bundle_json FROM publisher_published WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        let Some(json) = json else {
            return Ok(None);
        };
        let bundle: PublishedBundle =
            serde_json::from_str(&json).map_err(|_| BackendError::Corrupt)?;
        if bundle.publisher != key.publisher || bundle.feed != key.feed {
            return Err(BackendError::Corrupt);
        }
        Ok(Some(bundle))
    }
}

impl PublishedBundleReader for SqliteStore {
    fn published(&self, key: &FeedKey) -> StoreResult<Option<PublishedBundle>> {
        PublisherBackend::published(self, key)
    }
}

impl IdentityReader for SqliteStore {
    fn lookup_id(
        &self,
        publisher: &str,
        scope: &IdentityScope,
        source_id: &str,
    ) -> StoreResult<Option<String>> {
        let conn = self.lock_conn()?;
        let (scope_kind, scope_issuer) = scope_columns(scope);
        conn.query_row(
            "SELECT canonical_id FROM publisher_identities
             WHERE publisher = ?1 AND scope_kind = ?2 AND scope_issuer = ?3 AND source_id = ?4",
            params![publisher, scope_kind, scope_issuer, source_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)
    }
}

fn scope_columns(scope: &IdentityScope) -> (&'static str, &str) {
    match scope {
        IdentityScope::SixIncident => ("six", ""),
        IdentityScope::EidoIncident { issuer } => ("eido", issuer.as_str()),
    }
}
