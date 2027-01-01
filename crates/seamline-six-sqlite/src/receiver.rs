//! SQLite [`ReceiverBackend`] implementation and recipient-partitioned
//! structured incident indexing (`queue`, `priority`, `placeName`, `city`,
//! `servingAgencies[].beat`, and unit membership).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use seamline_six::{
    BackendError, ClosureCapability, CommitAudit, CommitReceipt, CommitVersion, DurableFeedMeta,
    DurableIncidentRecord, DurableResourceRecord, FeedKey, FleetResource, Incident,
    IncidentWatermark, Loaded, QuarantinedFeed, QueueState, ReceiverBackend, ReceiverChanges,
    ReceiverState, ResourceKey, ResourceWatermark, SourceMode, StoreResult,
    scrub_incident_for_durable_storage,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::audit::tx_enqueue_commit_audit;
use crate::{SqliteStore, map_sqlite_err};

/// Recipient-partitioned structured incident query executed directly over
/// SQLite index tables WITHOUT deserializing incident JSON payloads.
///
/// By default (`include_quarantined: false`), incidents belonging to a
/// quarantined feed or individually quarantined after an unknown critical
/// extension are excluded so consumers never mistake quarantined records for
/// ordinary authorized results.
#[derive(Debug, Clone, Default)]
pub struct IncidentQuery {
    pub publisher: String,
    pub feed: String,
    pub queue: Option<QueueState>,
    pub min_priority: Option<u8>,
    pub city: Option<String>,
    pub place_name: Option<String>,
    pub beat: Option<String>,
    pub unit_agency: Option<String>,
    pub unit_id: Option<String>,
    pub active_units_only: bool,
    /// When `true`, explicitly include quarantined feeds/incidents (each row
    /// still reports its `quarantined` status explicitly).
    pub include_quarantined: bool,
}

/// Structured summary row returned by [`SqliteStore::query_incidents`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedIncidentSummary {
    pub incident_id: String,
    pub queue: QueueState,
    pub priority_common: Option<u8>,
    pub place_name: Option<String>,
    pub city: Option<String>,
    pub revision: i64,
    pub quarantined: bool,
}

impl SqliteStore {
    /// Executes a recipient-partitioned structured query across queue,
    /// priority, place name, city, serving-agency beat, and unit membership
    /// using SQLite index tables ONLY (never deserializing `incident_json`).
    ///
    /// Excludes quarantined feeds and quarantined incidents unless
    /// `filter.include_quarantined` is explicitly enabled.
    pub fn query_incidents(
        &self,
        filter: &IncidentQuery,
    ) -> StoreResult<Vec<IndexedIncidentSummary>> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(map_sqlite_err)?;
        let mut sql = String::from(
            "SELECT DISTINCT i.incident_id, i.queue, i.priority_common, i.place_name, i.city, i.raw_revision,
                    (f.quarantined_generation IS NOT NULL OR q.incident_id IS NOT NULL) AS is_quarantined
             FROM receiver_incidents i
             INNER JOIN receiver_feeds f
                 ON f.publisher = i.publisher AND f.feed = i.feed
             LEFT JOIN receiver_quarantined_incidents q
                 ON q.publisher = i.publisher AND q.feed = i.feed AND q.incident_id = i.incident_id",
        );
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        let mut clauses: Vec<String> = Vec::new();

        if filter.beat.is_some() {
            sql.push_str(
                " INNER JOIN receiver_incident_agencies a
                  ON a.publisher = i.publisher AND a.feed = i.feed AND a.incident_id = i.incident_id",
            );
        }
        if filter.unit_agency.is_some() || filter.unit_id.is_some() || filter.active_units_only {
            sql.push_str(
                " INNER JOIN receiver_incident_units u
                  ON u.publisher = i.publisher AND u.feed = i.feed AND u.incident_id = i.incident_id",
            );
        }

        clauses.push("i.publisher = ?".into());
        binds.push(rusqlite::types::Value::Text(filter.publisher.clone()));
        clauses.push("i.feed = ?".into());
        binds.push(rusqlite::types::Value::Text(filter.feed.clone()));

        if !filter.include_quarantined {
            clauses.push("f.quarantined_generation IS NULL AND q.incident_id IS NULL".into());
        }

        if let Some(q) = filter.queue {
            clauses.push("i.queue = ?".into());
            binds.push(rusqlite::types::Value::Text(queue_to_str(q).to_owned()));
        }
        if let Some(min_p) = filter.min_priority {
            clauses.push("i.priority_common >= ?".into());
            binds.push(rusqlite::types::Value::Integer(i64::from(min_p)));
        }
        if let Some(city) = &filter.city {
            clauses.push("i.city = ?".into());
            binds.push(rusqlite::types::Value::Text(city.clone()));
        }
        if let Some(place) = &filter.place_name {
            clauses.push("i.place_name = ?".into());
            binds.push(rusqlite::types::Value::Text(place.clone()));
        }
        if let Some(beat) = &filter.beat {
            clauses.push("a.beat = ?".into());
            binds.push(rusqlite::types::Value::Text(beat.clone()));
        }
        if let Some(ua) = &filter.unit_agency {
            clauses.push("u.agency = ?".into());
            binds.push(rusqlite::types::Value::Text(ua.clone()));
        }
        if let Some(uid) = &filter.unit_id {
            clauses.push("u.unit_id = ?".into());
            binds.push(rusqlite::types::Value::Text(uid.clone()));
        }
        if filter.active_units_only {
            clauses.push("u.active = 1".into());
        }

        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
        sql.push_str(" ORDER BY i.priority_common DESC, i.incident_id ASC");

        let mut stmt = tx.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds), |r| {
                let id: String = r.get(0)?;
                let q_str: String = r.get(1)?;
                let prio: Option<i64> = r.get(2)?;
                let place: Option<String> = r.get(3)?;
                let city: Option<String> = r.get(4)?;
                let rev: i64 = r.get(5)?;
                let is_q: i64 = r.get(6)?;
                Ok((id, q_str, prio, place, city, rev, is_q != 0))
            })
            .map_err(map_sqlite_err)?;

        let mut out = Vec::new();
        for row in rows {
            let (incident_id, q_str, prio, place_name, city, revision, quarantined) =
                row.map_err(map_sqlite_err)?;
            let queue = str_to_queue(&q_str)?;
            let priority_common = match prio {
                Some(p) => Some(u8::try_from(p).map_err(|_| BackendError::Corrupt)?),
                None => None,
            };
            out.push(IndexedIncidentSummary {
                incident_id,
                queue,
                priority_common,
                place_name,
                city,
                revision,
                quarantined,
            });
        }
        Ok(out)
    }

    /// Returns exact derived index row counts `(incidents, agencies, units)`
    /// for `(publisher, feed)` so tests can prove transactional index cleanup.
    pub fn indexed_row_counts(&self, key: &FeedKey) -> StoreResult<(usize, usize, usize)> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(map_sqlite_err)?;
        let inc: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM receiver_incidents WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        let ag: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM receiver_incident_agencies WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        let un: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM receiver_incident_units WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        Ok((inc.max(0) as usize, ag.max(0) as usize, un.max(0) as usize))
    }
}

impl ReceiverBackend for SqliteStore {
    fn load(&self, key: &FeedKey) -> StoreResult<Loaded<ReceiverState>> {
        let mut conn = self.lock_conn()?;
        // Wrap the entire multi-table receiver load in ONE deferred read
        // transaction so WAL snapshots stay consistent across all SELECTs.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(map_sqlite_err)?;
        struct RecvFeedRow {
            commit_ver: i64,
            generation: Option<String>,
            sequence: Option<i64>,
            payload_sha256: Option<String>,
            source_verified_at: Option<String>,
            q_gen: Option<String>,
            q_seq: Option<i64>,
            protocol_errors: i64,
            critical_rejections: i64,
        }
        let feed_row: Option<RecvFeedRow> = tx
            .query_row(
                "SELECT commit_version, generation, sequence, payload_sha256, source_verified_at,
                        quarantined_generation, quarantined_sequence, protocol_errors, critical_rejections
                 FROM receiver_feeds
                 WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| {
                    Ok(RecvFeedRow {
                        commit_ver: r.get(0)?,
                        generation: r.get(1)?,
                        sequence: r.get(2)?,
                        payload_sha256: r.get(3)?,
                        source_verified_at: r.get(4)?,
                        q_gen: r.get(5)?,
                        q_seq: r.get(6)?,
                        protocol_errors: r.get(7)?,
                        critical_rejections: r.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let Some(RecvFeedRow {
            commit_ver,
            generation,
            sequence,
            payload_sha256,
            source_verified_at,
            q_gen,
            q_seq,
            protocol_errors,
            critical_rejections,
        }) = feed_row
        else {
            return Ok(Loaded {
                version: CommitVersion::UNINITIALIZED,
                state: None,
            });
        };

        let version = CommitVersion(u64::try_from(commit_ver).map_err(|_| BackendError::Corrupt)?);
        let feed_meta = match (generation, sequence, payload_sha256) {
            (Some(gen_id), Some(seq), Some(sha)) => Some(DurableFeedMeta {
                generation: gen_id,
                sequence: u64::try_from(seq).map_err(|_| BackendError::Corrupt)?,
                payload_sha256: sha,
                source_verified_at: parse_opt_dt(source_verified_at.as_deref())?,
            }),
            (None, None, None) => None,
            _ => return Err(BackendError::Corrupt),
        };
        let quarantined_feed = match (q_gen, q_seq) {
            (Some(gen_id), Some(seq)) => Some(QuarantinedFeed {
                generation: gen_id,
                sequence: u64::try_from(seq).map_err(|_| BackendError::Corrupt)?,
            }),
            (None, None) => None,
            _ => return Err(BackendError::Corrupt),
        };

        // Retired generations
        let mut retired_generations = BTreeSet::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT generation FROM receiver_retired_generations WHERE publisher = ?1 AND feed = ?2",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![key.publisher, key.feed], |r| r.get::<_, String>(0))
                .map_err(map_sqlite_err)?;
            for row in rows {
                retired_generations.insert(row.map_err(map_sqlite_err)?);
            }
        }

        // Incidents
        let mut incidents = BTreeMap::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT incident_id, raw_revision, raw_wire_sha256, source_mode, source_closures, incident_json
                     FROM receiver_incidents
                     WHERE publisher = ?1 AND feed = ?2",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![key.publisher, key.feed], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (id, raw_rev, raw_sha, mode_s, clos_s, inc_json) =
                    row.map_err(map_sqlite_err)?;
                let incident: Incident =
                    serde_json::from_str(&inc_json).map_err(|_| BackendError::Corrupt)?;
                let source_mode: SourceMode =
                    serde_json::from_str(&mode_s).map_err(|_| BackendError::Corrupt)?;
                let source_closures: ClosureCapability =
                    serde_json::from_str(&clos_s).map_err(|_| BackendError::Corrupt)?;
                incidents.insert(
                    id.clone(),
                    DurableIncidentRecord {
                        incident_id: id,
                        raw_revision: raw_rev,
                        raw_wire_sha256: raw_sha,
                        incident,
                        source_mode,
                        source_closures,
                    },
                );
            }
        }

        // Watermarks
        let mut watermarks = BTreeMap::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT incident_id, max_revision, redacted_revision, max_detail_revision,
                            rejected_detail_revision, purged_revision, ever_worked,
                            terminal_closed, first_terminal_at
                     FROM receiver_watermarks
                     WHERE publisher = ?1 AND feed = ?2",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![key.publisher, key.feed], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, Option<String>>(8)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (id, max_r, red_r, max_dr, rej_dr, pur_r, worked, term, term_at) =
                    row.map_err(map_sqlite_err)?;
                watermarks.insert(
                    id,
                    IncidentWatermark {
                        max_revision: max_r,
                        redacted_revision: red_r,
                        max_detail_revision: max_dr,
                        rejected_detail_revision: rej_dr,
                        purged_revision: pur_r,
                        ever_worked: worked != 0,
                        terminal_closed: term != 0,
                        first_terminal_at: parse_opt_dt(term_at.as_deref())?,
                    },
                );
            }
        }

        // Quarantined incidents
        let mut quarantined_incidents = BTreeMap::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT incident_id, quarantined_revision FROM receiver_quarantined_incidents
                     WHERE publisher = ?1 AND feed = ?2",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![key.publisher, key.feed], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (id, rev) = row.map_err(map_sqlite_err)?;
                quarantined_incidents.insert(id, rev);
            }
        }

        // Resources
        let mut resources = BTreeMap::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT agency, resource_id, raw_revision, raw_wire_sha256, resource_json
                     FROM receiver_resources
                     WHERE publisher = ?1 AND feed = ?2",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![key.publisher, key.feed], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (agency, id, rev, sha, json) = row.map_err(map_sqlite_err)?;
                let resource: FleetResource =
                    serde_json::from_str(&json).map_err(|_| BackendError::Corrupt)?;
                resources.insert(
                    ResourceKey::new(agency, id),
                    DurableResourceRecord {
                        resource,
                        raw_revision: rev,
                        raw_wire_sha256: sha,
                    },
                );
            }
        }

        // Resource watermarks
        let mut resource_watermarks = BTreeMap::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT agency, resource_id, max_revision, last_wire_sha256, withdrawn
                     FROM receiver_resource_watermarks
                     WHERE publisher = ?1 AND feed = ?2",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![key.publisher, key.feed], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (agency, id, max_r, sha, withdrawn) = row.map_err(map_sqlite_err)?;
                resource_watermarks.insert(
                    ResourceKey::new(agency, id),
                    ResourceWatermark {
                        max_revision: max_r,
                        last_wire_sha256: sha,
                        withdrawn: withdrawn != 0,
                    },
                );
            }
        }

        Ok(Loaded {
            version,
            state: Some(ReceiverState {
                feed_meta,
                quarantined_feed,
                retired_generations,
                incidents,
                watermarks,
                quarantined_incidents,
                resources,
                resource_watermarks,
                protocol_errors: u64::try_from(protocol_errors)
                    .map_err(|_| BackendError::Corrupt)?,
                critical_rejections: u64::try_from(critical_rejections)
                    .map_err(|_| BackendError::Corrupt)?,
            }),
        })
    }

    fn commit(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        changes: &ReceiverChanges,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;

        struct ExistingFeedRow {
            commit_ver: i64,
            generation: Option<String>,
            sequence: Option<i64>,
            payload_sha256: Option<String>,
            source_verified_at: Option<String>,
            q_gen: Option<String>,
            q_seq: Option<i64>,
        }
        let existing: Option<ExistingFeedRow> = tx
            .query_row(
                "SELECT commit_version, generation, sequence, payload_sha256, source_verified_at,
                        quarantined_generation, quarantined_sequence
                 FROM receiver_feeds
                 WHERE publisher = ?1 AND feed = ?2",
                params![key.publisher, key.feed],
                |r| {
                    Ok(ExistingFeedRow {
                        commit_ver: r.get(0)?,
                        generation: r.get(1)?,
                        sequence: r.get(2)?,
                        payload_sha256: r.get(3)?,
                        source_verified_at: r.get(4)?,
                        q_gen: r.get(5)?,
                        q_seq: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let current_version = match &existing {
            Some(row) => u64::try_from(row.commit_ver).map_err(|_| BackendError::Corrupt)?,
            None => 0,
        };
        if current_version != expected.0 {
            return Err(BackendError::Conflict {
                actual: CommitVersion(current_version),
            });
        }
        let next_version = CommitVersion(current_version).next()?;

        let (gen_id, seq, sha, sv_at) = match &changes.feed_meta {
            Some(Some(m)) => (
                Some(m.generation.clone()),
                Some(i64::try_from(m.sequence).map_err(|_| BackendError::LimitExceeded)?),
                Some(m.payload_sha256.clone()),
                format_opt_dt(m.source_verified_at)?,
            ),
            Some(None) => (None, None, None, None),
            None => match &existing {
                Some(row) => (
                    row.generation.clone(),
                    row.sequence,
                    row.payload_sha256.clone(),
                    row.source_verified_at.clone(),
                ),
                None => (None, None, None, None),
            },
        };
        let (q_gen, q_seq) = match &changes.quarantined_feed {
            Some(Some(qf)) => (
                Some(qf.generation.clone()),
                Some(i64::try_from(qf.sequence).map_err(|_| BackendError::LimitExceeded)?),
            ),
            Some(None) => (None, None),
            None => match &existing {
                Some(row) => (row.q_gen.clone(), row.q_seq),
                None => (None, None),
            },
        };

        let next_ver_i64 =
            i64::try_from(next_version.0).map_err(|_| BackendError::LimitExceeded)?;
        let proto_errs =
            i64::try_from(changes.protocol_errors).map_err(|_| BackendError::LimitExceeded)?;
        let crit_rejs =
            i64::try_from(changes.critical_rejections).map_err(|_| BackendError::LimitExceeded)?;

        if existing.is_some() {
            tx.execute(
                "UPDATE receiver_feeds
                 SET commit_version = ?3, generation = ?4, sequence = ?5, payload_sha256 = ?6,
                     source_verified_at = ?7, quarantined_generation = ?8, quarantined_sequence = ?9,
                     protocol_errors = ?10, critical_rejections = ?11
                 WHERE publisher = ?1 AND feed = ?2",
                params![
                    key.publisher,
                    key.feed,
                    next_ver_i64,
                    gen_id,
                    seq,
                    sha,
                    sv_at,
                    q_gen,
                    q_seq,
                    proto_errs,
                    crit_rejs,
                ],
            )
            .map_err(map_sqlite_err)?;
        } else {
            tx.execute(
                "INSERT INTO receiver_feeds
                 (publisher, feed, commit_version, generation, sequence, payload_sha256,
                  source_verified_at, quarantined_generation, quarantined_sequence,
                  protocol_errors, critical_rejections)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    key.publisher,
                    key.feed,
                    next_ver_i64,
                    gen_id,
                    seq,
                    sha,
                    sv_at,
                    q_gen,
                    q_seq,
                    proto_errs,
                    crit_rejs,
                ],
            )
            .map_err(map_sqlite_err)?;
        }

        // Retired generations
        if !changes.add_retired_generations.is_empty() {
            let mut stmt = tx
                .prepare(
                    "INSERT OR IGNORE INTO receiver_retired_generations (publisher, feed, generation)
                     VALUES (?1, ?2, ?3)",
                )
                .map_err(map_sqlite_err)?;
            for g in &changes.add_retired_generations {
                stmt.execute(params![key.publisher, key.feed, g])
                    .map_err(map_sqlite_err)?;
            }
        }

        // Removed incidents -> transactionally delete primary row AND derived indexes.
        for id in &changes.remove_incident_ids {
            tx.execute(
                "DELETE FROM receiver_incident_units WHERE publisher = ?1 AND feed = ?2 AND incident_id = ?3",
                params![key.publisher, key.feed, id],
            )
            .map_err(map_sqlite_err)?;
            tx.execute(
                "DELETE FROM receiver_incident_agencies WHERE publisher = ?1 AND feed = ?2 AND incident_id = ?3",
                params![key.publisher, key.feed, id],
            )
            .map_err(map_sqlite_err)?;
            tx.execute(
                "DELETE FROM receiver_incidents WHERE publisher = ?1 AND feed = ?2 AND incident_id = ?3",
                params![key.publisher, key.feed, id],
            )
            .map_err(map_sqlite_err)?;
        }

        // Upserted incidents -> scrub defensively + update structured columns & derived index tables.
        for rec in &changes.upsert_incidents {
            let mut scrubbed = rec.incident.clone();
            scrub_incident_for_durable_storage(&mut scrubbed);
            let inc_json = serde_json::to_string(&scrubbed).map_err(|_| BackendError::Corrupt)?;
            let mode_s =
                serde_json::to_string(&rec.source_mode).map_err(|_| BackendError::Corrupt)?;
            let clos_s =
                serde_json::to_string(&rec.source_closures).map_err(|_| BackendError::Corrupt)?;
            let queue_s = queue_to_str(scrubbed.status.queue);
            let prio_common = scrubbed
                .priority
                .as_ref()
                .and_then(|p| p.common)
                .map(i64::from);
            let place_name = scrubbed.location.place_name.as_deref();
            let city = scrubbed
                .location
                .civic
                .as_ref()
                .and_then(|c| c.city.as_deref());
            let updated_at = format_opt_dt(scrubbed.updated_at)?;

            tx.execute(
                "INSERT INTO receiver_incidents
                 (publisher, feed, incident_id, raw_revision, raw_wire_sha256, source_mode,
                  source_closures, queue, priority_common, place_name, city, updated_at, incident_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(publisher, feed, incident_id) DO UPDATE SET
                     raw_revision = excluded.raw_revision,
                     raw_wire_sha256 = excluded.raw_wire_sha256,
                     source_mode = excluded.source_mode,
                     source_closures = excluded.source_closures,
                     queue = excluded.queue,
                     priority_common = excluded.priority_common,
                     place_name = excluded.place_name,
                     city = excluded.city,
                     updated_at = excluded.updated_at,
                     incident_json = excluded.incident_json",
                params![
                    key.publisher,
                    key.feed,
                    rec.incident_id,
                    rec.raw_revision,
                    rec.raw_wire_sha256,
                    mode_s,
                    clos_s,
                    queue_s,
                    prio_common,
                    place_name,
                    city,
                    updated_at,
                    inc_json,
                ],
            )
            .map_err(map_sqlite_err)?;

            // Rebuild serving-agency beat index rows for this incident in the same transaction.
            tx.execute(
                "DELETE FROM receiver_incident_agencies WHERE publisher = ?1 AND feed = ?2 AND incident_id = ?3",
                params![key.publisher, key.feed, rec.incident_id],
            )
            .map_err(map_sqlite_err)?;
            for sa in &scrubbed.serving_agencies {
                let disc = sa
                    .discipline
                    .map(|d| serde_json::to_string(&d))
                    .transpose()
                    .map_err(|_| BackendError::Corrupt)?;
                tx.execute(
                    "INSERT OR REPLACE INTO receiver_incident_agencies
                     (publisher, feed, incident_id, agency, discipline, beat, dispatch_group)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        key.publisher,
                        key.feed,
                        rec.incident_id,
                        sa.agency,
                        disc,
                        sa.beat,
                        sa.dispatch_group,
                    ],
                )
                .map_err(map_sqlite_err)?;
            }

            // Rebuild unit membership index rows for this incident in the same transaction.
            tx.execute(
                "DELETE FROM receiver_incident_units WHERE publisher = ?1 AND feed = ?2 AND incident_id = ?3",
                params![key.publisher, key.feed, rec.incident_id],
            )
            .map_err(map_sqlite_err)?;
            if let Some(units) = &scrubbed.units {
                for u in units {
                    tx.execute(
                        "INSERT OR REPLACE INTO receiver_incident_units
                         (publisher, feed, incident_id, assignment_id, agency, unit_id, callsign, active)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            key.publisher,
                            key.feed,
                            rec.incident_id,
                            u.assignment_id,
                            u.agency,
                            u.id,
                            u.callsign,
                            i64::from(u.active),
                        ],
                    )
                    .map_err(map_sqlite_err)?;
                }
            }
        }

        // Watermarks
        for id in &changes.remove_watermark_ids {
            tx.execute(
                "DELETE FROM receiver_watermarks WHERE publisher = ?1 AND feed = ?2 AND incident_id = ?3",
                params![key.publisher, key.feed, id],
            )
            .map_err(map_sqlite_err)?;
        }
        for (id, wm) in &changes.upsert_watermarks {
            let term_at = format_opt_dt(wm.first_terminal_at)?;
            tx.execute(
                "INSERT INTO receiver_watermarks
                 (publisher, feed, incident_id, max_revision, redacted_revision,
                  max_detail_revision, rejected_detail_revision, purged_revision,
                  ever_worked, terminal_closed, first_terminal_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(publisher, feed, incident_id) DO UPDATE SET
                     max_revision = excluded.max_revision,
                     redacted_revision = excluded.redacted_revision,
                     max_detail_revision = excluded.max_detail_revision,
                     rejected_detail_revision = excluded.rejected_detail_revision,
                     purged_revision = excluded.purged_revision,
                     ever_worked = excluded.ever_worked,
                     terminal_closed = excluded.terminal_closed,
                     first_terminal_at = excluded.first_terminal_at",
                params![
                    key.publisher,
                    key.feed,
                    id,
                    wm.max_revision,
                    wm.redacted_revision,
                    wm.max_detail_revision,
                    wm.rejected_detail_revision,
                    wm.purged_revision,
                    i64::from(wm.ever_worked),
                    i64::from(wm.terminal_closed),
                    term_at,
                ],
            )
            .map_err(map_sqlite_err)?;
        }

        // Quarantined incidents
        for id in &changes.remove_quarantined_incident_ids {
            tx.execute(
                "DELETE FROM receiver_quarantined_incidents WHERE publisher = ?1 AND feed = ?2 AND incident_id = ?3",
                params![key.publisher, key.feed, id],
            )
            .map_err(map_sqlite_err)?;
        }
        for (id, rev) in &changes.upsert_quarantined_incidents {
            tx.execute(
                "INSERT OR REPLACE INTO receiver_quarantined_incidents
                 (publisher, feed, incident_id, quarantined_revision)
                 VALUES (?1, ?2, ?3, ?4)",
                params![key.publisher, key.feed, id, rev],
            )
            .map_err(map_sqlite_err)?;
        }

        // Resources
        for rkey in &changes.remove_resources {
            tx.execute(
                "DELETE FROM receiver_resources
                 WHERE publisher = ?1 AND feed = ?2 AND agency = ?3 AND resource_id = ?4",
                params![key.publisher, key.feed, rkey.agency, rkey.id],
            )
            .map_err(map_sqlite_err)?;
        }
        for (rkey, rec) in &changes.upsert_resources {
            let res_json =
                serde_json::to_string(&rec.resource).map_err(|_| BackendError::Corrupt)?;
            tx.execute(
                "INSERT OR REPLACE INTO receiver_resources
                 (publisher, feed, agency, resource_id, raw_revision, raw_wire_sha256, resource_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    key.publisher,
                    key.feed,
                    rkey.agency,
                    rkey.id,
                    rec.raw_revision,
                    rec.raw_wire_sha256,
                    res_json,
                ],
            )
            .map_err(map_sqlite_err)?;
        }

        // Resource watermarks
        for rkey in &changes.remove_resource_watermarks {
            tx.execute(
                "DELETE FROM receiver_resource_watermarks
                 WHERE publisher = ?1 AND feed = ?2 AND agency = ?3 AND resource_id = ?4",
                params![key.publisher, key.feed, rkey.agency, rkey.id],
            )
            .map_err(map_sqlite_err)?;
        }
        for (rkey, wm) in &changes.upsert_resource_watermarks {
            tx.execute(
                "INSERT OR REPLACE INTO receiver_resource_watermarks
                 (publisher, feed, agency, resource_id, max_revision, last_wire_sha256, withdrawn)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    key.publisher,
                    key.feed,
                    rkey.agency,
                    rkey.id,
                    wm.max_revision,
                    wm.last_wire_sha256,
                    i64::from(wm.withdrawn),
                ],
            )
            .map_err(map_sqlite_err)?;
        }

        // Transactional audit acceptance inside the SAME SQLite transaction.
        let gaps = tx_enqueue_commit_audit(&tx, audit, self.audit_limits)?;
        tx.commit().map_err(map_sqlite_err)?;
        self.record_protective_gaps(gaps);
        Ok(CommitReceipt::new(next_version, gaps))
    }
}

fn queue_to_str(q: QueueState) -> &'static str {
    match q {
        QueueState::Holding => "holding",
        QueueState::Scheduled => "scheduled",
        QueueState::Working => "working",
        QueueState::OpenUnassigned => "open_unassigned",
        QueueState::Closed => "closed",
        QueueState::Cancelled => "cancelled",
        QueueState::Unknown => "unknown",
    }
}

fn str_to_queue(s: &str) -> StoreResult<QueueState> {
    match s {
        "holding" => Ok(QueueState::Holding),
        "scheduled" => Ok(QueueState::Scheduled),
        "working" => Ok(QueueState::Working),
        "open_unassigned" => Ok(QueueState::OpenUnassigned),
        "closed" => Ok(QueueState::Closed),
        "cancelled" => Ok(QueueState::Cancelled),
        "unknown" => Ok(QueueState::Unknown),
        _ => Err(BackendError::Corrupt),
    }
}

fn format_opt_dt(dt: Option<OffsetDateTime>) -> StoreResult<Option<String>> {
    dt.map(|t| t.format(&Rfc3339).map_err(|_| BackendError::Corrupt))
        .transpose()
}

fn parse_opt_dt(raw: Option<&str>) -> StoreResult<Option<OffsetDateTime>> {
    raw.map(|s| OffsetDateTime::parse(s, &Rfc3339).map_err(|_| BackendError::Corrupt))
        .transpose()
}
