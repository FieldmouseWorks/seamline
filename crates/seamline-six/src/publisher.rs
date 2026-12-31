//! Durable `SIX` v0.1 publisher state, observation inventory, explicit roster
//! batch publication, generation reset staging, and per-recipient policy
//! projection.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use seamline_check::six::{SixDocumentKind, check_expected};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::model::{
    AgencyEntry, ClosureCapability, Coverage, Discipline, FeedKind, Incident, IncidentDetail,
    IncidentFeed, QueueState, SourceInfo, SourceMode,
};
use crate::policy::{DisclosurePolicy, prune_orphaned_agencies};
use crate::storage::{
    AtomicWriteError, ProcessLock, StorageError, atomic_write_bytes, atomic_write_json_bounded,
    read_optional_json,
};

/// Current on-disk publisher state version.
pub const PUBLISHER_STATE_VERSION: u32 = 1;
/// Hard ceiling on persisted publisher state file (64 MiB).
pub const MAX_PUBLISHER_STATE_BYTES: usize = 64 * 1024 * 1024;
/// Bounded observation inventory cap per feed so consecutive observation
/// snapshots remain retrievable without unbounded memory growth.
pub const MAX_OBSERVATION_INVENTORY: usize = 512;

#[derive(Debug, Error)]
pub enum PublisherError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("publisher store degraded after directory fsync failure; operator recovery required")]
    DegradedNeedsRecovery,
    #[error(
        "cannot mix publication modes on durable feed {feed:?}: already initialized as {existing:?}, requested {requested:?}"
    )]
    ModeMismatch {
        feed: String,
        existing: SourceMode,
        requested: SourceMode,
    },
    #[error(
        "cannot silently withdraw previously disclosed observation incident(s) {source_ids:?} from partial observation feed {feed:?}; perform coordinated recipient purge and call purge_observations_and_stage_new_generation"
    )]
    ObservationWithdrawalRequiresPurge {
        feed: String,
        source_ids: Vec<String>,
    },
    #[error("invalid source revision for {source_id:?}: incoming {incoming} < durable {existing}")]
    StaleSourceRevision {
        source_id: String,
        incoming: i64,
        existing: i64,
    },
    #[error("conflicting payload for {source_id:?} at equal source revision {revision}")]
    ConflictingSourceRevision { source_id: String, revision: i64 },
    #[error("unsupported Holding queue assertion for previously worked incident {source_id:?}")]
    HoldingRegression { source_id: String },
    #[error("invalid roster batch: {0}")]
    InvalidBatch(String),
    #[error("emitted SIX feed failed independent validation: {0}")]
    ValidationFailed(String),
}

/// Canonical unprojected incident + optional detail passed into [`PublisherStore`].
#[derive(Debug, Clone)]
pub struct CanonicalIncident {
    pub source_id: String,
    pub source_revision: i64,
    pub incident: Incident,
    pub detail: Option<IncidentDetail>,
    pub agencies: Vec<AgencyEntry>,
    pub registries: BTreeMap<String, String>,
    pub mapping_revision: Option<String>,
}

/// Explicit complete roster batch passed into [`PublisherStore::publish_roster_batch`].
#[derive(Debug, Clone)]
pub struct CanonicalRosterBatch {
    pub batch_revision: u64,
    pub verified_at: OffsetDateTime,
    pub closures: ClosureCapability,
    pub agencies: Vec<AgencyEntry>,
    pub registries: BTreeMap<String, String>,
    pub mapping_revision: Option<String>,
    pub incidents: Vec<CanonicalIncident>,
}

/// Result of publishing one feed (and optional per-incident detail files).
#[derive(Debug, Clone)]
pub struct PublishResult {
    pub feed: IncidentFeed,
    pub feed_bytes: Vec<u8>,
    pub details: Vec<(String, IncidentDetail, Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublishedIncidentRecord {
    six_id: String,
    source_revision: i64,
    source_sha256: String,
    ever_worked: bool,
    recipient_revision: i64,
    recipient_detail_revision: i64,
    last_visible_sha256: Option<String>,
    last_detail_sha256: Option<String>,
    /// Stored ONLY for `mode: "observations"` bounded inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observation_snapshot: Option<Incident>,
    /// Optional detail snapshot stored alongside `observation_snapshot` so
    /// policy changes re-project both incident and detail revisions consistently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observation_detail_snapshot: Option<IncidentDetail>,
    /// True once this incident has been emitted on a partial observation feed
    /// and has not yet undergone a coordinated recipient purge.
    #[serde(default)]
    disclosed_unpurged: bool,
    /// Eligibility metadata retained for every unpurged observation disclosure
    /// so policy tightening still detects evicted snapshots (>512).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    disclosed_local_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    disclosed_disciplines: Option<Vec<Discipline>>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    last_observed_at: Option<OffsetDateTime>,
}

/// Publisher-scoped durable canonical identity ledger (`source_id -> six_id`)
/// shared across all recipient feeds emitted by the same `publisher` so
/// `(publisher, id)` stays canonical across differently authorized feeds
/// (`spec/core.md §3.1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublisherIdentityLedger {
    version: u32,
    publisher: String,
    ids: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublisherCheckpoint {
    version: u32,
    publisher: String,
    agency: String,
    feed: String,
    /// Locks one durable feed to either `observations` or `roster` once published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<SourceMode>,
    generation: String,
    /// Next sequence to emit (`0` before first emit or immediately after staging a new generation).
    next_sequence: u64,
    retired_generations: BTreeSet<String>,
    last_batch_revision: Option<u64>,
    last_batch_sha256: Option<String>,
    /// Durable map `source_id -> record`.
    records: BTreeMap<String, PublishedIncidentRecord>,
    /// Preserved agency metadata for active observation inventory entries.
    observation_agencies: BTreeMap<String, AgencyEntry>,
}

/// Durable publisher state manager for one `(publisher, agency, feed)` tuple.
pub struct PublisherStore {
    _lock: ProcessLock,
    state_dir: PathBuf,
    state_path: PathBuf,
    cp: PublisherCheckpoint,
    degraded: bool,
    observation_inventory_cap: usize,
}

impl PublisherStore {
    /// Opens or initializes durable publisher state under `state_dir` while
    /// holding an exclusive [`ProcessLock`].
    pub fn open(
        state_dir: &Path,
        publisher: impl Into<String>,
        agency: impl Into<String>,
        feed: impl Into<String>,
    ) -> Result<Self, PublisherError> {
        let publisher = publisher.into();
        let agency = agency.into();
        let feed = feed.into();
        let lock = ProcessLock::acquire_named(state_dir, &format!("publisher-feed-{feed}"))?;
        let state_path = state_dir.join(format!("publisher-feed-{feed}.json"));
        let cp = match read_optional_json::<PublisherCheckpoint>(
            &state_path,
            MAX_PUBLISHER_STATE_BYTES,
        )? {
            Some(existing) => {
                if existing.version != PUBLISHER_STATE_VERSION {
                    return Err(StorageError::UnsupportedVersion {
                        path: state_path,
                        found: existing.version,
                        expected: PUBLISHER_STATE_VERSION,
                    }
                    .into());
                }
                if existing.publisher != publisher || existing.feed != feed {
                    return Err(PublisherError::InvalidBatch(format!(
                        "publisher state {} belongs to {}/{}, not {}/{}",
                        state_path.display(),
                        existing.publisher,
                        existing.feed,
                        publisher,
                        feed
                    )));
                }
                existing
            }
            None => PublisherCheckpoint {
                version: PUBLISHER_STATE_VERSION,
                publisher,
                agency,
                feed,
                mode: None,
                generation: Uuid::new_v4().to_string(),
                next_sequence: 0,
                retired_generations: BTreeSet::new(),
                last_batch_revision: None,
                last_batch_sha256: None,
                records: BTreeMap::new(),
                observation_agencies: BTreeMap::new(),
            },
        };
        Ok(Self {
            _lock: lock,
            state_dir: state_dir.to_path_buf(),
            state_path,
            cp,
            degraded: false,
            observation_inventory_cap: MAX_OBSERVATION_INVENTORY,
        })
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    pub fn generation(&self) -> &str {
        &self.cp.generation
    }

    pub fn next_sequence(&self) -> u64 {
        self.cp.next_sequence
    }

    /// Atomically commits `next_cp` (enforcing `MAX_PUBLISHER_STATE_BYTES`
    /// before touching disk) and synchronizes `self.cp` immediately once
    /// committed. Latches `self.degraded` on post-rename directory fsync failure.
    fn commit_checkpoint(&mut self, next_cp: PublisherCheckpoint) -> Result<(), PublisherError> {
        match atomic_write_json_bounded(&self.state_path, &next_cp, MAX_PUBLISHER_STATE_BYTES, true)
        {
            Ok(()) => {
                self.cp = next_cp;
                Ok(())
            }
            Err(StorageError::AtomicWrite(AtomicWriteError::DirSyncAfterRename { .. })) => {
                // Rename succeeded on disk; reflect committed state and block
                // further writes pending operator recovery.
                self.cp = next_cp;
                self.degraded = true;
                Err(PublisherError::DegradedNeedsRecovery)
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Writes an operational feed or detail document with `0o600` restrictive
    /// permissions, latching `self.degraded` on post-rename directory fsync failure.
    fn write_output_file(&mut self, path: &Path, bytes: &[u8]) -> Result<(), PublisherError> {
        match atomic_write_bytes(path, bytes, true) {
            Ok(()) => Ok(()),
            Err(AtomicWriteError::DirSyncAfterRename { .. }) => {
                self.degraded = true;
                Err(PublisherError::DegradedNeedsRecovery)
            }
            Err(err) => Err(StorageError::from(err).into()),
        }
    }

    /// Resolves (or durably allocates) canonical `(publisher, id)` identifiers
    /// in the publisher-scoped ledger shared across all recipient feeds.
    ///
    /// Lock order is strictly `publisher-<feed>` (already held by `self`) ->
    /// `publisher-ids-<publisher>`, preventing cross-feed deadlocks.
    fn resolve_canonical_ids(
        &mut self,
        source_ids: &[&str],
        existing_records: &BTreeMap<String, PublishedIncidentRecord>,
    ) -> Result<BTreeMap<String, String>, PublisherError> {
        let mut resolved = BTreeMap::new();
        let mut missing = Vec::new();
        for &sid in source_ids {
            if let Some(rec) = existing_records.get(sid) {
                resolved.insert(sid.to_owned(), rec.six_id.clone());
            } else {
                missing.push(sid);
            }
        }
        if missing.is_empty() {
            return Ok(resolved);
        }

        // Disjoint prefix (`identity-ledger-` vs `publisher-feed-`) guarantees
        // no feed slug can ever collide with the publisher identity ledger.
        let safe_pub = sanitize_filename_component(&self.cp.publisher);
        let _ledger_lock =
            ProcessLock::acquire_named(&self.state_dir, &format!("identity-ledger-{safe_pub}"))?;
        let ledger_path = self
            .state_dir
            .join(format!("identity-ledger-{safe_pub}.json"));
        let mut ledger = match read_optional_json::<PublisherIdentityLedger>(
            &ledger_path,
            MAX_PUBLISHER_STATE_BYTES,
        )? {
            Some(existing) => {
                if existing.version != PUBLISHER_STATE_VERSION {
                    return Err(StorageError::UnsupportedVersion {
                        path: ledger_path,
                        found: existing.version,
                        expected: PUBLISHER_STATE_VERSION,
                    }
                    .into());
                }
                if existing.publisher != self.cp.publisher {
                    return Err(PublisherError::InvalidBatch(format!(
                        "identity ledger {} belongs to {:?}, not {:?}",
                        ledger_path.display(),
                        existing.publisher,
                        self.cp.publisher
                    )));
                }
                existing
            }
            None => PublisherIdentityLedger {
                version: PUBLISHER_STATE_VERSION,
                publisher: self.cp.publisher.clone(),
                ids: BTreeMap::new(),
            },
        };

        let mut dirty = false;
        for (sid, rec) in existing_records {
            if !ledger.ids.contains_key(sid) {
                ledger.ids.insert(sid.clone(), rec.six_id.clone());
                dirty = true;
            }
        }
        for sid in missing {
            let six_id = if let Some(id) = ledger.ids.get(sid) {
                id.clone()
            } else {
                let id = format!("six-{}", Uuid::new_v4().simple());
                ledger.ids.insert(sid.to_owned(), id.clone());
                dirty = true;
                id
            };
            resolved.insert(sid.to_owned(), six_id);
        }

        if dirty {
            match atomic_write_json_bounded(&ledger_path, &ledger, MAX_PUBLISHER_STATE_BYTES, true)
            {
                Ok(()) => {}
                Err(StorageError::AtomicWrite(AtomicWriteError::DirSyncAfterRename { .. })) => {
                    self.degraded = true;
                    return Err(PublisherError::DegradedNeedsRecovery);
                }
                Err(err) => return Err(err.into()),
            }
        }

        Ok(resolved)
    }

    /// Durably stages a fresh generation UUID with `next_sequence = 0` while
    /// preserving all incident identities, revision watermarks, and worked history.
    pub fn stage_new_generation(&mut self) -> Result<String, PublisherError> {
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }
        let mut next_cp = self.cp.clone();
        let old = next_cp.generation.clone();
        next_cp.retired_generations.insert(old);
        let mut next = Uuid::new_v4().to_string();
        while next_cp.retired_generations.contains(&next) {
            next = Uuid::new_v4().to_string();
        }
        next_cp.generation = next.clone();
        next_cp.next_sequence = 0;
        self.commit_checkpoint(next_cp)?;
        Ok(next)
    }

    /// Clears retained observation snapshots and stages a fresh generation
    /// (`next_sequence = 0`) for use after a coordinated recipient purge when
    /// tightening whole-incident eligibility (`allowed_disciplines` or
    /// `exclude_local_types`) on a partial observation feed. Preserves canonical
    /// identities, source/recipient revision watermarks, and worked history.
    pub fn purge_observations_and_stage_new_generation(
        &mut self,
    ) -> Result<String, PublisherError> {
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }
        let mut next_cp = self.cp.clone();
        for rec in next_cp.records.values_mut() {
            rec.observation_snapshot = None;
            rec.observation_detail_snapshot = None;
            rec.disclosed_unpurged = false;
            rec.disclosed_local_type = None;
            rec.disclosed_disciplines = None;
        }
        next_cp.observation_agencies.clear();
        let old = next_cp.generation.clone();
        next_cp.retired_generations.insert(old);
        let mut next = Uuid::new_v4().to_string();
        while next_cp.retired_generations.contains(&next) {
            next = Uuid::new_v4().to_string();
        }
        next_cp.generation = next.clone();
        next_cp.next_sequence = 0;
        self.commit_checkpoint(next_cp)?;
        Ok(next)
    }

    /// Publishes one conservative single-incident observation snapshot (`mode: observations`,
    /// `coverage: partial`, `closures: unavailable`, `verifiedAt: null`), maintaining a
    /// bounded observation inventory across consecutive snapshots of different incidents.
    pub fn publish_observation(
        &mut self,
        input: CanonicalIncident,
        policy: &DisclosurePolicy,
        now: OffsetDateTime,
        out_file: Option<&Path>,
        details_dir: Option<&Path>,
    ) -> Result<PublishResult, PublisherError> {
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }
        if let Some(existing) = self.cp.mode
            && existing != SourceMode::Observations
        {
            return Err(PublisherError::ModeMismatch {
                feed: self.cp.feed.clone(),
                existing,
                requested: SourceMode::Observations,
            });
        }

        // Validate source invariants on a cloned checkpoint before touching
        // shared identity ledger or durable state.
        let mut next_cp = self.cp.clone();
        next_cp.mode = Some(SourceMode::Observations);
        validate_source_update(&next_cp, &input)?;
        let ids = self.resolve_canonical_ids(&[input.source_id.as_str()], &next_cp.records)?;
        let six_id = ids
            .get(&input.source_id)
            .expect("resolved canonical ID for source_id");
        upsert_source_record(&mut next_cp, &input, six_id, now, true);

        for ag in &input.agencies {
            next_cp
                .observation_agencies
                .insert(ag.id.clone(), ag.clone());
        }

        // Enforce bounded observation inventory by evicting oldest observations
        // and pruning unreferenced observation agency entries.
        prune_observation_inventory(&mut next_cp, self.observation_inventory_cap);

        // Re-project EVERY stored observation snapshot through the current policy,
        // recomputing and persisting recipient-facing revisions & detailRevisions.
        // Because partial observation feeds cannot retract previously disclosed
        // incidents by omission, tightening whole-incident eligibility on an
        // already-disclosed observation fails loudly until a coordinated purge.
        let mut incidents: Vec<Incident> = Vec::new();
        let mut details: Vec<(String, IncidentDetail, Vec<u8>)> = Vec::new();
        let mut withdrawn_disclosed: Vec<String> = Vec::new();
        let publisher_id = next_cp.publisher.clone();
        let feed_slug = next_cp.feed.clone();

        for (source_id, rec) in next_cp.records.iter_mut() {
            let Some(obs) = rec.observation_snapshot.clone() else {
                // Even if the full snapshot was evicted past MAX_OBSERVATION_INVENTORY,
                // check retained eligibility metadata for every unpurged disclosure.
                if rec.disclosed_unpurged {
                    let still_eligible = rec.disclosed_local_type.as_deref().is_some_and(|lt| {
                        policy.is_eligibility_allowed(lt, rec.disclosed_disciplines.as_deref())
                    });
                    if !still_eligible {
                        withdrawn_disclosed.push(source_id.clone());
                    }
                }
                continue;
            };
            let obs_det = rec.observation_detail_snapshot.clone();
            let was_disclosed = rec.disclosed_unpurged;
            if let Some((proj_inc, proj_det)) =
                project_and_stamp_record(rec, &obs, obs_det.as_ref(), policy)?
            {
                rec.disclosed_unpurged = true;
                rec.disclosed_local_type = Some(obs.incident_type.local.clone());
                rec.disclosed_disciplines = obs.disciplines.clone();
                incidents.push(proj_inc);
                if let Some(mut det) = proj_det {
                    det.publisher = publisher_id.clone();
                    det.feed = feed_slug.clone();
                    det.published_at = now;
                    let det_bytes = validate_and_serialize_detail(&det)?;
                    details.push((det.id.clone(), det, det_bytes));
                }
            } else if was_disclosed {
                withdrawn_disclosed.push(source_id.clone());
            }
        }
        if !withdrawn_disclosed.is_empty() {
            return Err(PublisherError::ObservationWithdrawalRequiresPurge {
                feed: feed_slug,
                source_ids: withdrawn_disclosed,
            });
        }
        incidents.sort_by(|a, b| a.id.cmp(&b.id));
        details.sort_by(|a, b| a.0.cmp(&b.0));

        let seq = next_cp.next_sequence;
        next_cp.next_sequence = seq.checked_add(1).ok_or_else(|| {
            PublisherError::InvalidBatch("feed sequence overflowed u64::MAX".into())
        })?;

        let mut feed = IncidentFeed {
            version: "0.1".into(),
            kind: FeedKind::Incidents,
            publisher: next_cp.publisher.clone(),
            agency: next_cp.agency.clone(),
            agencies: next_cp.observation_agencies.values().cloned().collect(),
            feed: next_cp.feed.clone(),
            generation: next_cp.generation.clone(),
            sequence: seq,
            published_at: now,
            registries: input.registries.clone(),
            mapping_revision: input.mapping_revision.clone(),
            source: SourceInfo {
                mode: SourceMode::Observations,
                closures: Some(ClosureCapability::Unavailable),
                coverage: Coverage::Partial,
                verified_at: None,
                last_observation_at: Some(now),
            },
            critical_extensions: vec![],
            incidents,
            extensions: Default::default(),
        };
        prune_orphaned_agencies(&mut feed);

        let feed_bytes = validate_and_serialize_feed(&feed, policy)?;

        // Commit durable checkpoint and sync `self.cp` immediately BEFORE writing
        // output files so an output write error never leaves live state behind disk.
        self.commit_checkpoint(next_cp)?;
        if let Some(dir) = details_dir {
            for (inc_id, _, bytes) in &details {
                let det_path = dir.join(format!("{inc_id}.json"));
                self.write_output_file(&det_path, bytes)?;
            }
        }
        if let Some(path) = out_file {
            self.write_output_file(path, &feed_bytes)?;
        }

        Ok(PublishResult {
            feed,
            feed_bytes,
            details,
        })
    }

    /// Publishes an explicit authoritative complete roster batch (`mode: roster`,
    /// `coverage: complete`, explicit `verifiedAt`, strictly increasing `batchRevision`).
    pub fn publish_roster_batch(
        &mut self,
        batch: CanonicalRosterBatch,
        policy: &DisclosurePolicy,
        now: OffsetDateTime,
        out_file: Option<&Path>,
        details_dir: Option<&Path>,
    ) -> Result<PublishResult, PublisherError> {
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }
        if let Some(existing) = self.cp.mode
            && existing != SourceMode::Roster
        {
            return Err(PublisherError::ModeMismatch {
                feed: self.cp.feed.clone(),
                existing,
                requested: SourceMode::Roster,
            });
        }

        let mut seen_source_ids = BTreeSet::new();
        for item in &batch.incidents {
            if item.source_id.trim().is_empty() {
                return Err(PublisherError::InvalidBatch(
                    "roster batch incident has empty sourceId".into(),
                ));
            }
            if item.source_revision < 1 {
                return Err(PublisherError::InvalidBatch(format!(
                    "roster batch incident {:?} has sourceRevision < 1",
                    item.source_id
                )));
            }
            if !seen_source_ids.insert(item.source_id.clone()) {
                return Err(PublisherError::InvalidBatch(format!(
                    "duplicate sourceId {:?} inside roster batch {}",
                    item.source_id, batch.batch_revision
                )));
            }
        }

        let batch_sha = hash_roster_batch(&batch);
        if let Some(prev_rev) = self.cp.last_batch_revision {
            if batch.batch_revision < prev_rev {
                return Err(PublisherError::InvalidBatch(format!(
                    "batchRevision {} is older than last published batchRevision {prev_rev}",
                    batch.batch_revision
                )));
            }
            if batch.batch_revision == prev_rev
                && self.cp.last_batch_sha256.as_deref() != Some(batch_sha.as_str())
            {
                return Err(PublisherError::InvalidBatch(format!(
                    "batchRevision {} conflicts with previously published payload",
                    batch.batch_revision
                )));
            }
        }

        let mut next_cp = self.cp.clone();
        next_cp.mode = Some(SourceMode::Roster);
        for rec in next_cp.records.values_mut() {
            rec.observation_snapshot = None;
            rec.observation_detail_snapshot = None;
            rec.disclosed_unpurged = false;
            rec.disclosed_local_type = None;
            rec.disclosed_disciplines = None;
        }
        next_cp.observation_agencies.clear();
        for item in &batch.incidents {
            validate_source_update(&next_cp, item)?;
        }

        let source_ids: Vec<&str> = batch
            .incidents
            .iter()
            .map(|i| i.source_id.as_str())
            .collect();
        let canonical_ids = self.resolve_canonical_ids(&source_ids, &next_cp.records)?;

        next_cp.last_batch_revision = Some(batch.batch_revision);
        next_cp.last_batch_sha256 = Some(batch_sha);

        let mut incidents = Vec::new();
        let mut details = Vec::new();
        let publisher_id = next_cp.publisher.clone();
        let feed_slug = next_cp.feed.clone();

        for item in &batch.incidents {
            let six_id = canonical_ids
                .get(&item.source_id)
                .expect("resolved canonical ID for roster item");
            let rec = upsert_source_record(&mut next_cp, item, six_id, now, false);
            if let Some((proj_inc, proj_det)) =
                project_and_stamp_record(rec, &item.incident, item.detail.as_ref(), policy)?
            {
                incidents.push(proj_inc);
                if let Some(mut det) = proj_det {
                    det.publisher = publisher_id.clone();
                    det.feed = feed_slug.clone();
                    det.published_at = now;
                    let det_bytes = validate_and_serialize_detail(&det)?;
                    details.push((det.id.clone(), det, det_bytes));
                }
            }
        }
        incidents.sort_by(|a, b| a.id.cmp(&b.id));
        details.sort_by(|a, b| a.0.cmp(&b.0));

        let seq = next_cp.next_sequence;
        next_cp.next_sequence = seq.checked_add(1).ok_or_else(|| {
            PublisherError::InvalidBatch("feed sequence overflowed u64::MAX".into())
        })?;

        let mut feed = IncidentFeed {
            version: "0.1".into(),
            kind: FeedKind::Incidents,
            publisher: next_cp.publisher.clone(),
            agency: next_cp.agency.clone(),
            agencies: batch.agencies,
            feed: next_cp.feed.clone(),
            generation: next_cp.generation.clone(),
            sequence: seq,
            published_at: now,
            registries: batch.registries,
            mapping_revision: batch.mapping_revision,
            source: SourceInfo {
                mode: SourceMode::Roster,
                closures: Some(batch.closures),
                coverage: Coverage::Complete,
                verified_at: Some(batch.verified_at),
                last_observation_at: None,
            },
            critical_extensions: vec![],
            incidents,
            extensions: Default::default(),
        };
        prune_orphaned_agencies(&mut feed);

        let feed_bytes = validate_and_serialize_feed(&feed, policy)?;

        self.commit_checkpoint(next_cp)?;
        if let Some(dir) = details_dir {
            for (inc_id, _, bytes) in &details {
                let det_path = dir.join(format!("{inc_id}.json"));
                self.write_output_file(&det_path, bytes)?;
            }
        }
        if let Some(path) = out_file {
            self.write_output_file(path, &feed_bytes)?;
        }

        Ok(PublishResult {
            feed,
            feed_bytes,
            details,
        })
    }
}

fn sanitize_filename_component(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn validate_source_update(
    cp: &PublisherCheckpoint,
    input: &CanonicalIncident,
) -> Result<(), PublisherError> {
    if input.source_id.trim().is_empty() {
        return Err(PublisherError::InvalidBatch(
            "sourceId cannot be empty".into(),
        ));
    }
    if input.source_revision < 1 {
        return Err(PublisherError::InvalidBatch(format!(
            "sourceRevision for {:?} must be >= 1",
            input.source_id
        )));
    }
    if let Some(existing) = cp.records.get(&input.source_id) {
        if input.source_revision < existing.source_revision {
            return Err(PublisherError::StaleSourceRevision {
                source_id: input.source_id.clone(),
                incoming: input.source_revision,
                existing: existing.source_revision,
            });
        }
        let source_sha = hash_canonical_incident(input);
        if input.source_revision == existing.source_revision && existing.source_sha256 != source_sha
        {
            return Err(PublisherError::ConflictingSourceRevision {
                source_id: input.source_id.clone(),
                revision: input.source_revision,
            });
        }
        if existing.ever_worked && input.incident.status.queue == QueueState::Holding {
            return Err(PublisherError::HoldingRegression {
                source_id: input.source_id.clone(),
            });
        }
    }
    Ok(())
}

fn upsert_source_record<'a>(
    cp: &'a mut PublisherCheckpoint,
    input: &CanonicalIncident,
    six_id: &str,
    now: OffsetDateTime,
    store_observation: bool,
) -> &'a mut PublishedIncidentRecord {
    let source_sha = hash_canonical_incident(input);
    let incoming_queue = input.incident.status.queue;

    let rec = cp
        .records
        .entry(input.source_id.clone())
        .and_modify(|existing| {
            existing.source_revision = input.source_revision;
            existing.source_sha256 = source_sha.clone();
            existing.ever_worked |= incoming_queue == QueueState::Working;
        })
        .or_insert_with(|| PublishedIncidentRecord {
            six_id: six_id.to_owned(),
            source_revision: input.source_revision,
            source_sha256: source_sha,
            ever_worked: incoming_queue == QueueState::Working,
            recipient_revision: 0,
            recipient_detail_revision: 0,
            last_visible_sha256: None,
            last_detail_sha256: None,
            observation_snapshot: None,
            observation_detail_snapshot: None,
            disclosed_unpurged: false,
            disclosed_local_type: None,
            disclosed_disciplines: None,
            last_observed_at: None,
        });

    if store_observation {
        rec.observation_snapshot = Some(input.incident.clone());
        rec.observation_detail_snapshot = input.detail.clone();
        rec.last_observed_at = Some(now);
    }

    rec
}

/// Projects `raw_inc` and `raw_det` through `policy` and computes recipient-facing
/// `detailRevision` and `revision` independently:
/// 1. Authorized detail content is hashed independent of incident `revision`,
///    `detailRevision`, and publication envelope metadata (`publisher`, `feed`,
///    `publishedAt`), so roster-only changes do NOT advance `detailRevision`.
/// 2. The resulting `detailRevision` is attached to `proj_inc` BEFORE hashing
///    visible incident content, so detail-only changes DO advance incident
///    `revision` (ensuring receivers accept the updated roster entry).
fn project_and_stamp_record(
    rec: &mut PublishedIncidentRecord,
    raw_inc: &Incident,
    raw_det: Option<&IncidentDetail>,
    policy: &DisclosurePolicy,
) -> Result<Option<(Incident, Option<IncidentDetail>)>, PublisherError> {
    let Some((mut proj_inc, mut proj_det)) = policy.project_incident(raw_inc, raw_det) else {
        return Ok(None);
    };

    if let Some(det) = proj_det.as_mut() {
        det.id = rec.six_id.clone();
        let detail_sha = canonical_sha256(&(
            &det.id,
            &det.quality,
            &det.timeline,
            &det.safety,
            &det.critical_extensions,
            &det.extensions,
        ));
        if rec.recipient_detail_revision == 0
            || rec.last_detail_sha256.as_deref() != Some(detail_sha.as_str())
        {
            rec.recipient_detail_revision = rec
                .recipient_detail_revision
                .checked_add(1)
                .ok_or_else(|| {
                    PublisherError::InvalidBatch("detailRevision overflowed i64::MAX".into())
                })?;
            rec.last_detail_sha256 = Some(detail_sha);
        }
        det.detail_revision = rec.recipient_detail_revision;
        proj_inc.detail_revision = Some(rec.recipient_detail_revision);
    } else {
        proj_inc.detail_revision = None;
    }

    proj_inc.id = rec.six_id.clone();
    proj_inc.revision = 1; // placeholder excluded from content hash
    let visible_sha = canonical_sha256(&proj_inc);
    if rec.recipient_revision == 0
        || rec.last_visible_sha256.as_deref() != Some(visible_sha.as_str())
    {
        rec.recipient_revision = rec.recipient_revision.checked_add(1).ok_or_else(|| {
            PublisherError::InvalidBatch("incident revision overflowed i64::MAX".into())
        })?;
        rec.last_visible_sha256 = Some(visible_sha);
    }
    proj_inc.revision = rec.recipient_revision;
    if let Some(det) = proj_det.as_mut() {
        det.revision = rec.recipient_revision;
    }

    Ok(Some((proj_inc, proj_det)))
}

fn prune_observation_inventory(cp: &mut PublisherCheckpoint, cap: usize) {
    let active_obs: Vec<(String, Option<OffsetDateTime>)> = cp
        .records
        .iter()
        .filter(|(_, r)| r.observation_snapshot.is_some())
        .map(|(k, r)| (k.clone(), r.last_observed_at))
        .collect();
    if active_obs.len() > cap {
        let mut sorted = active_obs;
        sorted.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let to_drop = sorted.len() - cap;
        for (k, _) in sorted.into_iter().take(to_drop) {
            if let Some(rec) = cp.records.get_mut(&k) {
                rec.observation_snapshot = None;
                rec.observation_detail_snapshot = None;
            }
        }
    }

    // Prune observation_agencies entries no longer referenced by any retained observation.
    let mut referenced = BTreeSet::new();
    referenced.insert(cp.agency.clone());
    for rec in cp.records.values() {
        if let Some(inc) = &rec.observation_snapshot {
            for sa in &inc.serving_agencies {
                referenced.insert(sa.agency.clone());
            }
            if let Some(units) = &inc.units {
                for u in units {
                    referenced.insert(u.agency.clone());
                }
            }
            for d in &inc.dispositions {
                if let Some(ag) = &d.agency {
                    referenced.insert(ag.clone());
                }
            }
            if let Some(tl) = &inc.timeline {
                for ev in tl {
                    if let Some(ag) = &ev.agency {
                        referenced.insert(ag.clone());
                    }
                }
            }
        }
    }
    cp.observation_agencies
        .retain(|id, _| referenced.contains(id));
}

fn validate_and_serialize_feed(
    feed: &IncidentFeed,
    policy: &DisclosurePolicy,
) -> Result<Vec<u8>, PublisherError> {
    policy
        .verify_feed(feed)
        .map_err(|e| PublisherError::ValidationFailed(e.to_string()))?;
    let mut bytes = serde_json::to_vec_pretty(feed)
        .map_err(|e| PublisherError::ValidationFailed(e.to_string()))?;
    bytes.push(b'\n');
    let raw: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| PublisherError::ValidationFailed(e.to_string()))?;
    let report = check_expected(SixDocumentKind::IncidentFeed, Some(bytes.len()), &raw);
    if !report.passed() {
        return Err(PublisherError::ValidationFailed(report.render()));
    }
    Ok(bytes)
}

fn validate_and_serialize_detail(detail: &IncidentDetail) -> Result<Vec<u8>, PublisherError> {
    let mut bytes = serde_json::to_vec_pretty(detail)
        .map_err(|e| PublisherError::ValidationFailed(e.to_string()))?;
    bytes.push(b'\n');
    let raw: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| PublisherError::ValidationFailed(e.to_string()))?;
    let report = check_expected(SixDocumentKind::IncidentDetail, Some(bytes.len()), &raw);
    if !report.passed() {
        return Err(PublisherError::ValidationFailed(report.render()));
    }
    Ok(bytes)
}

fn canonical_sha256<T: Serialize>(val: &T) -> String {
    let json = serde_json::to_value(val).unwrap_or(serde_json::Value::Null);
    let bytes = serde_json::to_vec(&json).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

fn hash_canonical_incident(input: &CanonicalIncident) -> String {
    let pair = (&input.incident, &input.detail);
    canonical_sha256(&pair)
}

fn hash_roster_batch(batch: &CanonicalRosterBatch) -> String {
    let items: Vec<(&str, i64, String)> = batch
        .incidents
        .iter()
        .map(|i| {
            (
                i.source_id.as_str(),
                i.source_revision,
                hash_canonical_incident(i),
            )
        })
        .collect();
    canonical_sha256(&(
        batch.batch_revision,
        batch.verified_at,
        batch.closures,
        items,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CommonMapping, IncidentStatus, IncidentType, Location, QualityMap};

    fn minimal_obs(source_id: &str, local_type: &str, now: OffsetDateTime) -> CanonicalIncident {
        CanonicalIncident {
            source_id: source_id.into(),
            source_revision: 1,
            incident: Incident {
                id: source_id.into(),
                number: None,
                tracking_id: None,
                revision: 1,
                detail_revision: None,
                opened_at: Some(now),
                updated_at: Some(now),
                incident_type: IncidentType {
                    local: local_type.into(),
                    text: None,
                    common: CommonMapping::Unmapped,
                },
                status: IncidentStatus {
                    local: "ONS".into(),
                    common: vec![],
                    queue: QueueState::Working,
                    unmapped: None,
                },
                priority: None,
                disciplines: Some(vec![Discipline::Fire]),
                serving_agencies: vec![],
                radio_channel: None,
                location: Location {
                    text: Some("1 Main St".into()),
                    ..Default::default()
                },
                units: None,
                dispositions: vec![],
                timeline: None,
                safety_report_available: None,
                quality: QualityMap::default(),
                critical_extensions: vec![],
                extensions: Default::default(),
            },
            detail: None,
            agencies: vec![],
            registries: BTreeMap::new(),
            mapping_revision: None,
        }
    }

    #[test]
    fn evicted_unpurged_observation_still_blocks_policy_withdrawal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut store = PublisherStore::open(
            dir.path(),
            "cad.harlow.example",
            "harlow.example",
            "evict-check",
        )
        .expect("open");
        store.observation_inventory_cap = 2;

        let policy = DisclosurePolicy::default();
        store
            .publish_observation(minimal_obs("strf-0", "STRF", now), &policy, now, None, None)
            .expect("obs 0");
        store
            .publish_observation(
                minimal_obs("mva-1", "MVAI", now),
                &policy,
                now + time::Duration::seconds(1),
                None,
                None,
            )
            .expect("obs 1");
        // Third observation evicts strf-0's snapshot while retaining its unpurged
        // disclosure metadata!
        store
            .publish_observation(
                minimal_obs("mva-2", "MVAI", now),
                &policy,
                now + time::Duration::seconds(2),
                None,
                None,
            )
            .expect("obs 2");
        assert!(store.cp.records["strf-0"].observation_snapshot.is_none());
        assert!(store.cp.records["strf-0"].disclosed_unpurged);

        // Tightening policy to exclude STRF MUST STILL catch evicted strf-0!
        let mut exclude_strf = policy;
        exclude_strf.exclude_local_types.insert("STRF".into());
        let err = store
            .publish_observation(
                minimal_obs("mva-3", "MVAI", now),
                &exclude_strf,
                now + time::Duration::seconds(3),
                None,
                None,
            )
            .expect_err("evicted unpurged STRF must still block withdrawal");
        match err {
            PublisherError::ObservationWithdrawalRequiresPurge { source_ids, .. } => {
                assert_eq!(source_ids, vec!["strf-0".to_owned()]);
            }
            other => panic!("expected ObservationWithdrawalRequiresPurge, got {other:?}"),
        }
    }
}
