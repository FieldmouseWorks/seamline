//! Durable `SIX` v0.1 publisher state, observation inventory, explicit roster
//! batch publication, generation reset staging, transactional pending-export
//! recovery, and per-recipient policy projection.
//!
//! Backed by any [`PublisherBackend`] (`FsStore`, `SqliteStore`, or external
//! implementations), preserving [`PublisherStore::open`] as a filesystem
//! convenience constructor.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use seamline_check::six::{SixDocumentKind, check_expected};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::{
    AuditError, AuditEvent, AuditFamily, AuditManager, AuditOperation, AuditOutcome, CommitAudit,
};
use crate::model::{
    AgencyEntry, ClosureCapability, Coverage, FeedKind, Incident, IncidentDetail, IncidentFeed,
    QueueState, SourceInfo, SourceMode, parse_incident_detail, parse_incident_feed,
};
use crate::policy::{DisclosurePolicy, prune_orphaned_agencies};
use crate::receiver::FeedKey;
use crate::retention::{PurgeReport, PurgeRole, RetentionPolicy, SweepReport};
use crate::storage::{
    AtomicWriteError, BackendError, CommitVersion, FsStore, IdentityRequest, IdentityScope,
    PendingPublication, PublishedBundle, PublishedDetail, PublishedIncidentRecord,
    PublisherBackend, PublisherChanges, PublisherState, StorageError, atomic_write_bytes,
};

/// Current on-disk publisher state version (legacy constant kept for callers).
pub const PUBLISHER_STATE_VERSION: u32 = 1;
/// Hard ceiling on persisted publisher state file (64 MiB).
pub const MAX_PUBLISHER_STATE_BYTES: usize = 64 * 1024 * 1024;
/// Bounded observation inventory cap per feed so consecutive observation
/// snapshots remain retrievable without unbounded memory growth.
pub const MAX_OBSERVATION_INVENTORY: usize = 512;

const MAX_CAS_RETRIES: usize = 4;

fn export_lock_for(feed_key: &FeedKey) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<BTreeMap<FeedKey, Arc<Mutex<()>>>>> = OnceLock::new();
    let table = LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(feed_key.clone())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

#[derive(Debug, Error)]
pub enum PublisherError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Backend(#[from] BackendError),
    #[error(
        "publisher store degraded after uncertain commit or directory fsync failure; operator recovery required"
    )]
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

/// Durable publisher state manager for one `(publisher, agency, feed)` tuple,
/// backed by any [`PublisherBackend`].
pub struct PublisherStore {
    backend: Arc<dyn PublisherBackend>,
    feed_key: FeedKey,
    version: CommitVersion,
    state: PublisherState,
    audit: Option<Arc<AuditManager>>,
    degraded: bool,
    observation_inventory_cap: usize,
}

impl PublisherStore {
    /// Opens or initializes durable publisher state under `state_dir` using
    /// the crash-safe [`FsStore`] reference backend.
    pub fn open(
        state_dir: &Path,
        publisher: impl Into<String>,
        agency: impl Into<String>,
        feed: impl Into<String>,
    ) -> Result<Self, PublisherError> {
        let fs = Arc::new(FsStore::open(state_dir)?);
        Self::with_backend(fs, publisher, agency, feed, None)
    }

    /// Opens or initializes durable publisher state against any injected
    /// [`PublisherBackend`] implementation (`FsStore`, `SqliteStore`, etc.).
    pub fn with_backend(
        backend: Arc<dyn PublisherBackend>,
        publisher: impl Into<String>,
        agency: impl Into<String>,
        feed: impl Into<String>,
        audit: Option<Arc<AuditManager>>,
    ) -> Result<Self, PublisherError> {
        let publisher = publisher.into();
        let agency = agency.into();
        let feed = feed.into();
        let feed_key = FeedKey::new(&publisher, &feed);
        let loaded = backend.load(&feed_key)?;
        let state = match loaded.state {
            Some(existing) => {
                if existing.publisher != publisher || existing.feed != feed {
                    return Err(PublisherError::InvalidBatch(format!(
                        "publisher state belongs to {}/{}, not {}/{}",
                        existing.publisher, existing.feed, publisher, feed
                    )));
                }
                existing
            }
            None => PublisherState {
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
                published: None,
                pending_publication: None,
            },
        };
        Ok(Self {
            backend,
            feed_key,
            version: loaded.version,
            state,
            audit,
            degraded: false,
            observation_inventory_cap: MAX_OBSERVATION_INVENTORY,
        })
    }

    /// Reloads authoritative durable state from the backend and clears
    /// degraded status once recovery succeeds.
    pub fn reload(&mut self) -> Result<(), PublisherError> {
        let loaded = self.backend.load(&self.feed_key)?;
        if let Some(existing) = loaded.state {
            self.state = existing;
        }
        self.version = loaded.version;
        self.degraded = false;
        Ok(())
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    pub fn version(&self) -> CommitVersion {
        self.version
    }

    pub fn generation(&self) -> &str {
        &self.state.generation
    }

    pub fn next_sequence(&self) -> u64 {
        self.state.next_sequence
    }

    pub fn has_pending_publication(&self) -> bool {
        self.state.pending_publication.is_some()
    }

    pub fn pending_publication(&self) -> Option<&PendingPublication> {
        self.state.pending_publication.as_ref()
    }

    /// Returns the currently committed read-only authorized [`PublishedBundle`]
    /// for this feed, without reading canonical observations.
    pub fn published(&self) -> Result<Option<PublishedBundle>, PublisherError> {
        Ok(self.backend.published(&self.feed_key)?)
    }

    /// Overrides the bounded observation inventory cap (useful for testing
    /// eviction while retaining unpurged disclosure metadata).
    pub fn set_observation_inventory_cap(&mut self, cap: usize) {
        self.observation_inventory_cap = cap.max(1);
    }

    fn commit_state(
        &mut self,
        next_state: PublisherState,
        audit_events: &[AuditEvent],
        protective: bool,
    ) -> Result<(), PublisherError> {
        let before_opt = if self.version == CommitVersion::UNINITIALIZED {
            None
        } else {
            Some(&self.state)
        };
        let changes = PublisherChanges::from_states(before_opt, &next_state);
        let commit_audit = match &self.audit {
            Some(am) => am.commit_audit(audit_events, protective),
            None => CommitAudit::BestEffort,
        };
        let used_outbox = !matches!(commit_audit, CommitAudit::BestEffort);
        match self
            .backend
            .commit(&self.feed_key, self.version, &changes, commit_audit)
        {
            Ok(receipt) => {
                self.version = receipt.version;
                self.state = next_state;
                if let Some(am) = &self.audit {
                    am.finish_committed_mutation(
                        audit_events,
                        used_outbox,
                        protective,
                        receipt.dropped_audit_events,
                    );
                }
                Ok(())
            }
            Err(BackendError::CommitUnknown) => {
                self.degraded = true;
                Err(PublisherError::DegradedNeedsRecovery)
            }
            Err(BackendError::Audit(AuditError::Full)) => {
                if let Some(am) = &self.audit {
                    am.note_outbox_full();
                }
                Err(PublisherError::Backend(BackendError::Audit(
                    AuditError::Full,
                )))
            }
            Err(err) => Err(PublisherError::Backend(err)),
        }
    }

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

    fn verify_authoritative_version(&self) -> Result<(), PublisherError> {
        let current = self.backend.load(&self.feed_key)?;
        if current.version != self.version {
            return Err(PublisherError::Backend(BackendError::Conflict {
                actual: current.version,
            }));
        }
        Ok(())
    }

    /// Completes any durable `pending_publication` left behind by an interrupted
    /// external file export, holding both in-process and cross-process per-feed
    /// export locks, reloading authoritative state first, and validating commit
    /// version before writing the exact committed bytes and clearing the pending
    /// marker WITHOUT allocating a new ID, revision, or sequence.
    pub fn recover_pending_export(&mut self) -> Result<Option<PublishResult>, PublisherError> {
        let lock = export_lock_for(&self.feed_key);
        let _export_guard = lock.lock().map_err(|_| BackendError::Unavailable)?;
        let _xproc_guard = self.backend.acquire_feed_export_lock(&self.feed_key)?;
        self.recover_pending_export_locked()
    }

    fn recover_pending_export_locked(&mut self) -> Result<Option<PublishResult>, PublisherError> {
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }
        // Always reload authoritative state before exporting so another handle
        // or process that already purged or replaced the publication is observed
        // BEFORE writing any external files.
        self.reload()?;
        let Some(pending) = self.state.pending_publication.clone() else {
            return Ok(None);
        };

        self.verify_authoritative_version()?;
        if let Some(dir) = pending.details_dir.as_deref() {
            for (inc_id, det) in &pending.bundle.details {
                let det_path = dir.join(format!("{inc_id}.json"));
                self.write_output_file(&det_path, &det.raw_bytes)?;
            }
        }
        if let Some(path) = pending.out_file.as_deref() {
            self.write_output_file(path, &pending.bundle.feed_bytes)?;
        }

        // Re-decode validated bundle to return the exact PublishResult.
        let (_, feed) = parse_incident_feed(&pending.bundle.feed_bytes)
            .map_err(|e| PublisherError::ValidationFailed(e.to_string()))?;
        let mut details = Vec::with_capacity(pending.bundle.details.len());
        for (inc_id, pd) in &pending.bundle.details {
            let (_, det) = parse_incident_detail(&pd.raw_bytes)
                .map_err(|e| PublisherError::ValidationFailed(e.to_string()))?;
            details.push((inc_id.clone(), det, pd.raw_bytes.clone()));
        }

        let mut cleared_state = self.state.clone();
        cleared_state.pending_publication = None;
        self.commit_state(cleared_state, &[], true)?;

        Ok(Some(PublishResult {
            feed,
            feed_bytes: pending.bundle.feed_bytes,
            details,
        }))
    }

    /// Resolves (or durably allocates) canonical `(publisher, id)` identifiers
    /// via [`PublisherBackend::resolve_ids`], shared across all recipient feeds.
    fn resolve_canonical_ids(
        &self,
        source_ids: &[&str],
        existing_records: &BTreeMap<String, PublishedIncidentRecord>,
        now: OffsetDateTime,
    ) -> Result<BTreeMap<String, String>, PublisherError> {
        let mut resolved = BTreeMap::new();
        let mut reqs = Vec::new();
        for &sid in source_ids {
            if let Some(rec) = existing_records.get(sid) {
                resolved.insert(sid.to_owned(), rec.six_id.clone());
            } else {
                reqs.push(IdentityRequest {
                    publisher: self.state.publisher.clone(),
                    scope: IdentityScope::SixIncident,
                    source_id: sid.to_owned(),
                    proposed_id: None,
                });
            }
        }
        if reqs.is_empty() {
            return Ok(resolved);
        }

        let audit_events = vec![
            AuditEvent::new(
                now,
                AuditFamily::Publication,
                AuditOperation::IdentityAllocated,
                AuditOutcome::Succeeded,
            )
            .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
            .with_count(reqs.len() as u64),
        ];
        let commit_audit = match &self.audit {
            Some(am) => am.commit_audit(&audit_events, false),
            None => CommitAudit::BestEffort,
        };
        let used_outbox = !matches!(commit_audit, CommitAudit::BestEffort);
        let ids = self.backend.resolve_ids(&reqs, commit_audit)?;
        let newly_alloc = ids.iter().filter(|r| r.newly_allocated).count();
        if newly_alloc > 0
            && let Some(am) = &self.audit
        {
            am.finish_committed_mutation(&audit_events, used_outbox, false, 0);
            // Drain healthy journal immediately after intermediate identity
            // allocation so tight outbox limits (e.g. max_events = 1) do not
            // block the subsequent publication commit.
            let _ = am.drain_all(64);
        }
        for item in ids {
            resolved.insert(item.source_id, item.canonical_id);
        }
        Ok(resolved)
    }

    /// Durably stages a fresh generation UUID with `next_sequence = 0` while
    /// preserving all incident identities, revision watermarks, and worked history.
    pub fn stage_new_generation(&mut self) -> Result<String, PublisherError> {
        let lock = export_lock_for(&self.feed_key);
        let _export_guard = lock.lock().map_err(|_| BackendError::Unavailable)?;
        let _xproc_guard = self.backend.acquire_feed_export_lock(&self.feed_key)?;
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }
        for _ in 0..MAX_CAS_RETRIES {
            self.reload()?;
            let mut next_state = self.state.clone();
            let old = next_state.generation.clone();
            next_state.retired_generations.insert(old);
            let mut next = Uuid::new_v4().to_string();
            while next_state.retired_generations.contains(&next) {
                next = Uuid::new_v4().to_string();
            }
            next_state.generation = next.clone();
            next_state.next_sequence = 0;

            let ev = AuditEvent::new(
                OffsetDateTime::now_utc(),
                AuditFamily::Publication,
                AuditOperation::GenerationReset,
                AuditOutcome::Succeeded,
            )
            .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
            .with_generation_sequence(&next, 0);

            match self.commit_state(next_state, &[ev], false) {
                Ok(()) => return Ok(next),
                Err(PublisherError::Backend(BackendError::Conflict { .. })) => {
                    self.reload()?;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(PublisherError::Backend(BackendError::Conflict {
            actual: self.version,
        }))
    }

    /// Plans or applies a coordinated observation purge and generation reset
    /// (protective: executes even when the audit outbox is saturated).
    pub fn purge_observations_plan(
        &mut self,
        now: OffsetDateTime,
        apply: bool,
    ) -> Result<PurgeReport, PublisherError> {
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }
        let snapshots_cleared = self
            .state
            .records
            .values()
            .filter(|r| r.observation_snapshot.is_some() || r.disclosed_unpurged)
            .count();

        if !apply {
            return Ok(PurgeReport {
                executed_at: now,
                applied: false,
                role: PurgeRole::Publisher,
                publisher: self.feed_key.publisher.clone(),
                feed: self.feed_key.feed.clone(),
                incidents_affected: snapshots_cleared,
                snapshots_cleared,
                feeds_tombstoned: 0,
                staged_generation: None,
            });
        }

        let staged = self.purge_observations_and_stage_new_generation()?;
        Ok(PurgeReport {
            executed_at: now,
            applied: true,
            role: PurgeRole::Publisher,
            publisher: self.feed_key.publisher.clone(),
            feed: self.feed_key.feed.clone(),
            incidents_affected: snapshots_cleared,
            snapshots_cleared,
            feeds_tombstoned: 0,
            staged_generation: Some(staged),
        })
    }

    /// Clears retained observation snapshots and stages a fresh generation
    /// (`next_sequence = 0`) for use after a coordinated recipient purge when
    /// tightening whole-incident eligibility (`allowed_disciplines` or
    /// `exclude_local_types`) on a partial observation feed. Preserves canonical
    /// identities, source/recipient revision watermarks, and worked history.
    pub fn purge_observations_and_stage_new_generation(
        &mut self,
    ) -> Result<String, PublisherError> {
        let lock = export_lock_for(&self.feed_key);
        let _export_guard = lock.lock().map_err(|_| BackendError::Unavailable)?;
        let _xproc_guard = self.backend.acquire_feed_export_lock(&self.feed_key)?;
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }
        for _ in 0..MAX_CAS_RETRIES {
            self.reload()?;
            let mut next_state = self.state.clone();
            let mut cleared = 0u64;
            for rec in next_state.records.values_mut() {
                if rec.observation_snapshot.is_some() || rec.disclosed_unpurged {
                    cleared += 1;
                }
                rec.observation_snapshot = None;
                rec.observation_detail_snapshot = None;
                rec.disclosed_unpurged = false;
                rec.disclosed_local_type = None;
                rec.disclosed_disciplines = None;
            }
            next_state.observation_agencies.clear();
            next_state.published = None;
            next_state.pending_publication = None;
            let old = next_state.generation.clone();
            next_state.retired_generations.insert(old);
            let mut next = Uuid::new_v4().to_string();
            while next_state.retired_generations.contains(&next) {
                next = Uuid::new_v4().to_string();
            }
            next_state.generation = next.clone();
            next_state.next_sequence = 0;

            let ev = AuditEvent::new(
                OffsetDateTime::now_utc(),
                AuditFamily::Retention,
                AuditOperation::ObservationPurgeReset,
                AuditOutcome::ProtectiveApplied,
            )
            .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
            .with_generation_sequence(&next, 0)
            .with_count(cleared)
            .mark_protective();

            match self.commit_state(next_state, &[ev], true) {
                Ok(()) => return Ok(next),
                Err(PublisherError::Backend(BackendError::Conflict { .. })) => {
                    self.reload()?;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(PublisherError::Backend(BackendError::Conflict {
            actual: self.version,
        }))
    }

    /// Runs a deterministic retention sweep over retained observation snapshots
    /// when `policy.purge_aged_observations` is enabled.
    pub fn sweep(
        &mut self,
        now: OffsetDateTime,
        policy: &RetentionPolicy,
        dry_run: bool,
    ) -> Result<SweepReport, PublisherError> {
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }
        let export_lock = (!dry_run).then(|| export_lock_for(&self.feed_key));
        let _export_guard = export_lock
            .as_ref()
            .map(|l| l.lock().map_err(|_| BackendError::Unavailable))
            .transpose()?;
        let _xproc_guard = if !dry_run {
            self.backend.acquire_feed_export_lock(&self.feed_key)?
        } else {
            None
        };

        let obs_threshold = time::Duration::seconds(policy.observation_age_seconds);
        for _ in 0..MAX_CAS_RETRIES {
            if !dry_run {
                self.reload()?;
            }
            let mut report = SweepReport::empty(now, dry_run);
            let aged_sids: Vec<String> = self
                .state
                .records
                .iter()
                .filter(|(_, rec)| {
                    rec.observation_snapshot.is_some()
                        && rec
                            .last_observed_at
                            .is_some_and(|t| (now - t) >= obs_threshold)
                })
                .map(|(sid, _)| sid.clone())
                .collect();

            report.aged_observations_flagged = aged_sids.len();
            if !policy.purge_aged_observations || aged_sids.is_empty() {
                return Ok(report);
            }
            report.publisher_snapshots_pruned = aged_sids.len();
            if dry_run {
                return Ok(report);
            }

            let mut next_state = self.state.clone();
            for sid in &aged_sids {
                if let Some(rec) = next_state.records.get_mut(sid) {
                    rec.observation_snapshot = None;
                    rec.observation_detail_snapshot = None;
                }
            }
            prune_observation_inventory(&mut next_state, self.observation_inventory_cap);
            // Invalidate managed published bundle and any pending export in the
            // SAME atomic commit so Direct GET, managed push, and crash recovery
            // can never release purged aged-observation payloads.
            next_state.published = None;
            next_state.pending_publication = None;
            if next_state
                .records
                .values()
                .all(|r| r.observation_snapshot.is_none())
            {
                next_state.observation_agencies.clear();
            }
            let ev = AuditEvent::new(
                now,
                AuditFamily::Retention,
                AuditOperation::RetentionSweep,
                AuditOutcome::ProtectiveApplied,
            )
            .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
            .with_count(aged_sids.len() as u64)
            .mark_protective();
            match self.commit_state(next_state, &[ev], true) {
                Ok(()) => return Ok(report),
                Err(PublisherError::Backend(BackendError::Conflict { .. })) => {
                    self.reload()?;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(PublisherError::Backend(BackendError::Conflict {
            actual: self.version,
        }))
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
        let lock = export_lock_for(&self.feed_key);
        let _export_guard = lock.lock().map_err(|_| BackendError::Unavailable)?;
        let _xproc_guard = self.backend.acquire_feed_export_lock(&self.feed_key)?;
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
        }

        for _ in 0..MAX_CAS_RETRIES {
            // Reload authoritative state AND recover any pending export under
            // the exclusive per-feed export lock before constructing each attempt.
            self.reload()?;
            if self.state.pending_publication.is_some() {
                let _ = self.recover_pending_export_locked()?;
            }
            if let Some(existing) = self.state.mode
                && existing != SourceMode::Observations
            {
                return Err(PublisherError::ModeMismatch {
                    feed: self.state.feed.clone(),
                    existing,
                    requested: SourceMode::Observations,
                });
            }

            let mut next_state = self.state.clone();
            next_state.mode = Some(SourceMode::Observations);
            validate_source_update(&next_state, &input)?;
            let ids =
                self.resolve_canonical_ids(&[input.source_id.as_str()], &next_state.records, now)?;
            let six_id = ids
                .get(&input.source_id)
                .expect("resolved canonical ID for source_id");
            upsert_source_record(&mut next_state, &input, six_id, now, true);

            for ag in &input.agencies {
                next_state
                    .observation_agencies
                    .insert(ag.id.clone(), ag.clone());
            }

            prune_observation_inventory(&mut next_state, self.observation_inventory_cap);

            let mut incidents: Vec<Incident> = Vec::new();
            let mut details: Vec<(String, IncidentDetail, Vec<u8>)> = Vec::new();
            let mut withdrawn_disclosed: Vec<String> = Vec::new();
            let publisher_id = next_state.publisher.clone();
            let feed_slug = next_state.feed.clone();

            for (source_id, rec) in next_state.records.iter_mut() {
                let Some(obs) = rec.observation_snapshot.clone() else {
                    if rec.disclosed_unpurged {
                        let still_eligible =
                            rec.disclosed_local_type.as_deref().is_some_and(|lt| {
                                policy.is_eligibility_allowed(
                                    lt,
                                    rec.disclosed_disciplines.as_deref(),
                                )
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

            let seq = next_state.next_sequence;
            next_state.next_sequence = seq.checked_add(1).ok_or_else(|| {
                PublisherError::InvalidBatch("feed sequence overflowed u64::MAX".into())
            })?;

            let mut feed = IncidentFeed {
                version: "0.1".into(),
                kind: FeedKind::Incidents,
                publisher: next_state.publisher.clone(),
                agency: next_state.agency.clone(),
                agencies: next_state.observation_agencies.values().cloned().collect(),
                feed: next_state.feed.clone(),
                generation: next_state.generation.clone(),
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
            let bundle = build_published_bundle(&feed, &feed_bytes, &details);
            let needs_file_export = out_file.is_some() || details_dir.is_some();

            next_state.published = Some(bundle.clone());
            next_state.pending_publication = if needs_file_export {
                Some(PendingPublication {
                    bundle,
                    out_file: out_file.map(Path::to_path_buf),
                    details_dir: details_dir.map(Path::to_path_buf),
                })
            } else {
                None
            };

            let ev = AuditEvent::new(
                now,
                AuditFamily::Publication,
                AuditOperation::ObservationPublished,
                AuditOutcome::Succeeded,
            )
            .with_feed_scope(&next_state.publisher, &next_state.feed)
            .with_generation_sequence(&next_state.generation, seq)
            .with_count(feed.incidents.len() as u64);

            match self.commit_state(next_state, &[ev], false) {
                Ok(()) => {}
                Err(PublisherError::Backend(BackendError::Conflict { .. })) => {
                    self.reload()?;
                    continue;
                }
                Err(err) => return Err(err),
            }

            if needs_file_export {
                self.verify_authoritative_version()?;
                if let Some(dir) = details_dir {
                    for (inc_id, _, bytes) in &details {
                        let det_path = dir.join(format!("{inc_id}.json"));
                        self.write_output_file(&det_path, bytes)?;
                    }
                }
                if let Some(path) = out_file {
                    self.write_output_file(path, &feed_bytes)?;
                }
                let mut cleared = self.state.clone();
                cleared.pending_publication = None;
                self.commit_state(cleared, &[], true)?;
            }

            return Ok(PublishResult {
                feed,
                feed_bytes,
                details,
            });
        }
        Err(PublisherError::Backend(BackendError::Conflict {
            actual: self.version,
        }))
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
        let lock = export_lock_for(&self.feed_key);
        let _export_guard = lock.lock().map_err(|_| BackendError::Unavailable)?;
        let _xproc_guard = self.backend.acquire_feed_export_lock(&self.feed_key)?;
        if self.degraded {
            return Err(PublisherError::DegradedNeedsRecovery);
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

        for _ in 0..MAX_CAS_RETRIES {
            // Reload authoritative state AND recover any pending export under
            // the exclusive per-feed export lock before constructing each attempt.
            self.reload()?;
            if self.state.pending_publication.is_some() {
                let _ = self.recover_pending_export_locked()?;
            }
            if let Some(existing) = self.state.mode
                && existing != SourceMode::Roster
            {
                return Err(PublisherError::ModeMismatch {
                    feed: self.state.feed.clone(),
                    existing,
                    requested: SourceMode::Roster,
                });
            }

            if let Some(prev_rev) = self.state.last_batch_revision {
                if batch.batch_revision < prev_rev {
                    return Err(PublisherError::InvalidBatch(format!(
                        "batchRevision {} is older than last published batchRevision {prev_rev}",
                        batch.batch_revision
                    )));
                }
                if batch.batch_revision == prev_rev
                    && self.state.last_batch_sha256.as_deref() != Some(batch_sha.as_str())
                {
                    return Err(PublisherError::InvalidBatch(format!(
                        "batchRevision {} conflicts with previously published payload",
                        batch.batch_revision
                    )));
                }
            }

            let mut next_state = self.state.clone();
            next_state.mode = Some(SourceMode::Roster);
            for rec in next_state.records.values_mut() {
                rec.observation_snapshot = None;
                rec.observation_detail_snapshot = None;
                rec.disclosed_unpurged = false;
                rec.disclosed_local_type = None;
                rec.disclosed_disciplines = None;
            }
            next_state.observation_agencies.clear();
            for item in &batch.incidents {
                validate_source_update(&next_state, item)?;
            }

            let source_ids: Vec<&str> = batch
                .incidents
                .iter()
                .map(|i| i.source_id.as_str())
                .collect();
            let canonical_ids =
                self.resolve_canonical_ids(&source_ids, &next_state.records, now)?;

            next_state.last_batch_revision = Some(batch.batch_revision);
            next_state.last_batch_sha256 = Some(batch_sha.clone());

            let mut incidents = Vec::new();
            let mut details = Vec::new();
            let publisher_id = next_state.publisher.clone();
            let feed_slug = next_state.feed.clone();

            for item in &batch.incidents {
                let six_id = canonical_ids
                    .get(&item.source_id)
                    .expect("resolved canonical ID for roster item");
                let rec = upsert_source_record(&mut next_state, item, six_id, now, false);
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

            let seq = next_state.next_sequence;
            next_state.next_sequence = seq.checked_add(1).ok_or_else(|| {
                PublisherError::InvalidBatch("feed sequence overflowed u64::MAX".into())
            })?;

            let mut feed = IncidentFeed {
                version: "0.1".into(),
                kind: FeedKind::Incidents,
                publisher: next_state.publisher.clone(),
                agency: next_state.agency.clone(),
                agencies: batch.agencies.clone(),
                feed: next_state.feed.clone(),
                generation: next_state.generation.clone(),
                sequence: seq,
                published_at: now,
                registries: batch.registries.clone(),
                mapping_revision: batch.mapping_revision.clone(),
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
            let bundle = build_published_bundle(&feed, &feed_bytes, &details);
            let needs_file_export = out_file.is_some() || details_dir.is_some();

            next_state.published = Some(bundle.clone());
            next_state.pending_publication = if needs_file_export {
                Some(PendingPublication {
                    bundle,
                    out_file: out_file.map(Path::to_path_buf),
                    details_dir: details_dir.map(Path::to_path_buf),
                })
            } else {
                None
            };

            let ev = AuditEvent::new(
                now,
                AuditFamily::Publication,
                AuditOperation::RosterPublished,
                AuditOutcome::Succeeded,
            )
            .with_feed_scope(&next_state.publisher, &next_state.feed)
            .with_generation_sequence(&next_state.generation, seq)
            .with_count(feed.incidents.len() as u64);

            match self.commit_state(next_state, &[ev], false) {
                Ok(()) => {}
                Err(PublisherError::Backend(BackendError::Conflict { .. })) => {
                    self.reload()?;
                    continue;
                }
                Err(err) => return Err(err),
            }

            if needs_file_export {
                self.verify_authoritative_version()?;
                if let Some(dir) = details_dir {
                    for (inc_id, _, bytes) in &details {
                        let det_path = dir.join(format!("{inc_id}.json"));
                        self.write_output_file(&det_path, bytes)?;
                    }
                }
                if let Some(path) = out_file {
                    self.write_output_file(path, &feed_bytes)?;
                }
                let mut cleared = self.state.clone();
                cleared.pending_publication = None;
                self.commit_state(cleared, &[], true)?;
            }

            return Ok(PublishResult {
                feed,
                feed_bytes,
                details,
            });
        }
        Err(PublisherError::Backend(BackendError::Conflict {
            actual: self.version,
        }))
    }
}

fn build_published_bundle(
    feed: &IncidentFeed,
    feed_bytes: &[u8],
    details: &[(String, IncidentDetail, Vec<u8>)],
) -> PublishedBundle {
    let identity_etag = format!("\"six-i-{}\"", hex::encode(Sha256::digest(feed_bytes)));
    let mut det_map = BTreeMap::new();
    for (inc_id, det, raw_bytes) in details {
        det_map.insert(
            inc_id.clone(),
            PublishedDetail {
                incident_id: inc_id.clone(),
                incident_revision: det.revision,
                detail_revision: det.detail_revision,
                raw_bytes: raw_bytes.clone(),
            },
        );
    }
    PublishedBundle {
        publisher: feed.publisher.clone(),
        agency: feed.agency.clone(),
        feed: feed.feed.clone(),
        kind: feed.kind,
        generation: feed.generation.clone(),
        sequence: feed.sequence,
        published_at: feed.published_at,
        feed_bytes: feed_bytes.to_vec(),
        identity_etag,
        details: det_map,
    }
}

fn validate_source_update(
    state: &PublisherState,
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
    if let Some(existing) = state.records.get(&input.source_id) {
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
    state: &'a mut PublisherState,
    input: &CanonicalIncident,
    six_id: &str,
    now: OffsetDateTime,
    store_observation: bool,
) -> &'a mut PublishedIncidentRecord {
    let source_sha = hash_canonical_incident(input);
    let incoming_queue = input.incident.status.queue;

    let rec = state
        .records
        .entry(input.source_id.clone())
        .and_modify(|existing| {
            existing.source_revision = input.source_revision;
            existing.source_sha256 = source_sha.clone();
            existing.ever_worked |= incoming_queue == QueueState::Working;
        })
        .or_insert_with(|| PublishedIncidentRecord {
            source_id: input.source_id.clone(),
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

fn prune_observation_inventory(state: &mut PublisherState, cap: usize) {
    let active_obs: Vec<(String, Option<OffsetDateTime>)> = state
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
            if let Some(rec) = state.records.get_mut(&k) {
                rec.observation_snapshot = None;
                rec.observation_detail_snapshot = None;
            }
        }
    }

    let mut referenced = BTreeSet::new();
    referenced.insert(state.agency.clone());
    for rec in state.records.values() {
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
    state
        .observation_agencies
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
    use crate::model::{
        CommonMapping, Discipline, IncidentStatus, IncidentType, Location, QualityMap,
    };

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
        store.set_observation_inventory_cap(2);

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
        store
            .publish_observation(
                minimal_obs("mva-2", "MVAI", now),
                &policy,
                now + time::Duration::seconds(2),
                None,
                None,
            )
            .expect("obs 2");
        assert!(store.state.records["strf-0"].observation_snapshot.is_none());
        assert!(store.state.records["strf-0"].disclosed_unpurged);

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

    #[test]
    fn interrupted_export_recovers_exact_bytes_and_revision_on_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        let blocker = dir.path().join("export-dir");
        // Put a regular file at export-dir so export fails BeforeCommit after durable commit.
        std::fs::write(&blocker, b"not-a-directory").expect("write blocker");
        let out_file = blocker.join("feed.json");
        let now = OffsetDateTime::UNIX_EPOCH;

        {
            let mut store = PublisherStore::open(
                &state_dir,
                "cad.harlow.example",
                "harlow.example",
                "recover-feed",
            )
            .expect("open");
            let err = store
                .publish_observation(
                    minimal_obs("src-1", "STRF", now),
                    &DisclosurePolicy::default(),
                    now,
                    Some(&out_file),
                    None,
                )
                .expect_err("export must fail due to blocker");
            assert!(matches!(err, PublisherError::Storage(_)));
            assert!(store.has_pending_publication());
            assert_eq!(store.next_sequence(), 1);
        }

        // Remove blocker and reopen on a fresh PublisherStore instance.
        std::fs::remove_file(&blocker).expect("remove blocker");
        let mut reopened = PublisherStore::open(
            &state_dir,
            "cad.harlow.example",
            "harlow.example",
            "recover-feed",
        )
        .expect("reopen");
        assert!(reopened.has_pending_publication());
        let expected_bundle = reopened.published().expect("published").expect("bundle");

        let recovered = reopened
            .recover_pending_export()
            .expect("recover")
            .expect("pending result");
        assert!(!reopened.has_pending_publication());
        assert_eq!(reopened.next_sequence(), 1);
        assert_eq!(recovered.feed.sequence, 0);
        assert_eq!(recovered.feed_bytes, expected_bundle.feed_bytes);
        assert_eq!(
            std::fs::read(&out_file).expect("written file"),
            expected_bundle.feed_bytes
        );
    }
}
