//! Public storage backend contracts (`ReceiverBackend`, `PublisherBackend`,
//! `ExchangeBackend`, `PublishedBundleReader`) and backend-independent durable
//! domain records.
//!
//! All contracts are synchronous, object-safe, and `Send + Sync`. External
//! crates (such as `seamline-six-sqlite`) implement these traits using
//! exclusively public APIs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;

use crate::audit::{AuditError, CommitAudit};
use crate::model::{
    AgencyEntry, ClosureCapability, Discipline, FeedKind, FleetResource, Incident, IncidentDetail,
    SourceMode, TimelineKind,
};
use crate::receiver::{FeedKey, ResourceKey};

/// Monotonic optimistic concurrency version for one durable scope.
///
/// `CommitVersion(0)` denotes a scope that has never been initialized.
/// Versions increase strictly on every commit and NEVER reset following
/// purge or generation reset.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct CommitVersion(pub u64);

impl CommitVersion {
    pub const UNINITIALIZED: Self = Self(0);

    pub fn next(self) -> Result<Self, BackendError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(BackendError::LimitExceeded)
    }
}

/// Result of a committed storage transaction: the new monotonic
/// [`CommitVersion`] paired with the exact count of protective audit events
/// dropped during THIS transaction due to outbox capacity or persistence
/// unavailability (`0` for non-protective commits or when all protective audit
/// events were durably enqueued).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitReceipt {
    pub version: CommitVersion,
    pub dropped_audit_events: u64,
}

impl CommitReceipt {
    pub const fn new(version: CommitVersion, dropped_audit_events: u64) -> Self {
        Self {
            version,
            dropped_audit_events,
        }
    }
}

/// A loaded durable state record paired with its current [`CommitVersion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded<T> {
    pub version: CommitVersion,
    pub state: Option<T>,
}

/// Result alias for storage backend operations.
pub type StoreResult<T> = Result<T, BackendError>;

/// Backend-agnostic persistence error contract.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendError {
    #[error("compare-and-swap version conflict (actual version {})", actual.0)]
    Conflict { actual: CommitVersion },
    #[error("durable write failed before commit; previous state intact")]
    NotCommitted,
    #[error("commit outcome uncertain after rename/flush; recovery required before continuing")]
    CommitUnknown,
    #[error("storage backend unavailable")]
    Unavailable,
    #[error("corrupt durable state")]
    Corrupt,
    #[error("unsupported durable schema or checkpoint version")]
    UnsupportedVersion,
    #[error("durable payload or scope size limit exceeded")]
    LimitExceeded,
    #[error("conflicting durable identity reservation")]
    IdentityConflict,
    #[error(transparent)]
    Audit(#[from] AuditError),
}

// ============================================================================
// Receiver durable domain records & trait
// ============================================================================

/// Durable feed-level ordering metadata (intentionally excludes transport
/// freshness timestamps so restarts begin transport-stale).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableFeedMeta {
    pub generation: String,
    pub sequence: u64,
    pub payload_sha256: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub source_verified_at: Option<OffsetDateTime>,
}

/// Durable quarantine fence for a feed that received an unknown critical extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedFeed {
    pub generation: String,
    pub sequence: u64,
}

/// Persistent per-incident ordering, detail-revision, and terminal watermarks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentWatermark {
    pub max_revision: i64,
    pub max_detail_revision: Option<i64>,
    /// Exclusive lower bound for detail revisions rejected due to unknown
    /// critical extensions (`detail_rev <= rejected_detail_revision`).
    pub rejected_detail_revision: Option<i64>,
    /// Highest incident revision explicitly purged/pruned from active display;
    /// reinstating the incident requires a strictly newer revision (`rev > p`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purged_revision: Option<i64>,
    /// Minimum incident revision permitted after a protective partial
    /// redaction under audit saturation (`rev < r` is fenced as stale so an
    /// older intermediate revision can never undo a newer redaction, while
    /// `rev >= r` can still reconcile once audit recovers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_revision: Option<i64>,
    pub ever_worked: bool,
    pub terminal_closed: bool,
    /// First accepted terminal transition timestamp; never extended by heartbeats
    /// or restarts so `recently_closed` retention remains strictly bounded.
    #[serde(with = "time::serde::rfc3339::option")]
    pub first_terminal_at: Option<OffsetDateTime>,
}

/// Backend-independent durably scrubbed incident record stored for one feed.
///
/// Constructed via [`DurableIncidentRecord::from_scrubbed`] so EVERY backend
/// receives identical scrubbed records with zero narrative remarks, zero
/// narrative fields on remaining timeline events, zero detail/safety caches,
/// and zero unapproved opaque extensions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DurableIncidentRecord {
    pub incident_id: String,
    pub raw_revision: i64,
    pub raw_wire_sha256: String,
    pub incident: Incident,
    pub source_mode: SourceMode,
    pub source_closures: ClosureCapability,
}

impl DurableIncidentRecord {
    /// Produces a durably scrubbed copy of `incident` safe for persistence in
    /// any [`ReceiverBackend`].
    pub fn from_scrubbed(
        raw_revision: i64,
        raw_wire_sha256: String,
        mut incident: Incident,
        source_mode: SourceMode,
        source_closures: ClosureCapability,
    ) -> Self {
        scrub_incident_for_durable_storage(&mut incident);
        let incident_id = incident.id.clone();
        Self {
            incident_id,
            raw_revision,
            raw_wire_sha256,
            incident,
            source_mode,
            source_closures,
        }
    }
}

/// Backend-independent durable projection scrubber (`Phase 3` Blueprint §2.2).
///
/// Removes all narrative-bearing timeline material (`TimelineKind::Remark`,
/// `text`, `author`, `completeness` on surviving events) and unapproved opaque
/// extensions before any backend persists receiver state.
pub fn scrub_incident_for_durable_storage(incident: &mut Incident) {
    if let Some(tl) = incident.timeline.as_mut() {
        tl.retain(|ev| ev.kind != TimelineKind::Remark);
        for ev in tl.iter_mut() {
            ev.text = None;
            ev.author = None;
            ev.completeness = None;
        }
        if tl.is_empty() {
            incident.timeline = None;
        }
    }
    incident.extensions.clear();
}

/// Durable fleet resource record stored for one feed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DurableResourceRecord {
    pub resource: FleetResource,
    pub raw_revision: i64,
    pub raw_wire_sha256: String,
}

/// Persistent ordering and withdrawal fence for one `(agency, resource_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceWatermark {
    pub max_revision: i64,
    pub last_wire_sha256: String,
    pub withdrawn: bool,
}

/// Complete durable receiver state for a single [`FeedKey`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReceiverState {
    pub feed_meta: Option<DurableFeedMeta>,
    pub quarantined_feed: Option<QuarantinedFeed>,
    pub retired_generations: BTreeSet<String>,
    pub incidents: BTreeMap<String, DurableIncidentRecord>,
    pub watermarks: BTreeMap<String, IncidentWatermark>,
    pub quarantined_incidents: BTreeMap<String, i64>,
    #[serde(default, with = "resource_map_serde")]
    pub resources: BTreeMap<ResourceKey, DurableResourceRecord>,
    #[serde(default, with = "resource_map_serde")]
    pub resource_watermarks: BTreeMap<ResourceKey, ResourceWatermark>,
    pub protocol_errors: u64,
    pub critical_rejections: u64,
}

/// Lossless JSON serialization for `BTreeMap<ResourceKey, V>` as an array of
/// `{ "key": ResourceKey, "value": V }` entries so struct keys serialize cleanly
/// in JSON without colliding or failing `"key must be a string"`.
mod resource_map_serde {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Entry<V> {
        key: ResourceKey,
        value: V,
    }

    pub fn serialize<S, V>(map: &BTreeMap<ResourceKey, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        V: Serialize,
    {
        let entries: Vec<Entry<&V>> = map
            .iter()
            .map(|(k, v)| Entry {
                key: k.clone(),
                value: v,
            })
            .collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D, V>(deserializer: D) -> Result<BTreeMap<ResourceKey, V>, D::Error>
    where
        D: Deserializer<'de>,
        V: Deserialize<'de>,
    {
        let entries = Vec::<Entry<V>>::deserialize(deserializer)?;
        let mut map = BTreeMap::new();
        for entry in entries {
            map.insert(entry.key, entry.value);
        }
        Ok(map)
    }
}

impl ReceiverState {
    /// Deterministically applies a [`ReceiverChanges`] delta in-place.
    pub fn apply_changes(&mut self, changes: &ReceiverChanges) {
        if let Some(meta) = &changes.feed_meta {
            self.feed_meta = meta.clone();
        }
        if let Some(qf) = &changes.quarantined_feed {
            self.quarantined_feed = qf.clone();
        }
        for gen_id in &changes.add_retired_generations {
            self.retired_generations.insert(gen_id.clone());
        }
        for id in &changes.remove_incident_ids {
            self.incidents.remove(id);
        }
        for rec in &changes.upsert_incidents {
            let mut scrubbed = rec.clone();
            scrub_incident_for_durable_storage(&mut scrubbed.incident);
            self.incidents
                .insert(scrubbed.incident_id.clone(), scrubbed);
        }
        for id in &changes.remove_watermark_ids {
            self.watermarks.remove(id);
        }
        for (id, wm) in &changes.upsert_watermarks {
            self.watermarks.insert(id.clone(), wm.clone());
        }
        for id in &changes.remove_quarantined_incident_ids {
            self.quarantined_incidents.remove(id);
        }
        for (id, rev) in &changes.upsert_quarantined_incidents {
            self.quarantined_incidents.insert(id.clone(), *rev);
        }
        for rkey in &changes.remove_resources {
            self.resources.remove(rkey);
        }
        for (rkey, rec) in &changes.upsert_resources {
            self.resources.insert(rkey.clone(), rec.clone());
        }
        for rkey in &changes.remove_resource_watermarks {
            self.resource_watermarks.remove(rkey);
        }
        for (rkey, wm) in &changes.upsert_resource_watermarks {
            self.resource_watermarks.insert(rkey.clone(), wm.clone());
        }
        self.protocol_errors = changes.protocol_errors;
        self.critical_rejections = changes.critical_rejections;
    }
}

/// Typed incremental durable mutation committed atomically to a [`ReceiverBackend`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReceiverChanges {
    /// `None` leaves `feed_meta` unchanged; `Some(v)` replaces it.
    pub feed_meta: Option<Option<DurableFeedMeta>>,
    /// `None` leaves `quarantined_feed` unchanged; `Some(v)` replaces it.
    pub quarantined_feed: Option<Option<QuarantinedFeed>>,
    pub add_retired_generations: BTreeSet<String>,
    pub upsert_incidents: Vec<DurableIncidentRecord>,
    pub remove_incident_ids: Vec<String>,
    pub upsert_watermarks: Vec<(String, IncidentWatermark)>,
    pub remove_watermark_ids: Vec<String>,
    pub upsert_quarantined_incidents: Vec<(String, i64)>,
    pub remove_quarantined_incident_ids: Vec<String>,
    pub upsert_resources: Vec<(ResourceKey, DurableResourceRecord)>,
    pub remove_resources: Vec<ResourceKey>,
    pub upsert_resource_watermarks: Vec<(ResourceKey, ResourceWatermark)>,
    pub remove_resource_watermarks: Vec<ResourceKey>,
    pub protocol_errors: u64,
    pub critical_rejections: u64,
}

impl ReceiverChanges {
    /// Computes the exact minimal [`ReceiverChanges`] transitioning `before`
    /// into `after`. Returns `None` when both durable states are identical.
    pub fn diff(before: &ReceiverState, after: &ReceiverState) -> Option<Self> {
        let mut out = Self {
            protocol_errors: after.protocol_errors,
            critical_rejections: after.critical_rejections,
            ..Default::default()
        };
        let mut changed = before.protocol_errors != after.protocol_errors
            || before.critical_rejections != after.critical_rejections;

        if before.feed_meta != after.feed_meta {
            out.feed_meta = Some(after.feed_meta.clone());
            changed = true;
        }
        if before.quarantined_feed != after.quarantined_feed {
            out.quarantined_feed = Some(after.quarantined_feed.clone());
            changed = true;
        }
        for gen_id in &after.retired_generations {
            if !before.retired_generations.contains(gen_id) {
                out.add_retired_generations.insert(gen_id.clone());
                changed = true;
            }
        }
        for id in before.incidents.keys() {
            if !after.incidents.contains_key(id) {
                out.remove_incident_ids.push(id.clone());
                changed = true;
            }
        }
        for (id, rec) in &after.incidents {
            if before.incidents.get(id) != Some(rec) {
                out.upsert_incidents.push(rec.clone());
                changed = true;
            }
        }
        for id in before.watermarks.keys() {
            if !after.watermarks.contains_key(id) {
                out.remove_watermark_ids.push(id.clone());
                changed = true;
            }
        }
        for (id, wm) in &after.watermarks {
            if before.watermarks.get(id) != Some(wm) {
                out.upsert_watermarks.push((id.clone(), wm.clone()));
                changed = true;
            }
        }
        for id in before.quarantined_incidents.keys() {
            if !after.quarantined_incidents.contains_key(id) {
                out.remove_quarantined_incident_ids.push(id.clone());
                changed = true;
            }
        }
        for (id, rev) in &after.quarantined_incidents {
            if before.quarantined_incidents.get(id) != Some(rev) {
                out.upsert_quarantined_incidents.push((id.clone(), *rev));
                changed = true;
            }
        }
        for rkey in before.resources.keys() {
            if !after.resources.contains_key(rkey) {
                out.remove_resources.push(rkey.clone());
                changed = true;
            }
        }
        for (rkey, rec) in &after.resources {
            if before.resources.get(rkey) != Some(rec) {
                out.upsert_resources.push((rkey.clone(), rec.clone()));
                changed = true;
            }
        }
        for rkey in before.resource_watermarks.keys() {
            if !after.resource_watermarks.contains_key(rkey) {
                out.remove_resource_watermarks.push(rkey.clone());
                changed = true;
            }
        }
        for (rkey, wm) in &after.resource_watermarks {
            if before.resource_watermarks.get(rkey) != Some(wm) {
                out.upsert_resource_watermarks
                    .push((rkey.clone(), wm.clone()));
                changed = true;
            }
        }

        if changed { Some(out) } else { None }
    }
}

/// Synchronous, object-safe receiver persistence backend.
pub trait ReceiverBackend: Send + Sync {
    fn load(&self, key: &FeedKey) -> StoreResult<Loaded<ReceiverState>>;

    fn commit(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        changes: &ReceiverChanges,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt>;
}

// ============================================================================
// Publisher durable domain records & traits
// ============================================================================

/// Namespace for durable publisher-scoped identity reservation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IdentityScope {
    /// Canonical `SIX` incident identity scoped by `(publisher, source_id)`.
    SixIncident,
    /// Issued EIDO Incident Tracking URN scoped by `(issuer, publisher, six_incident_id)`.
    EidoIncident { issuer: String },
}

/// Request to transactionally resolve or allocate one canonical identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRequest {
    pub publisher: String,
    pub scope: IdentityScope,
    pub source_id: String,
    /// Optional explicit identifier to reserve when creating a new entry.
    /// Conflicting with an already-reserved different identifier returns
    /// [`BackendError::IdentityConflict`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_id: Option<String>,
}

/// Result of a durable identity reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedIdentity {
    pub publisher: String,
    pub scope: IdentityScope,
    pub source_id: String,
    pub canonical_id: String,
    pub newly_allocated: bool,
}

/// Durable publisher record for one `source_id` on one recipient feed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishedIncidentRecord {
    pub source_id: String,
    pub six_id: String,
    pub source_revision: i64,
    pub source_sha256: String,
    pub ever_worked: bool,
    pub recipient_revision: i64,
    pub recipient_detail_revision: i64,
    pub last_visible_sha256: Option<String>,
    pub last_detail_sha256: Option<String>,
    /// Stored ONLY for `mode: "observations"` bounded inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_snapshot: Option<Incident>,
    /// Optional detail snapshot stored alongside `observation_snapshot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_detail_snapshot: Option<IncidentDetail>,
    /// True once emitted on a partial observation feed and not yet purged.
    #[serde(default)]
    pub disclosed_unpurged: bool,
    /// Eligibility metadata retained for every unpurged observation disclosure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosed_local_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosed_disciplines: Option<Vec<Discipline>>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_observed_at: Option<OffsetDateTime>,
}

/// Exact policy-projected detail document committed inside a [`PublishedBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedDetail {
    pub incident_id: String,
    pub incident_revision: i64,
    pub detail_revision: i64,
    pub raw_bytes: Vec<u8>,
}

/// Read-only authorized publication bundle for one recipient feed.
///
/// Direct HTTP servers and managed `push` consume ONLY this already-projected
/// bundle, never canonical publisher observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedBundle {
    pub publisher: String,
    pub agency: String,
    pub feed: String,
    pub kind: FeedKind,
    pub generation: String,
    pub sequence: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub published_at: OffsetDateTime,
    pub feed_bytes: Vec<u8>,
    pub identity_etag: String,
    pub details: BTreeMap<String, PublishedDetail>,
}

/// Recoverable export intent committed atomically alongside publisher state so
/// an interruption between durable commit and external file writes completes
/// with the exact same bytes, revision, and sequence on restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPublication {
    pub bundle: PublishedBundle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details_dir: Option<PathBuf>,
}

/// Complete durable publisher state for one `(publisher, feed)` scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublisherState {
    pub publisher: String,
    pub agency: String,
    pub feed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SourceMode>,
    pub generation: String,
    pub next_sequence: u64,
    pub retired_generations: BTreeSet<String>,
    pub last_batch_revision: Option<u64>,
    pub last_batch_sha256: Option<String>,
    pub records: BTreeMap<String, PublishedIncidentRecord>,
    pub observation_agencies: BTreeMap<String, AgencyEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<PublishedBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_publication: Option<PendingPublication>,
}

impl PublisherState {
    /// Deterministically applies a [`PublisherChanges`] update in-place.
    pub fn apply_changes(&mut self, changes: &PublisherChanges) {
        self.agency = changes.agency.clone();
        self.mode = changes.mode;
        self.generation = changes.generation.clone();
        self.next_sequence = changes.next_sequence;
        self.retired_generations = changes.retired_generations.clone();
        self.last_batch_revision = changes.last_batch_revision;
        self.last_batch_sha256 = changes.last_batch_sha256.clone();
        for sid in &changes.remove_record_source_ids {
            self.records.remove(sid);
        }
        for rec in &changes.upsert_records {
            self.records.insert(rec.source_id.clone(), rec.clone());
        }
        self.observation_agencies = changes.observation_agencies.clone();
        if let Some(bundle) = &changes.published {
            self.published = bundle.clone();
        }
        if let Some(pending) = &changes.pending_publication {
            self.pending_publication = pending.clone();
        }
    }
}

/// Typed durable mutation committed atomically to a [`PublisherBackend`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublisherChanges {
    pub agency: String,
    pub mode: Option<SourceMode>,
    pub generation: String,
    pub next_sequence: u64,
    pub retired_generations: BTreeSet<String>,
    pub last_batch_revision: Option<u64>,
    pub last_batch_sha256: Option<String>,
    pub upsert_records: Vec<PublishedIncidentRecord>,
    pub remove_record_source_ids: Vec<String>,
    pub observation_agencies: BTreeMap<String, AgencyEntry>,
    /// `None` leaves the last published bundle untouched; `Some(v)` sets/clears it.
    pub published: Option<Option<PublishedBundle>>,
    /// `None` leaves pending publication untouched; `Some(v)` sets/clears it.
    pub pending_publication: Option<Option<PendingPublication>>,
}

impl PublisherChanges {
    /// Builds a [`PublisherChanges`] transitioning `before` (if initialized) to `after`.
    pub fn from_states(before: Option<&PublisherState>, after: &PublisherState) -> Self {
        let mut upsert_records = Vec::new();
        let mut remove_record_source_ids = Vec::new();

        if let Some(prev) = before {
            for sid in prev.records.keys() {
                if !after.records.contains_key(sid) {
                    remove_record_source_ids.push(sid.clone());
                }
            }
            for (sid, rec) in &after.records {
                if prev.records.get(sid) != Some(rec) {
                    upsert_records.push(rec.clone());
                }
            }
        } else {
            upsert_records.extend(after.records.values().cloned());
        }

        let published = match before {
            Some(prev) if prev.published == after.published => None,
            _ => Some(after.published.clone()),
        };
        let pending_publication = match before {
            Some(prev) if prev.pending_publication == after.pending_publication => None,
            _ => Some(after.pending_publication.clone()),
        };

        Self {
            agency: after.agency.clone(),
            mode: after.mode,
            generation: after.generation.clone(),
            next_sequence: after.next_sequence,
            retired_generations: after.retired_generations.clone(),
            last_batch_revision: after.last_batch_revision,
            last_batch_sha256: after.last_batch_sha256.clone(),
            upsert_records,
            remove_record_source_ids,
            observation_agencies: after.observation_agencies.clone(),
            published,
            pending_publication,
        }
    }
}

/// Synchronous, object-safe publisher persistence backend.
pub trait PublisherBackend: Send + Sync {
    fn resolve_ids(
        &self,
        requests: &[IdentityRequest],
        audit: CommitAudit<'_>,
    ) -> StoreResult<Vec<ResolvedIdentity>>;

    fn load(&self, key: &FeedKey) -> StoreResult<Loaded<PublisherState>>;

    fn commit(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        changes: &PublisherChanges,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt>;

    fn published(&self, key: &FeedKey) -> StoreResult<Option<PublishedBundle>>;

    /// Acquires an optional per-feed cross-process exclusive lock serializing
    /// publication commits, external file exports, pending-export recovery,
    /// retention sweeps, and administrative purges across separate OS processes.
    fn acquire_feed_export_lock(
        &self,
        _key: &FeedKey,
    ) -> StoreResult<Option<Box<dyn Send + Sync>>> {
        Ok(None)
    }
}

/// Narrow read-only handle exposing ONLY authorized [`PublishedBundle`] access
/// to Direct HTTP servers without exposing canonical publisher observations.
pub trait PublishedBundleReader: Send + Sync {
    fn published(&self, key: &FeedKey) -> StoreResult<Option<PublishedBundle>>;
}

/// Thin capability wrapper narrowing any `Arc<dyn PublisherBackend>` to
/// read-only [`PublishedBundleReader`] access.
#[derive(Clone)]
pub struct ReadOnlyPublishedHandle {
    inner: Arc<dyn PublisherBackend>,
}

impl ReadOnlyPublishedHandle {
    pub fn new(inner: Arc<dyn PublisherBackend>) -> Self {
        Self { inner }
    }
}

impl PublishedBundleReader for ReadOnlyPublishedHandle {
    fn published(&self, key: &FeedKey) -> StoreResult<Option<PublishedBundle>> {
        self.inner.published(key)
    }
}

/// Narrow read-only identity ledger lookup contract (NEVER allocates or mutates
/// durable identities — safe for read-only Direct HTTP `/eido` resolution).
pub trait IdentityReader: Send + Sync {
    fn lookup_id(
        &self,
        publisher: &str,
        scope: &IdentityScope,
        source_id: &str,
    ) -> StoreResult<Option<String>>;
}

/// Thin capability wrapper exposing ONLY read-only [`IdentityReader`] lookups.
#[derive(Clone)]
pub struct ReadOnlyIdentityHandle {
    inner: Arc<dyn IdentityReader>,
}

impl ReadOnlyIdentityHandle {
    pub fn new(inner: Arc<dyn IdentityReader>) -> Self {
        Self { inner }
    }
}

impl IdentityReader for ReadOnlyIdentityHandle {
    fn lookup_id(
        &self,
        publisher: &str,
        scope: &IdentityScope,
        source_id: &str,
    ) -> StoreResult<Option<String>> {
        self.inner.lookup_id(publisher, scope, source_id)
    }
}

// ============================================================================
// Exchange durable domain records & trait
// ============================================================================

/// Live payload vs. metadata-only fenced tombstone after retention expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExchangeHeadState {
    Live {
        /// Exact accepted UTF-8 JSON bytes preserved verbatim (RFC 9110 §9.3.4).
        raw_body: String,
        identity_etag: String,
    },
    Tombstone {
        #[serde(with = "time::serde::rfc3339")]
        expired_at: OffsetDateTime,
        last_identity_etag: String,
    },
}

/// Durable Exchange head record combining exact bytes (or tombstone) with all
/// generation/sequence/ETag fencing metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeHead {
    pub publisher: String,
    pub agency: String,
    pub feed: String,
    pub kind: FeedKind,
    pub generation: String,
    pub sequence: u64,
    pub retired_generations: BTreeSet<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    pub body: ExchangeHeadState,
}

impl ExchangeHead {
    pub fn is_tombstone(&self) -> bool {
        matches!(self.body, ExchangeHeadState::Tombstone { .. })
    }

    pub fn live_bytes_and_etag(&self) -> Option<(&[u8], &str)> {
        match &self.body {
            ExchangeHeadState::Live {
                raw_body,
                identity_etag,
            } => Some((raw_body.as_bytes(), identity_etag.as_str())),
            ExchangeHeadState::Tombstone { .. } => None,
        }
    }
}

/// Synchronous, object-safe Exchange persistence backend.
pub trait ExchangeBackend: Send + Sync {
    fn load_head(&self, key: &FeedKey) -> StoreResult<Loaded<ExchangeHead>>;

    fn compare_and_swap(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        next: &ExchangeHead,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt>;
}
