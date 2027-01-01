//! Production `SIX` v0.1 reconciliation engine, durable checkpointing,
//! independent three-clock freshness tracking, dynamic safety evaluation,
//! and three-bucket operational views.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use crate::audit::{
    AuditError, AuditEvent, AuditFamily, AuditManager, AuditOperation, AuditOutcome, CommitAudit,
};
use crate::model::{
    ClosureCapability, Coverage, Discipline, DisclosureLevel, FleetResource, Incident,
    IncidentDetail, IncidentFeed, QueueState, ResourceFeed, SceneStatus, SourceMode, TimelineKind,
    parse_incident_detail, parse_incident_feed, parse_resource_feed,
};
use crate::retention::{PurgeReport, PurgeRole, RetentionPolicy, SweepReport};
use crate::storage::{
    BackendError, CommitVersion, DurableFeedMeta, DurableIncidentRecord, DurableResourceRecord,
    IncidentWatermark, QuarantinedFeed, ReceiverBackend, ReceiverChanges, ReceiverState,
    ResourceWatermark, StorageError, StoreResult, atomic_write_json_bounded, read_optional_json,
    scrub_incident_for_durable_storage,
};

/// Current on-disk receiver checkpoint format version.
pub const RECEIVER_CHECKPOINT_VERSION: u32 = 1;
/// Hard ceiling on checkpoint file size written to and read from disk (64 MiB).
pub const MAX_CHECKPOINT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum retained dispatch-only observation incident payloads per feed
/// (ordering watermarks remain durable after payload eviction).
pub const MAX_OBSERVATION_INCIDENTS_PER_FEED: usize = 512;

/// Configurable operational thresholds for [`ReceiverEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiverConfig {
    /// Default polling interval in seconds for `pull --watch` and discovery limits (default: 5s).
    #[serde(default = "default_poll_seconds")]
    pub poll_seconds: u64,
    /// Seconds without fresh transport OR upstream verification before stale (default: 30s).
    #[serde(default = "default_stale_seconds")]
    pub stale_seconds: i64,
    /// Maximum tolerated forward clock skew on `source.verifiedAt` / transport clocks (default: 5s).
    #[serde(default = "default_max_future_skew_seconds")]
    pub max_future_skew_seconds: i64,
    /// Seconds before a dispatch-only observation (`closures: unavailable`) is flagged aged (default: 3600s / 60m).
    #[serde(default = "default_observation_age_seconds")]
    pub observation_age_seconds: i64,
    /// Seconds an explicitly closed/cancelled incident remains in `recently_closed` (default: 1800s / 30m).
    #[serde(default = "default_closed_retention_seconds")]
    pub closed_retention_seconds: i64,
}

const fn default_poll_seconds() -> u64 {
    5
}
const fn default_stale_seconds() -> i64 {
    30
}
const fn default_max_future_skew_seconds() -> i64 {
    5
}
const fn default_observation_age_seconds() -> i64 {
    3600
}
const fn default_closed_retention_seconds() -> i64 {
    1800
}

impl Default for ReceiverConfig {
    fn default() -> Self {
        Self {
            poll_seconds: default_poll_seconds(),
            stale_seconds: default_stale_seconds(),
            max_future_skew_seconds: default_max_future_skew_seconds(),
            observation_age_seconds: default_observation_age_seconds(),
            closed_retention_seconds: default_closed_retention_seconds(),
        }
    }
}

/// Feed scope key `(publisher, feed)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FeedKey {
    pub publisher: String,
    pub feed: String,
}

impl FeedKey {
    pub fn new(publisher: impl Into<String>, feed: impl Into<String>) -> Self {
        Self {
            publisher: publisher.into(),
            feed: feed.into(),
        }
    }
}

/// Recipient-partitioned incident key `(publisher, feed, id)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IncidentKey {
    pub publisher: String,
    pub feed: String,
    pub id: String,
}

impl IncidentKey {
    pub fn new(
        publisher: impl Into<String>,
        feed: impl Into<String>,
        id: impl Into<String>,
    ) -> Self {
        Self {
            publisher: publisher.into(),
            feed: feed.into(),
            id: id.into(),
        }
    }

    pub fn feed_key(&self) -> FeedKey {
        FeedKey {
            publisher: self.publisher.clone(),
            feed: self.feed.clone(),
        }
    }
}

/// Fleet resource identity `(agency, id)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceKey {
    pub agency: String,
    pub id: String,
}

impl ResourceKey {
    pub fn new(agency: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            agency: agency.into(),
            id: id.into(),
        }
    }
}

/// Outcome returned by [`ReceiverEngine`] ingestion methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", content = "detail", rename_all = "snake_case")]
pub enum ApplyOutcome {
    Applied,
    Duplicate,
    Stale,
    Quarantined,
    Rejected(String),
    ProtocolError(String),
}

/// Dynamic evaluation of scene safety reports at a specific evaluation timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyEvaluation {
    pub effective_status: SceneStatus,
    pub conflict: bool,
    pub active_report_count: usize,
}

impl SafetyEvaluation {
    pub const fn unknown() -> Self {
        Self {
            effective_status: SceneStatus::Unknown,
            conflict: false,
            active_report_count: 0,
        }
    }
}

/// Freshness status computed from the two independent feed clocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedFreshness {
    pub transport_fresh: bool,
    pub source_fresh: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub transport_verified_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub source_verified_at: Option<OffsetDateTime>,
}

/// One incident projected into the receiver's operational view.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentView {
    pub key: IncidentKey,
    pub incident: Incident,
    pub source_mode: SourceMode,
    pub source_closures: ClosureCapability,
    pub is_quarantined: bool,
    pub aged_observation: bool,
    pub matches_home_agency: bool,
    pub matches_home_units: bool,
    pub freshness: FeedFreshness,
    pub safety: SafetyEvaluation,
    pub visible_timeline_count: usize,
}

/// Three-bucket operational view separating Holding, Active, and Recently Closed calls.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiverView {
    pub holding: Vec<IncidentView>,
    pub active: Vec<IncidentView>,
    pub recently_closed: Vec<IncidentView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FeedMeta {
    generation: String,
    sequence: u64,
    payload_sha256: String,
    #[serde(with = "time::serde::rfc3339::option")]
    source_verified_at: Option<OffsetDateTime>,
    /// Intentionally skipped on checkpoint persistence so restarts start
    /// transport-stale until a fresh `200`/`304` arrives.
    #[serde(skip)]
    transport_verified_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredIncident {
    raw_revision: i64,
    raw_wire_sha256: String,
    incident: Incident,
    source_mode: SourceMode,
    source_closures: ClosureCapability,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ResourceMeta {
    feed_key: FeedKey,
    raw_revision: i64,
    raw_wire_sha256: String,
}

#[derive(Debug, Clone)]
struct StoredDetail {
    incident_revision: i64,
    detail_revision: i64,
    detail: IncidentDetail,
    notes_suppressed: bool,
    #[allow(dead_code)]
    unit_history_suppressed: bool,
    safety_suppressed: bool,
}

impl StoredDetail {
    fn visible_timeline_count(&self) -> usize {
        self.detail.timeline.len()
    }
}

/// Persistent checkpoint schema (`version = 1`). Narrative detail caches and
/// transport freshness timestamps are intentionally excluded from checkpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReceiverCheckpoint {
    version: u32,
    feeds: Vec<(FeedKey, FeedMeta)>,
    #[serde(default)]
    quarantined_feeds: Vec<(FeedKey, QuarantinedFeed)>,
    retired_generations: Vec<(FeedKey, BTreeSet<String>)>,
    incidents: Vec<(IncidentKey, StoredIncident)>,
    watermarks: Vec<(IncidentKey, IncidentWatermark)>,
    quarantined: Vec<(IncidentKey, i64)>,
    resources: Vec<(ResourceKey, FleetResource)>,
    #[serde(default)]
    resource_meta: Vec<(ResourceKey, ResourceMeta)>,
    #[serde(default)]
    resource_watermarks: Vec<(ResourceKey, ResourceWatermark)>,
    protocol_errors: u64,
    critical_rejections: u64,
}

/// Production `SIX` v0.1 reconciliation state machine.
#[derive(Debug, Clone)]
pub struct ReceiverEngine {
    config: ReceiverConfig,
    feeds: BTreeMap<FeedKey, FeedMeta>,
    quarantined_feeds: BTreeMap<FeedKey, QuarantinedFeed>,
    retired_generations: BTreeMap<FeedKey, BTreeSet<String>>,
    incidents: BTreeMap<IncidentKey, StoredIncident>,
    watermarks: BTreeMap<IncidentKey, IncidentWatermark>,
    quarantined: BTreeMap<IncidentKey, i64>,
    /// In-memory authorized detail cache (scrubbed on suppression; never persisted).
    details: BTreeMap<IncidentKey, StoredDetail>,
    resources: BTreeMap<ResourceKey, FleetResource>,
    resource_meta: BTreeMap<ResourceKey, ResourceMeta>,
    resource_watermarks: BTreeMap<ResourceKey, ResourceWatermark>,
    protocol_errors: u64,
    critical_rejections: u64,
}

impl Default for ReceiverEngine {
    fn default() -> Self {
        Self::new(ReceiverConfig::default())
    }
}

impl ReceiverEngine {
    pub fn new(config: ReceiverConfig) -> Self {
        Self {
            config,
            feeds: BTreeMap::new(),
            quarantined_feeds: BTreeMap::new(),
            retired_generations: BTreeMap::new(),
            incidents: BTreeMap::new(),
            watermarks: BTreeMap::new(),
            quarantined: BTreeMap::new(),
            details: BTreeMap::new(),
            resources: BTreeMap::new(),
            resource_meta: BTreeMap::new(),
            resource_watermarks: BTreeMap::new(),
            protocol_errors: 0,
            critical_rejections: 0,
        }
    }

    pub fn config(&self) -> &ReceiverConfig {
        &self.config
    }

    pub fn protocol_errors(&self) -> u64 {
        self.protocol_errors
    }

    pub fn critical_rejections(&self) -> u64 {
        self.critical_rejections
    }

    pub fn incident(&self, key: &IncidentKey) -> Option<&Incident> {
        self.incidents.get(key).map(|s| &s.incident)
    }

    pub fn incident_keys(&self) -> impl Iterator<Item = &IncidentKey> {
        self.incidents.keys()
    }

    pub fn feed_keys(&self) -> impl Iterator<Item = &FeedKey> {
        self.feeds.keys()
    }

    pub fn is_quarantined(&self, key: &IncidentKey) -> bool {
        self.quarantined.contains_key(key) || self.quarantined_feeds.contains_key(&key.feed_key())
    }

    pub fn is_feed_quarantined(&self, key: &FeedKey) -> bool {
        self.quarantined_feeds.contains_key(key)
    }

    pub fn quarantined_keys(&self) -> impl Iterator<Item = &IncidentKey> {
        self.quarantined.keys()
    }

    pub fn resources(&self) -> &BTreeMap<ResourceKey, FleetResource> {
        &self.resources
    }

    pub fn detail(&self, key: &IncidentKey) -> Option<&IncidentDetail> {
        self.details.get(key).map(|d| &d.detail)
    }

    /// Returns `(notes_suppressed, visible_timeline_count)` for an incident's detail cache.
    pub fn detail_visibility(&self, key: &IncidentKey) -> (bool, usize) {
        self.details
            .get(key)
            .map(|c| (c.notes_suppressed, c.visible_timeline_count()))
            .unwrap_or((true, 0))
    }

    /// Loads durable receiver state from `path` (or initializes empty state if
    /// `path` does not exist). Corrupt or incompatible files return `Err`.
    /// Restarts always begin with `transport_verified_at = None` (stale until a
    /// fresh fetch succeeds) and an empty narrative detail cache.
    pub fn load_checkpoint(path: &Path, config: ReceiverConfig) -> Result<Self, StorageError> {
        let Some(cp): Option<ReceiverCheckpoint> = read_optional_json(path, MAX_CHECKPOINT_BYTES)?
        else {
            return Ok(Self::new(config));
        };
        if cp.version != RECEIVER_CHECKPOINT_VERSION {
            return Err(StorageError::UnsupportedVersion {
                path: path.to_path_buf(),
                found: cp.version,
                expected: RECEIVER_CHECKPOINT_VERSION,
            });
        }
        let mut engine = Self::new(config);
        engine.feeds = cp
            .feeds
            .into_iter()
            .map(|(k, mut meta)| {
                meta.transport_verified_at = None;
                (k, meta)
            })
            .collect();
        engine.quarantined_feeds = cp.quarantined_feeds.into_iter().collect();
        engine.retired_generations = cp.retired_generations.into_iter().collect();
        engine.incidents = cp.incidents.into_iter().collect();
        engine.watermarks = cp.watermarks.into_iter().collect();
        engine.quarantined = cp.quarantined.into_iter().collect();
        engine.resources = cp.resources.into_iter().collect();
        engine.resource_meta = cp.resource_meta.into_iter().collect();
        engine.resource_watermarks = cp.resource_watermarks.into_iter().collect();
        engine.protocol_errors = cp.protocol_errors;
        engine.critical_rejections = cp.critical_rejections;
        Ok(engine)
    }

    /// Exports backend-independent, durably scrubbed state for `feed_key`.
    ///
    /// Every [`ReceiverBackend`] receives identical scrubbed records: zero
    /// narrative remarks or narrative fields on surviving timeline events,
    /// zero detail/safety caches, zero unapproved opaque extensions, and zero
    /// transport freshness timestamps.
    pub fn export_durable_state(&self, feed_key: &FeedKey) -> ReceiverState {
        let feed_meta = self.feeds.get(feed_key).map(|m| DurableFeedMeta {
            generation: m.generation.clone(),
            sequence: m.sequence,
            payload_sha256: m.payload_sha256.clone(),
            source_verified_at: m.source_verified_at,
        });
        let quarantined_feed = self.quarantined_feeds.get(feed_key).cloned();
        let retired_generations = self
            .retired_generations
            .get(feed_key)
            .cloned()
            .unwrap_or_default();

        let incidents = self
            .incidents
            .iter()
            .filter(|(k, _)| k.publisher == feed_key.publisher && k.feed == feed_key.feed)
            .map(|(k, s)| {
                (
                    k.id.clone(),
                    DurableIncidentRecord::from_scrubbed(
                        s.raw_revision,
                        s.raw_wire_sha256.clone(),
                        s.incident.clone(),
                        s.source_mode,
                        s.source_closures,
                    ),
                )
            })
            .collect();

        let watermarks = self
            .watermarks
            .iter()
            .filter(|(k, _)| k.publisher == feed_key.publisher && k.feed == feed_key.feed)
            .map(|(k, w)| (k.id.clone(), w.clone()))
            .collect();

        let quarantined_incidents = self
            .quarantined
            .iter()
            .filter(|(k, _)| k.publisher == feed_key.publisher && k.feed == feed_key.feed)
            .map(|(k, &rev)| (k.id.clone(), rev))
            .collect();

        let mut resources = BTreeMap::new();
        let mut feed_resource_keys = BTreeSet::new();
        for (rkey, meta) in &self.resource_meta {
            if &meta.feed_key == feed_key
                && let Some(res) = self.resources.get(rkey)
            {
                feed_resource_keys.insert(rkey.clone());
                resources.insert(
                    rkey.clone(),
                    DurableResourceRecord {
                        resource: res.clone(),
                        raw_revision: meta.raw_revision,
                        raw_wire_sha256: meta.raw_wire_sha256.clone(),
                    },
                );
            }
        }
        // Include watermarks for resources owned by this feed (including withdrawn
        // resources whose resource_meta was removed during complete-inventory reconciliation).
        let resource_watermarks = self
            .resource_watermarks
            .iter()
            .filter(|(rkey, _)| {
                feed_resource_keys.contains(*rkey)
                    || !self
                        .resource_meta
                        .get(*rkey)
                        .is_some_and(|m| m.feed_key != *feed_key)
            })
            .map(|(rkey, wm)| (rkey.clone(), wm.clone()))
            .collect();

        ReceiverState {
            feed_meta,
            quarantined_feed,
            retired_generations,
            incidents,
            watermarks,
            quarantined_incidents,
            resources,
            resource_watermarks,
            protocol_errors: self.protocol_errors,
            critical_rejections: self.critical_rejections,
        }
    }

    /// Replaces the engine's state for `feed_key` from a durable [`ReceiverState`].
    /// Always starts with `transport_verified_at = None` and an empty detail cache
    /// for `feed_key`.
    pub fn load_durable_state(&mut self, feed_key: &FeedKey, state: ReceiverState) {
        self.feeds.remove(feed_key);
        if let Some(meta) = state.feed_meta {
            self.feeds.insert(
                feed_key.clone(),
                FeedMeta {
                    generation: meta.generation,
                    sequence: meta.sequence,
                    payload_sha256: meta.payload_sha256,
                    source_verified_at: meta.source_verified_at,
                    transport_verified_at: None,
                },
            );
        }
        self.quarantined_feeds.remove(feed_key);
        if let Some(qf) = state.quarantined_feed {
            self.quarantined_feeds.insert(feed_key.clone(), qf);
        }
        if state.retired_generations.is_empty() {
            self.retired_generations.remove(feed_key);
        } else {
            self.retired_generations
                .insert(feed_key.clone(), state.retired_generations);
        }

        self.incidents
            .retain(|k, _| !(k.publisher == feed_key.publisher && k.feed == feed_key.feed));
        self.details
            .retain(|k, _| !(k.publisher == feed_key.publisher && k.feed == feed_key.feed));
        for (id, mut rec) in state.incidents {
            scrub_incident_for_durable_storage(&mut rec.incident);
            let ikey = IncidentKey::new(&feed_key.publisher, &feed_key.feed, id);
            self.incidents.insert(
                ikey,
                StoredIncident {
                    raw_revision: rec.raw_revision,
                    raw_wire_sha256: rec.raw_wire_sha256,
                    incident: rec.incident,
                    source_mode: rec.source_mode,
                    source_closures: rec.source_closures,
                },
            );
        }

        self.watermarks
            .retain(|k, _| !(k.publisher == feed_key.publisher && k.feed == feed_key.feed));
        for (id, wm) in state.watermarks {
            let ikey = IncidentKey::new(&feed_key.publisher, &feed_key.feed, id);
            self.watermarks.insert(ikey, wm);
        }

        self.quarantined
            .retain(|k, _| !(k.publisher == feed_key.publisher && k.feed == feed_key.feed));
        for (id, rev) in state.quarantined_incidents {
            let ikey = IncidentKey::new(&feed_key.publisher, &feed_key.feed, id);
            self.quarantined.insert(ikey, rev);
        }

        let old_res_keys: Vec<ResourceKey> = self
            .resource_meta
            .iter()
            .filter(|(_, m)| &m.feed_key == feed_key)
            .map(|(k, _)| k.clone())
            .collect();
        for rk in old_res_keys {
            self.resources.remove(&rk);
            self.resource_meta.remove(&rk);
        }
        for (rk, rec) in state.resources {
            self.resources.insert(rk.clone(), rec.resource);
            self.resource_meta.insert(
                rk,
                ResourceMeta {
                    feed_key: feed_key.clone(),
                    raw_revision: rec.raw_revision,
                    raw_wire_sha256: rec.raw_wire_sha256,
                },
            );
        }
        for (rk, wm) in state.resource_watermarks {
            self.resource_watermarks.insert(rk, wm);
        }

        self.protocol_errors = state.protocol_errors;
        self.critical_rejections = state.critical_rejections;
    }

    /// Runs a deterministic retention sweep at `now` under `policy`, pruning
    /// expired closed/cancelled incidents and optionally purging aged
    /// dispatch-only observations even when no new feeds have arrived (e.g.
    /// `304`-only feeds or periodic timer sweeps).
    pub fn sweep(
        &mut self,
        now: OffsetDateTime,
        policy: &RetentionPolicy,
        dry_run: bool,
    ) -> SweepReport {
        let mut report = SweepReport::empty(now, dry_run);
        let closed_retention = Duration::seconds(policy.closed_retention_seconds);
        let obs_threshold = Duration::seconds(policy.observation_age_seconds);

        let expired_closed: Vec<IncidentKey> = self
            .incidents
            .iter()
            .filter(|(k, stored)| {
                stored.incident.status.queue.is_terminal()
                    && self
                        .watermarks
                        .get(*k)
                        .and_then(|w| w.first_terminal_at)
                        .is_some_and(|t| (now - t) >= closed_retention)
            })
            .map(|(k, _)| k.clone())
            .collect();

        let aged_obs: Vec<IncidentKey> = self
            .incidents
            .iter()
            .filter(|(k, stored)| {
                !expired_closed.contains(*k)
                    && stored.source_mode == SourceMode::Observations
                    && stored.source_closures == ClosureCapability::Unavailable
                    && stored
                        .incident
                        .updated_at
                        .is_some_and(|u| (now - u) >= obs_threshold)
            })
            .map(|(k, _)| k.clone())
            .collect();

        report.closed_incidents_pruned = expired_closed.len();
        report.aged_observations_flagged = aged_obs.len();
        if policy.purge_aged_observations {
            report.aged_observations_purged = aged_obs.len();
        }

        let mut to_remove = expired_closed;
        if policy.purge_aged_observations {
            to_remove.extend(aged_obs);
        }

        let mut details_cleared = 0usize;
        for key in &to_remove {
            if self.details.contains_key(key) {
                details_cleared += 1;
            }
        }
        report.details_cleared = details_cleared;

        if !dry_run {
            for key in to_remove {
                self.incidents.remove(&key);
                self.details.remove(&key);
                if let Some(wm) = self.watermarks.get_mut(&key) {
                    wm.purged_revision = Some(wm.max_revision);
                }
            }
        }

        report
    }

    /// Administratively purges visible incident payloads on `feed_key` (either
    /// one `incident_id` or all matching incidents) while preserving ordering
    /// watermarks and setting `purged_revision = Some(max_revision)` so stale
    /// or equal-revision replays cannot resurrect purged content.
    pub fn purge_feed(
        &mut self,
        feed_key: &FeedKey,
        incident_id: Option<&str>,
        include_aged_observations: bool,
        now: OffsetDateTime,
        dry_run: bool,
    ) -> usize {
        let obs_threshold = Duration::seconds(self.config.observation_age_seconds);
        let targets: Vec<IncidentKey> = self
            .incidents
            .iter()
            .filter(|(k, stored)| {
                if k.publisher != feed_key.publisher || k.feed != feed_key.feed {
                    return false;
                }
                if let Some(target_id) = incident_id {
                    return k.id == target_id;
                }
                if include_aged_observations {
                    true
                } else {
                    !(stored.source_mode == SourceMode::Observations
                        && stored.source_closures == ClosureCapability::Unavailable
                        && stored
                            .incident
                            .updated_at
                            .is_some_and(|u| (now - u) >= obs_threshold))
                }
            })
            .map(|(k, _)| k.clone())
            .collect();

        let count = targets.len();
        if !dry_run {
            for key in targets {
                self.incidents.remove(&key);
                self.details.remove(&key);
                if let Some(wm) = self.watermarks.get_mut(&key) {
                    wm.purged_revision = Some(wm.max_revision);
                }
            }
        }
        count
    }

    /// Atomically persists durable receiver state with `0o600` permissions,
    /// using the backend-independent durable projection scrubber, excluding
    /// detail caches and transport freshness clocks, and enforcing
    /// [`MAX_CHECKPOINT_BYTES`] BEFORE touching disk.
    pub fn save_checkpoint(&self, path: &Path) -> Result<(), StorageError> {
        self.save_checkpoint_with_limit(path, MAX_CHECKPOINT_BYTES)
    }

    /// Like [`Self::save_checkpoint`], enforcing an explicit serialized byte ceiling
    /// before replacing `path`.
    pub fn save_checkpoint_with_limit(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<(), StorageError> {
        let scrubbed_incidents: Vec<(IncidentKey, StoredIncident)> = self
            .incidents
            .iter()
            .map(|(k, stored)| {
                let mut cloned = stored.clone();
                scrub_incident_for_durable_storage(&mut cloned.incident);
                (k.clone(), cloned)
            })
            .collect();

        let cp = ReceiverCheckpoint {
            version: RECEIVER_CHECKPOINT_VERSION,
            feeds: self
                .feeds
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            quarantined_feeds: self
                .quarantined_feeds
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            retired_generations: self
                .retired_generations
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            incidents: scrubbed_incidents,
            watermarks: self
                .watermarks
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            quarantined: self
                .quarantined
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect(),
            resources: self
                .resources
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            resource_meta: self
                .resource_meta
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            resource_watermarks: self
                .resource_watermarks
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            protocol_errors: self.protocol_errors,
            critical_rejections: self.critical_rejections,
        };
        atomic_write_json_bounded(path, &cp, max_bytes, true)
    }

    /// Records a successful HTTP `304 Not Modified` for `(publisher, feed)`.
    /// Advances **transport freshness only**; never advances `source.verifiedAt`.
    pub fn record_not_modified(&mut self, key: &FeedKey, now: OffsetDateTime) -> ApplyOutcome {
        if self.quarantined_feeds.contains_key(key) {
            return ApplyOutcome::Quarantined;
        }
        let Some(meta) = self.feeds.get_mut(key) else {
            return ApplyOutcome::Stale;
        };
        meta.transport_verified_at = Some(now);
        ApplyOutcome::Duplicate
    }

    /// Independently validates raw JSON bytes and reconciles an incident feed.
    pub fn apply_feed_bytes(&mut self, bytes: &[u8], now: OffsetDateTime) -> ApplyOutcome {
        match parse_incident_feed(bytes) {
            Ok((raw, feed)) => self.apply_feed(&raw, feed, now),
            Err(err) => ApplyOutcome::Rejected(err.to_string()),
        }
    }

    /// Independently validates raw JSON bytes and reconciles an incident detail.
    pub fn apply_detail_bytes(&mut self, bytes: &[u8], now: OffsetDateTime) -> ApplyOutcome {
        match parse_incident_detail(bytes) {
            Ok((_, detail)) => self.apply_detail(detail, now),
            Err(err) => ApplyOutcome::Rejected(err.to_string()),
        }
    }

    /// Independently validates raw JSON bytes and reconciles a fleet resource feed.
    pub fn apply_resource_feed_bytes(&mut self, bytes: &[u8], now: OffsetDateTime) -> ApplyOutcome {
        match parse_resource_feed(bytes) {
            Ok((raw, feed)) => self.apply_resource_feed(&raw, feed, now),
            Err(err) => ApplyOutcome::Rejected(err.to_string()),
        }
    }

    /// Reconciles an already-validated [`IncidentFeed`] alongside its raw JSON value.
    pub fn apply_feed(
        &mut self,
        raw_feed: &Value,
        feed: IncidentFeed,
        now: OffsetDateTime,
    ) -> ApplyOutcome {
        let feed_key = FeedKey::new(&feed.publisher, &feed.feed);
        if self
            .retired_generations
            .get(&feed_key)
            .is_some_and(|set| set.contains(&feed.generation))
        {
            if !feed.critical_extensions.is_empty() {
                self.critical_rejections += 1;
            }
            return ApplyOutcome::Stale;
        }

        if !feed.critical_extensions.is_empty() {
            self.critical_rejections += 1;
            // Delayed older sequence in the active generation cannot re-quarantine a recovered feed.
            if self.feeds.get(&feed_key).is_some_and(|prev| {
                prev.generation == feed.generation && feed.sequence < prev.sequence
            }) {
                return ApplyOutcome::Stale;
            }
            // Fence any previous active or quarantined generation so replaying it
            // cannot clear this quarantine and retire the newer generation.
            if let Some(prev) = self.feeds.get(&feed_key)
                && prev.generation != feed.generation
            {
                self.retired_generations
                    .entry(feed_key.clone())
                    .or_default()
                    .insert(prev.generation.clone());
            }
            if let Some(prev_q) = self.quarantined_feeds.get(&feed_key)
                && prev_q.generation != feed.generation
            {
                self.retired_generations
                    .entry(feed_key.clone())
                    .or_default()
                    .insert(prev_q.generation.clone());
            }
            let keep_existing = self
                .quarantined_feeds
                .get(&feed_key)
                .is_some_and(|qf| qf.generation == feed.generation && qf.sequence > feed.sequence);
            if !keep_existing {
                self.quarantined_feeds.insert(
                    feed_key.clone(),
                    QuarantinedFeed {
                        generation: feed.generation,
                        sequence: feed.sequence,
                    },
                );
            }
            // Immediately invalidate all cached details/safety dependent on this feed.
            self.details
                .retain(|k, _| !(k.publisher == feed.publisher && k.feed == feed.feed));
            return ApplyOutcome::Quarantined;
        }

        // Validate quarantine recovery BEFORE mutating quarantine state.
        let recovered_from_quarantine = if let Some(qf) = self.quarantined_feeds.get(&feed_key) {
            if feed.generation == qf.generation && feed.sequence <= qf.sequence {
                return ApplyOutcome::Quarantined;
            }
            if self.feeds.get(&feed_key).is_some_and(|prev| {
                prev.generation == feed.generation && feed.sequence < prev.sequence
            }) {
                return ApplyOutcome::Stale;
            }
            Some(qf.generation.clone())
        } else {
            None
        };

        let payload_sha256 = canonical_json_sha256(raw_feed);

        if let Some(prev_feed) = self.feeds.get(&feed_key)
            && prev_feed.generation == feed.generation
        {
            if feed.sequence < prev_feed.sequence {
                return ApplyOutcome::Stale;
            }
            if feed.sequence == prev_feed.sequence {
                if prev_feed.payload_sha256 != payload_sha256 {
                    self.protocol_errors += 1;
                    return ApplyOutcome::ProtocolError(format!(
                        "feed {}/{} sequence {} replayed with conflicting payload",
                        feed.publisher, feed.feed, feed.sequence
                    ));
                }
                // Exact duplicate advances transport clock only and restores
                // authorized inline timeline entries ONLY when BOTH revision AND
                // stored wire hash match (never installing a conflicting incident).
                if let Some(pf) = self.feeds.get_mut(&feed_key) {
                    pf.transport_verified_at = Some(now);
                }
                let raw_incidents = raw_feed
                    .get("incidents")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                for (idx, inc) in feed.incidents.into_iter().enumerate() {
                    let key = IncidentKey::new(&feed.publisher, &feed.feed, &inc.id);
                    if self.quarantined.contains_key(&key) {
                        continue;
                    }
                    if self
                        .watermarks
                        .get(&key)
                        .is_some_and(|wm| wm.redacted_revision.is_some_and(|r| inc.revision < r))
                    {
                        continue;
                    }
                    let raw_inc_sha256 = raw_incidents
                        .get(idx)
                        .map(canonical_json_sha256)
                        .unwrap_or_else(|| canonical_struct_sha256(&inc));
                    if let Some(existing) = self.incidents.get_mut(&key)
                        && existing.raw_revision == inc.revision
                        && existing.raw_wire_sha256 == raw_inc_sha256
                    {
                        let mut scrubbed = inc;
                        scrub_incident_inline_timeline(&mut scrubbed);
                        existing.incident.timeline = scrubbed.timeline;
                    }
                }
                return ApplyOutcome::Duplicate;
            }
        }

        let mode = feed.source.mode;
        let coverage = feed.source.coverage;
        let closures = feed
            .source
            .closures
            .unwrap_or(ClosureCapability::Unavailable);

        // Enforce observation inventory capacity ATOMICALLY before mutating state
        // so partial observation feeds NEVER silently evict existing working calls
        // (Core §4.5).
        if mode == SourceMode::Observations {
            let closed_retention = Duration::seconds(self.config.closed_retention_seconds);
            let mut projected_ids: BTreeSet<&str> = self
                .incidents
                .iter()
                .filter(|(k, stored)| {
                    k.publisher == feed_key.publisher
                        && k.feed == feed_key.feed
                        && stored.source_mode == SourceMode::Observations
                        && !(stored.incident.status.queue.is_terminal()
                            && self
                                .watermarks
                                .get(*k)
                                .and_then(|w| w.first_terminal_at)
                                .is_some_and(|t| (now - t) >= closed_retention))
                })
                .map(|(k, _)| k.id.as_str())
                .collect();
            for inc in &feed.incidents {
                if !inc.critical_extensions.is_empty() {
                    continue;
                }
                let key = IncidentKey::new(&feed.publisher, &feed.feed, &inc.id);
                if self.watermarks.get(&key).is_some_and(|wm| {
                    inc.revision < wm.max_revision
                        || wm.redacted_revision.is_some_and(|r| inc.revision < r)
                        || wm.purged_revision.is_some_and(|p| inc.revision <= p)
                }) {
                    continue;
                }
                projected_ids.insert(inc.id.as_str());
            }
            if projected_ids.len() > MAX_OBSERVATION_INCIDENTS_PER_FEED {
                return ApplyOutcome::Rejected(format!(
                    "observation inventory capacity ({MAX_OBSERVATION_INCIDENTS_PER_FEED}) exceeded for feed {}/{}; purge aged observations or switch to complete roster mode",
                    feed.publisher, feed.feed
                ));
            }
        }

        // Now commit validated quarantine recovery and generation retirement.
        if let Some(q_gen) = recovered_from_quarantine {
            self.quarantined_feeds.remove(&feed_key);
            if feed.generation != q_gen {
                self.retired_generations
                    .entry(feed_key.clone())
                    .or_default()
                    .insert(q_gen);
            }
        }
        if let Some(prev_feed) = self.feeds.get(&feed_key)
            && prev_feed.generation != feed.generation
        {
            let old_gen = prev_feed.generation.clone();
            self.retired_generations
                .entry(feed_key.clone())
                .or_default()
                .insert(old_gen);
        }

        self.feeds.insert(
            feed_key.clone(),
            FeedMeta {
                generation: feed.generation.clone(),
                sequence: feed.sequence,
                payload_sha256,
                source_verified_at: feed.source.verified_at,
                transport_verified_at: Some(now),
            },
        );

        let raw_incidents = raw_feed
            .get("incidents")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut seen_ids: BTreeSet<String> = BTreeSet::new();

        for (idx, inc) in feed.incidents.into_iter().enumerate() {
            let key = IncidentKey::new(&feed.publisher, &feed.feed, &inc.id);
            let rev = inc.revision;
            let unknown_crit = !inc.critical_extensions.is_empty();

            // Check persistent revision, redaction, & purge watermarks BEFORE
            // quarantine/detail changes so a stale, intermediate-redacted, or
            // already-purged revision cannot re-quarantine or reinstate an
            // incident, while preserving complete-roster presence bookkeeping.
            if self.watermarks.get(&key).is_some_and(|wm| {
                rev < wm.max_revision
                    || wm.redacted_revision.is_some_and(|r| rev < r)
                    || wm.purged_revision.is_some_and(|p| rev <= p)
            }) {
                seen_ids.insert(inc.id);
                if unknown_crit {
                    self.critical_rejections += 1;
                }
                continue;
            }

            if unknown_crit {
                self.critical_rejections += 1;
                self.quarantined
                    .entry(key.clone())
                    .and_modify(|q_rev| {
                        if rev > *q_rev {
                            *q_rev = rev;
                        }
                    })
                    .or_insert(rev);
                self.details.remove(&key);
                continue;
            }
            seen_ids.insert(inc.id.clone());

            // A strictly newer supported revision clears quarantine cleanly.
            if let Some(&q_rev) = self.quarantined.get(&key) {
                if rev > q_rev {
                    self.quarantined.remove(&key);
                } else {
                    continue;
                }
            }

            let incoming_queue = inc.status.queue;
            if let Some(wm) = self.watermarks.get(&key)
                && wm.terminal_closed
                && rev == wm.max_revision
                && !incoming_queue.is_terminal()
            {
                continue;
            }

            let raw_inc_sha256 = raw_incidents
                .get(idx)
                .map(canonical_json_sha256)
                .unwrap_or_else(|| canonical_struct_sha256(&inc));

            let mut derived = inc.clone();
            let prev_worked = self.watermarks.get(&key).is_some_and(|w| w.ever_worked);
            if prev_worked && incoming_queue == QueueState::Holding {
                derived.status.queue = QueueState::OpenUnassigned;
            }
            scrub_incident_inline_timeline(&mut derived);

            if let Some(existing) = self.incidents.get_mut(&key) {
                if rev < existing.raw_revision {
                    continue;
                }
                if rev == existing.raw_revision {
                    if existing.raw_wire_sha256 != raw_inc_sha256 {
                        self.protocol_errors += 1;
                    } else {
                        // Restore permitted inline timeline stripped during checkpointing
                        // without mutating revisions or terminal retention timestamps.
                        existing.incident.timeline = derived.timeline;
                    }
                    continue;
                }
                existing.raw_revision = rev;
                existing.raw_wire_sha256 = raw_inc_sha256;
                existing.incident = derived;
                existing.source_mode = mode;
                existing.source_closures = closures;
            } else {
                self.incidents.insert(
                    key.clone(),
                    StoredIncident {
                        raw_revision: rev,
                        raw_wire_sha256: raw_inc_sha256,
                        incident: derived,
                        source_mode: mode,
                        source_closures: closures,
                    },
                );
            }

            let roster_detail_rev = inc.detail_revision;
            let wm = self
                .watermarks
                .entry(key.clone())
                .or_insert(IncidentWatermark {
                    max_revision: rev,
                    redacted_revision: None,
                    max_detail_revision: roster_detail_rev,
                    rejected_detail_revision: None,
                    purged_revision: None,
                    ever_worked: false,
                    terminal_closed: false,
                    first_terminal_at: None,
                });
            if rev > wm.max_revision {
                wm.max_revision = rev;
            }
            if wm.redacted_revision.is_some_and(|r| rev >= r) {
                wm.redacted_revision = None;
            }
            if wm.purged_revision.is_some_and(|p| rev > p) {
                wm.purged_revision = None;
            }
            if let Some(drev) = roster_detail_rev
                && wm.max_detail_revision.is_none_or(|prev| drev > prev)
            {
                wm.max_detail_revision = Some(drev);
            }
            wm.ever_worked |= incoming_queue == QueueState::Working;
            if incoming_queue.is_terminal() {
                wm.terminal_closed = true;
                if wm.first_terminal_at.is_none() {
                    wm.first_terminal_at = Some(now);
                }
            } else {
                wm.terminal_closed = false;
                wm.first_terminal_at = None;
            }

            // Any cached detail bound to an older incident or detail revision is
            // invalidated immediately so superseded/redacted text never survives.
            let min_detail_rev = wm.max_detail_revision;
            if let Some(cached) = self.details.get(&key)
                && (cached.incident_revision != rev
                    || min_detail_rev.is_some_and(|r| r > cached.detail_revision))
            {
                self.details.remove(&key);
            }
        }

        // Complete roster disappearance removes active/holding visibility and purges
        // withdrawn detail while keeping watermarks to prevent resurrection.
        if mode == SourceMode::Roster && coverage == Coverage::Complete {
            let vanished: Vec<IncidentKey> = self
                .incidents
                .keys()
                .filter(|k| {
                    k.publisher == feed.publisher
                        && k.feed == feed.feed
                        && !seen_ids.contains(&k.id)
                })
                .cloned()
                .collect();
            for key in vanished {
                self.incidents.remove(&key);
                self.details.remove(&key);
            }
        }

        // Prune expired closed/cancelled payloads past closed_retention_seconds
        // while preserving ordering watermarks.
        let closed_retention = Duration::seconds(self.config.closed_retention_seconds);
        let expired_closed: Vec<IncidentKey> = self
            .incidents
            .iter()
            .filter(|(k, stored)| {
                k.publisher == feed_key.publisher
                    && k.feed == feed_key.feed
                    && stored.incident.status.queue.is_terminal()
                    && self
                        .watermarks
                        .get(*k)
                        .and_then(|w| w.first_terminal_at)
                        .is_some_and(|t| (now - t) >= closed_retention)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_closed {
            self.incidents.remove(&key);
            self.details.remove(&key);
            if let Some(wm) = self.watermarks.get_mut(&key) {
                wm.purged_revision = Some(wm.max_revision);
            }
        }

        ApplyOutcome::Applied
    }

    /// Explicitly purges aged dispatch-only observations (`(now - updated_at) >= observation_age_seconds`)
    /// for `feed_key` while recording a purge watermark (`purged_revision = max_revision`)
    /// so equal or stale revisions cannot reinstate purged observations.
    pub fn purge_aged_observations(&mut self, feed_key: &FeedKey, now: OffsetDateTime) -> usize {
        let obs_threshold = Duration::seconds(self.config.observation_age_seconds);
        let aged: Vec<IncidentKey> = self
            .incidents
            .iter()
            .filter(|(k, stored)| {
                k.publisher == feed_key.publisher
                    && k.feed == feed_key.feed
                    && stored.source_mode == SourceMode::Observations
                    && stored.source_closures == ClosureCapability::Unavailable
                    && stored
                        .incident
                        .updated_at
                        .is_some_and(|u| (now - u) >= obs_threshold)
            })
            .map(|(k, _)| k.clone())
            .collect();
        let count = aged.len();
        for key in aged {
            self.incidents.remove(&key);
            self.details.remove(&key);
            if let Some(wm) = self.watermarks.get_mut(&key) {
                wm.purged_revision = Some(wm.max_revision);
            }
        }
        count
    }

    /// Reconciles an already-validated [`IncidentDetail`].
    pub fn apply_detail(
        &mut self,
        mut detail: IncidentDetail,
        _now: OffsetDateTime,
    ) -> ApplyOutcome {
        let key = IncidentKey::new(&detail.publisher, &detail.feed, &detail.id);
        let detail_rev = detail.detail_revision;
        let unknown_crit = !detail.critical_extensions.is_empty();
        if unknown_crit {
            self.critical_rejections += 1;
        }

        if self.quarantined.contains_key(&key)
            || self.quarantined_feeds.contains_key(&key.feed_key())
        {
            return ApplyOutcome::Quarantined;
        }
        let Some(roster) = self.incidents.get(&key) else {
            return ApplyOutcome::Rejected(format!(
                "no authorized visible roster entry for {}/{}/{}",
                key.publisher, key.feed, key.id
            ));
        };

        // Detail MUST match the current authorized incident revision and MUST
        // NOT be older than any protective redaction revision watermark.
        if detail.revision != roster.raw_revision
            || self
                .watermarks
                .get(&key)
                .is_some_and(|wm| wm.redacted_revision.is_some_and(|r| detail.revision < r))
        {
            return ApplyOutcome::Stale;
        }

        let min_detail_rev = self
            .watermarks
            .get(&key)
            .and_then(|w| w.max_detail_revision)
            .or(roster.incident.detail_revision);
        let rejected_detail_rev = self
            .watermarks
            .get(&key)
            .and_then(|w| w.rejected_detail_revision);
        if min_detail_rev.is_some_and(|r| detail_rev < r)
            || rejected_detail_rev.is_some_and(|r| detail_rev <= r)
        {
            return ApplyOutcome::Stale;
        }
        if let Some(cached) = self.details.get(&key)
            && detail_rev < cached.detail_revision
        {
            return ApplyOutcome::Stale;
        }

        if unknown_crit {
            self.details.remove(&key);
            if let Some(wm) = self.watermarks.get_mut(&key)
                && wm
                    .rejected_detail_revision
                    .is_none_or(|prev| detail_rev > prev)
            {
                wm.rejected_detail_revision = Some(detail_rev);
            }
            return ApplyOutcome::Quarantined;
        }

        let notes_suppressed =
            !detail_domain_allowed(&roster.incident, &detail, DisclosureDomain::Notes);
        let unit_history_suppressed =
            !detail_domain_allowed(&roster.incident, &detail, DisclosureDomain::UnitHistory);
        let safety_suppressed =
            !detail_domain_allowed(&roster.incident, &detail, DisclosureDomain::Safety);

        let supersedes_cache = self
            .details
            .get(&key)
            .is_some_and(|c| detail_rev > c.detail_revision);
        let rejected_only_by_withholding = [
            DisclosureDomain::Notes,
            DisclosureDomain::UnitHistory,
            DisclosureDomain::Safety,
        ]
        .into_iter()
        .all(|dom| {
            incident_disclosure(&roster.incident, dom) == Some(DisclosureLevel::Withheld)
                || detail_disclosure(&detail, dom) == Some(DisclosureLevel::Withheld)
        });

        // Always advance persistent detail watermark on non-stale supported detail
        // (including newer fully suppressed responses) while keeping same-revision
        // authorized caches intact against over-disclosed duplicates.
        if let Some(wm) = self.watermarks.get_mut(&key)
            && wm.max_detail_revision.is_none_or(|prev| detail_rev > prev)
        {
            wm.max_detail_revision = Some(detail_rev);
        }

        if notes_suppressed && unit_history_suppressed && safety_suppressed {
            if supersedes_cache || rejected_only_by_withholding {
                self.details.remove(&key);
            }
            return ApplyOutcome::Rejected(
                "all detail domains suppressed by disclosure policy".into(),
            );
        }

        // Scrub suppressed content before retaining in memory.
        detail.timeline.retain(|ev| match ev.kind {
            TimelineKind::Remark => !notes_suppressed,
            TimelineKind::UnitStatus => !unit_history_suppressed,
            TimelineKind::IncidentStatus => !notes_suppressed,
        });
        if safety_suppressed {
            detail.safety = None;
        }

        self.details.insert(
            key,
            StoredDetail {
                incident_revision: detail.revision,
                detail_revision: detail_rev,
                detail,
                notes_suppressed,
                unit_history_suppressed,
                safety_suppressed,
            },
        );
        ApplyOutcome::Applied
    }

    /// Reconciles an already-validated [`ResourceFeed`].
    pub fn apply_resource_feed(
        &mut self,
        raw_feed: &Value,
        feed: ResourceFeed,
        now: OffsetDateTime,
    ) -> ApplyOutcome {
        let feed_key = FeedKey::new(&feed.publisher, &feed.feed);
        if self
            .retired_generations
            .get(&feed_key)
            .is_some_and(|set| set.contains(&feed.generation))
        {
            if !feed.critical_extensions.is_empty() {
                self.critical_rejections += 1;
            }
            return ApplyOutcome::Stale;
        }

        if !feed.critical_extensions.is_empty() {
            self.critical_rejections += 1;
            if self.feeds.get(&feed_key).is_some_and(|prev| {
                prev.generation == feed.generation && feed.sequence < prev.sequence
            }) {
                return ApplyOutcome::Stale;
            }
            if let Some(prev) = self.feeds.get(&feed_key)
                && prev.generation != feed.generation
            {
                self.retired_generations
                    .entry(feed_key.clone())
                    .or_default()
                    .insert(prev.generation.clone());
            }
            if let Some(prev_q) = self.quarantined_feeds.get(&feed_key)
                && prev_q.generation != feed.generation
            {
                self.retired_generations
                    .entry(feed_key.clone())
                    .or_default()
                    .insert(prev_q.generation.clone());
            }
            let keep_existing = self
                .quarantined_feeds
                .get(&feed_key)
                .is_some_and(|qf| qf.generation == feed.generation && qf.sequence > feed.sequence);
            if !keep_existing {
                self.quarantined_feeds.insert(
                    feed_key,
                    QuarantinedFeed {
                        generation: feed.generation,
                        sequence: feed.sequence,
                    },
                );
            }
            return ApplyOutcome::Quarantined;
        }

        let recovered_from_quarantine = if let Some(qf) = self.quarantined_feeds.get(&feed_key) {
            if feed.generation == qf.generation && feed.sequence <= qf.sequence {
                return ApplyOutcome::Quarantined;
            }
            if self.feeds.get(&feed_key).is_some_and(|prev| {
                prev.generation == feed.generation && feed.sequence < prev.sequence
            }) {
                return ApplyOutcome::Stale;
            }
            Some(qf.generation.clone())
        } else {
            None
        };

        let payload_sha256 = canonical_json_sha256(raw_feed);
        if let Some(prev) = self.feeds.get_mut(&feed_key)
            && prev.generation == feed.generation
        {
            if feed.sequence < prev.sequence {
                return ApplyOutcome::Stale;
            }
            if feed.sequence == prev.sequence {
                if prev.payload_sha256 != payload_sha256 {
                    self.protocol_errors += 1;
                    return ApplyOutcome::ProtocolError(format!(
                        "resource feed {}/{} sequence {} replayed with conflicting payload",
                        feed.publisher, feed.feed, feed.sequence
                    ));
                }
                prev.transport_verified_at = Some(now);
                return ApplyOutcome::Duplicate;
            }
        }

        if let Some(q_gen) = recovered_from_quarantine {
            self.quarantined_feeds.remove(&feed_key);
            if feed.generation != q_gen {
                self.retired_generations
                    .entry(feed_key.clone())
                    .or_default()
                    .insert(q_gen);
            }
        }
        if let Some(prev) = self.feeds.get(&feed_key)
            && prev.generation != feed.generation
        {
            let old_gen = prev.generation.clone();
            self.retired_generations
                .entry(feed_key.clone())
                .or_default()
                .insert(old_gen);
        }

        let mode = feed.source.mode;
        let coverage = feed.source.coverage;

        self.feeds.insert(
            feed_key.clone(),
            FeedMeta {
                generation: feed.generation,
                sequence: feed.sequence,
                payload_sha256,
                source_verified_at: feed.source.verified_at,
                transport_verified_at: Some(now),
            },
        );

        let raw_resources = raw_feed
            .get("resources")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut seen_keys: BTreeSet<ResourceKey> = BTreeSet::new();

        for (idx, res) in feed.resources.into_iter().enumerate() {
            let rkey = ResourceKey::new(&res.agency, &res.id);
            let rev = res.revision;
            seen_keys.insert(rkey.clone());

            let raw_res_sha256 = raw_resources
                .get(idx)
                .map(canonical_json_sha256)
                .unwrap_or_else(|| canonical_struct_sha256(&res));

            if let Some(wm) = self.resource_watermarks.get(&rkey) {
                if rev < wm.max_revision {
                    continue;
                }
                if rev == wm.max_revision {
                    if wm.last_wire_sha256 != raw_res_sha256 {
                        self.protocol_errors += 1;
                    }
                    // Equal revision is either already installed or was withdrawn
                    // from a complete inventory (requiring a strictly newer revision).
                    continue;
                }
            }

            if let Some(meta) = self.resource_meta.get(&rkey) {
                if rev < meta.raw_revision {
                    continue;
                }
                if rev == meta.raw_revision {
                    if meta.raw_wire_sha256 != raw_res_sha256 {
                        self.protocol_errors += 1;
                    }
                    continue;
                }
            }

            self.resources.insert(rkey.clone(), res);
            self.resource_meta.insert(
                rkey.clone(),
                ResourceMeta {
                    feed_key: feed_key.clone(),
                    raw_revision: rev,
                    raw_wire_sha256: raw_res_sha256.clone(),
                },
            );
            self.resource_watermarks.insert(
                rkey,
                ResourceWatermark {
                    max_revision: rev,
                    last_wire_sha256: raw_res_sha256,
                    withdrawn: false,
                },
            );
        }

        // Complete resource inventory disappearance removes withdrawn units while
        // preserving resource_watermarks (including hash and withdrawn flag) so
        // equal or stale revisions cannot resurrect withdrawn units.
        if mode == SourceMode::Roster && coverage == Coverage::Complete {
            let vanished: Vec<ResourceKey> = self
                .resource_meta
                .iter()
                .filter(|(rkey, meta)| meta.feed_key == feed_key && !seen_keys.contains(*rkey))
                .map(|(rkey, _)| rkey.clone())
                .collect();
            for rkey in vanished {
                self.resources.remove(&rkey);
                self.resource_meta.remove(&rkey);
                if let Some(wm) = self.resource_watermarks.get_mut(&rkey) {
                    wm.withdrawn = true;
                }
            }
        }

        ApplyOutcome::Applied
    }

    /// Evaluates independent transport and upstream source freshness at `now`
    /// using exact sub-second `time::Duration` comparisons and forward skew rejection.
    pub fn feed_freshness(&self, feed_key: &FeedKey, now: OffsetDateTime) -> FeedFreshness {
        let Some(meta) = self.feeds.get(feed_key) else {
            return FeedFreshness {
                transport_fresh: false,
                source_fresh: false,
                transport_verified_at: None,
                source_verified_at: None,
            };
        };
        let is_fresh = |ts: Option<OffsetDateTime>| -> bool {
            let Some(t) = ts else {
                return false;
            };
            let age = now - t;
            let max_age = Duration::seconds(self.config.stale_seconds);
            let max_future = -Duration::seconds(self.config.max_future_skew_seconds);
            age <= max_age && age >= max_future
        };
        FeedFreshness {
            transport_fresh: is_fresh(meta.transport_verified_at),
            source_fresh: is_fresh(meta.source_verified_at),
            transport_verified_at: meta.transport_verified_at,
            source_verified_at: meta.source_verified_at,
        }
    }

    /// Dynamically evaluates scene security for `key` and `recipient_discipline` at `now`.
    /// Requires non-quarantined visibility, authorized non-suppressed detail, AND
    /// BOTH fresh transport and fresh upstream source verification.
    pub fn evaluate_safety(
        &self,
        key: &IncidentKey,
        recipient_discipline: Discipline,
        now: OffsetDateTime,
    ) -> SafetyEvaluation {
        if self.quarantined.contains_key(key)
            || self.quarantined_feeds.contains_key(&key.feed_key())
            || !self.incidents.contains_key(key)
        {
            return SafetyEvaluation::unknown();
        }
        let Some(cached) = self.details.get(key) else {
            return SafetyEvaluation::unknown();
        };
        if cached.safety_suppressed {
            return SafetyEvaluation::unknown();
        }
        let freshness = self.feed_freshness(&key.feed_key(), now);
        if !freshness.transport_fresh || !freshness.source_fresh {
            return SafetyEvaluation::unknown();
        }
        let Some(safety) = &cached.detail.safety else {
            return SafetyEvaluation::unknown();
        };

        let max_future_skew = Duration::seconds(self.config.max_future_skew_seconds);
        let mut active: Vec<SceneStatus> = Vec::new();
        for rep in &safety.reports {
            if rep.withdrawn_at.is_some() {
                continue;
            }
            if let Some(exp) = rep.expires_at
                && (exp <= rep.asserted_at || now >= exp)
            {
                continue;
            }
            if rep.scene_status == SceneStatus::ReportedSecure {
                if rep.expires_at.is_none() || rep.asserted_at > now {
                    continue;
                }
            } else if rep.asserted_at > now + max_future_skew {
                continue;
            }
            if let Some(applies) = &rep.applies_to
                && !applies.contains(&recipient_discipline)
            {
                continue;
            }
            active.push(rep.scene_status);
        }

        if active.is_empty() {
            return SafetyEvaluation::unknown();
        }

        let has_secure = active.contains(&SceneStatus::ReportedSecure);
        let has_not_secure = active.contains(&SceneStatus::NotSecure);
        let has_staging = active.contains(&SceneStatus::StagingRequired);
        let conflict = has_secure && (has_not_secure || has_staging);

        let effective_status = if has_not_secure {
            SceneStatus::NotSecure
        } else if has_staging {
            SceneStatus::StagingRequired
        } else if has_secure && !conflict {
            SceneStatus::ReportedSecure
        } else {
            SceneStatus::Unknown
        };

        SafetyEvaluation {
            effective_status,
            conflict,
            active_report_count: active.len(),
        }
    }

    /// Projects current incidents into the three operational buckets
    /// (`holding`, `active`, `recently_closed`), applying configurable closed
    /// retention and observation-aging thresholds without losing watermarks.
    pub fn view(
        &self,
        now: OffsetDateTime,
        home_agency: Option<&str>,
        recipient_discipline: Discipline,
    ) -> ReceiverView {
        let mut out = ReceiverView::default();
        let obs_threshold = Duration::seconds(self.config.observation_age_seconds);
        let closed_retention = Duration::seconds(self.config.closed_retention_seconds);

        for (key, stored) in &self.incidents {
            let inc = &stored.incident;
            let queue = inc.status.queue;
            let is_quarantined = self.is_quarantined(key);

            if queue.is_terminal() {
                let within_retention = self
                    .watermarks
                    .get(key)
                    .and_then(|w| w.first_terminal_at)
                    .is_some_and(|t| (now - t) < closed_retention);
                if !within_retention {
                    continue;
                }
            }

            let aged_observation = stored.source_mode == SourceMode::Observations
                && stored.source_closures == ClosureCapability::Unavailable
                && inc.updated_at.is_some_and(|u| (now - u) >= obs_threshold);

            let matches_ha = home_agency.is_some_and(|ha| matches_home_agency(inc, ha));
            let matches_hu = home_agency.is_some_and(|ha| matches_home_units(inc, ha));
            let freshness = self.feed_freshness(&key.feed_key(), now);
            let safety = self.evaluate_safety(key, recipient_discipline, now);
            let (_, visible_timeline_count) = self.detail_visibility(key);

            let view = IncidentView {
                key: key.clone(),
                incident: inc.clone(),
                source_mode: stored.source_mode,
                source_closures: stored.source_closures,
                is_quarantined,
                aged_observation,
                matches_home_agency: matches_ha,
                matches_home_units: matches_hu,
                freshness,
                safety,
                visible_timeline_count,
            };

            match queue {
                QueueState::Holding | QueueState::Scheduled => out.holding.push(view),
                QueueState::Working | QueueState::OpenUnassigned | QueueState::Unknown => {
                    out.active.push(view)
                }
                QueueState::Closed | QueueState::Cancelled => out.recently_closed.push(view),
            }
        }

        let sort_bucket = |items: &mut Vec<IncidentView>| {
            items.sort_by(|a, b| {
                let pa = a.incident.priority.as_ref().and_then(|p| p.common);
                let pb = b.incident.priority.as_ref().and_then(|p| p.common);
                match (pa, pb) {
                    (Some(x), Some(y)) => y.cmp(&x),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
                .then_with(|| b.incident.updated_at.cmp(&a.incident.updated_at))
                .then_with(|| a.key.cmp(&b.key))
            });
        };

        sort_bucket(&mut out.holding);
        sort_bucket(&mut out.active);
        sort_bucket(&mut out.recently_closed);
        out
    }

    /// Returns whether an incident is flagged as an aged dispatch-only observation at `now`.
    pub fn is_aged_observation(&self, key: &IncidentKey, now: OffsetDateTime) -> bool {
        let Some(stored) = self.incidents.get(key) else {
            return false;
        };
        stored.source_mode == SourceMode::Observations
            && stored.source_closures == ClosureCapability::Unavailable
            && stored.incident.updated_at.is_some_and(|u| {
                (now - u) >= Duration::seconds(self.config.observation_age_seconds)
            })
    }
}

/// Standard `SIX` Home Agency filter (`spec/core.md §2.2`): matches `servingAgencies[]`.
pub fn matches_home_agency(inc: &Incident, home_agency: &str) -> bool {
    inc.serving_agencies
        .iter()
        .any(|sa| sa.agency == home_agency)
}

/// Standard `SIX` Home Units filter (`spec/core.md §2.2`): matches at least one
/// currently active (`active == true`) assignment owned by `home_agency`.
pub fn matches_home_units(inc: &Incident, home_agency: &str) -> bool {
    inc.units
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .any(|u| u.agency == home_agency && u.active)
}

/// Independent disclosure domains enforced across roster, detail, Direct HTTP
/// serving, and conditional EIDO compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisclosureDomain {
    Notes,
    UnitHistory,
    Safety,
}

fn incident_disclosure(inc: &Incident, dom: DisclosureDomain) -> Option<DisclosureLevel> {
    match dom {
        DisclosureDomain::Notes => inc.quality.notes.as_ref().map(|q| q.disclosure),
        DisclosureDomain::UnitHistory => inc.quality.unit_history.as_ref().map(|q| q.disclosure),
        DisclosureDomain::Safety => inc.quality.safety.as_ref().map(|q| q.disclosure),
    }
}

fn detail_disclosure(det: &IncidentDetail, dom: DisclosureDomain) -> Option<DisclosureLevel> {
    match dom {
        DisclosureDomain::Notes => det.quality.notes.as_ref().map(|q| q.disclosure),
        DisclosureDomain::UnitHistory => det.quality.unit_history.as_ref().map(|q| q.disclosure),
        DisclosureDomain::Safety => det.quality.safety.as_ref().map(|q| q.disclosure),
    }
}

fn domain_allowed(
    roster_disc: Option<DisclosureLevel>,
    detail_disc: Option<DisclosureLevel>,
) -> bool {
    roster_disc != Some(DisclosureLevel::Withheld)
        && detail_disc != Some(DisclosureLevel::Withheld)
        && detail_disc.unwrap_or(DisclosureLevel::Unknown).rank()
            <= roster_disc.unwrap_or(DisclosureLevel::Unknown).rank()
}

/// Shared per-domain disclosure ceiling check (`spec/core.md §3.6`).
///
/// Returns `true` iff `detail`'s disclosure level for `domain` does not exceed
/// `roster_inc`'s authorized disclosure ceiling and neither side is `Withheld`.
pub fn detail_domain_allowed(
    roster_inc: &Incident,
    detail: &IncidentDetail,
    domain: DisclosureDomain,
) -> bool {
    domain_allowed(
        incident_disclosure(roster_inc, domain),
        detail_disclosure(detail, domain),
    )
}

/// Returns `true` if ANY disclosure domain on `detail` (`notes`, `unitHistory`,
/// `safety`) advertises a higher disclosure rank than the corresponding domain
/// on `roster_inc` (for example, roster says `withheld`, `unknown`, or
/// `filtered` while detail claims `full`).
pub fn detail_exceeds_roster_ceiling(roster_inc: &Incident, detail: &IncidentDetail) -> bool {
    [
        DisclosureDomain::Notes,
        DisclosureDomain::UnitHistory,
        DisclosureDomain::Safety,
    ]
    .into_iter()
    .any(|dom| {
        let r_rank = incident_disclosure(roster_inc, dom)
            .unwrap_or(DisclosureLevel::Unknown)
            .rank();
        let d_rank = detail_disclosure(detail, dom)
            .unwrap_or(DisclosureLevel::Unknown)
            .rank();
        d_rank > r_rank
    })
}

/// Returns `true` if `detail` carries actual payload content in ANY domain
/// (`notes`, `unitHistory`, `safety`) that is disallowed/withheld by either
/// `roster_inc` or `detail` itself (for example, both roster and detail declare
/// `withheld` while `detail` still carries remarks, unit history, or safety
/// reports).
pub fn detail_contains_prohibited_withheld_content(
    roster_inc: &Incident,
    detail: &IncidentDetail,
) -> bool {
    let notes_allowed = detail_domain_allowed(roster_inc, detail, DisclosureDomain::Notes);
    let unit_history_allowed =
        detail_domain_allowed(roster_inc, detail, DisclosureDomain::UnitHistory);
    let safety_allowed = detail_domain_allowed(roster_inc, detail, DisclosureDomain::Safety);

    if !notes_allowed
        && detail.timeline.iter().any(|ev| {
            matches!(ev.kind, TimelineKind::Remark | TimelineKind::IncidentStatus)
                || ev.text.is_some()
                || ev.author.is_some()
                || ev.completeness.is_some()
                || ev.incident_status.is_some()
        })
    {
        return true;
    }

    let units_withheld = roster_inc
        .quality
        .units
        .as_ref()
        .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld)
        || detail
            .quality
            .units
            .as_ref()
            .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);

    if (!unit_history_allowed || units_withheld)
        && detail.timeline.iter().any(|ev| {
            ev.kind == TimelineKind::UnitStatus
                || ev.assignment_id.is_some()
                || ev.unit_id.is_some()
                || ev.callsign.is_some()
                || ev.status.is_some()
        })
    {
        return true;
    }

    if !safety_allowed
        && detail
            .safety
            .as_ref()
            .is_some_and(|s| !s.reports.is_empty())
    {
        return true;
    }

    false
}

fn scrub_incident_inline_timeline(inc: &mut Incident) {
    let notes_withheld =
        incident_disclosure(inc, DisclosureDomain::Notes) == Some(DisclosureLevel::Withheld);
    let uh_withheld =
        incident_disclosure(inc, DisclosureDomain::UnitHistory) == Some(DisclosureLevel::Withheld);
    if (notes_withheld || uh_withheld)
        && let Some(tl) = inc.timeline.as_mut()
    {
        tl.retain(|ev| match ev.kind {
            TimelineKind::Remark => !notes_withheld,
            TimelineKind::UnitStatus => !uh_withheld,
            TimelineKind::IncidentStatus => !notes_withheld,
        });
    }
}

fn canonical_json_sha256(val: &Value) -> String {
    // serde_json without `preserve_order` stores object keys in BTreeMap order,
    // so compact serialization is deterministic across runs and platforms.
    let bytes = serde_json::to_vec(val).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    hex::encode(digest)
}

fn canonical_struct_sha256<T: Serialize>(val: &T) -> String {
    let json = serde_json::to_value(val).unwrap_or(Value::Null);
    canonical_json_sha256(&json)
}

/// Durable, CAS-protected wrapper around [`ReceiverEngine`] backed by any
/// [`ReceiverBackend`] implementation (`FsStore`, `SqliteStore`, etc.).
///
/// Guarantees:
/// - Every mutation stages on a cloned [`ReceiverEngine`] and diffs durable
///   state via [`ReceiverChanges::diff`], committing whenever durable state
///   changed regardless of [`ApplyOutcome`] (including `Rejected`,
///   `Quarantined`, and `ProtocolError`);
/// - CAS conflicts reload authoritative durable state and re-evaluate;
/// - Uncertain commits (`BackendError::CommitUnknown`) latch degraded mode
///   until explicit [`Self::reload`];
/// - Protective mutations (quarantine, redaction/suppression, sweep, purge)
///   precede outbox saturation, and mixed updates apply protective removals/
///   fences independently if positive disclosures cannot be audited.
pub struct DurableReceiver {
    backend: Arc<dyn ReceiverBackend>,
    feed_key: FeedKey,
    version: CommitVersion,
    engine: ReceiverEngine,
    audit: Option<Arc<AuditManager>>,
    degraded: bool,
}

const MAX_CAS_RETRIES: usize = 4;

impl DurableReceiver {
    /// Opens or initializes durable receiver state for `feed_key` from `backend`.
    pub fn open(
        backend: Arc<dyn ReceiverBackend>,
        feed_key: FeedKey,
        config: ReceiverConfig,
        audit: Option<Arc<AuditManager>>,
    ) -> StoreResult<Self> {
        let loaded = backend.load(&feed_key)?;
        let mut engine = ReceiverEngine::new(config);
        if let Some(state) = loaded.state {
            engine.load_durable_state(&feed_key, state);
        }
        Ok(Self {
            backend,
            feed_key,
            version: loaded.version,
            engine,
            audit,
            degraded: false,
        })
    }

    pub fn feed_key(&self) -> &FeedKey {
        &self.feed_key
    }

    pub fn version(&self) -> CommitVersion {
        self.version
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded
    }

    pub fn engine(&self) -> &ReceiverEngine {
        &self.engine
    }

    /// Reloads authoritative durable state from the backend and clears degraded
    /// status once recovery succeeds. Restarts transport freshness to stale.
    pub fn reload(&mut self) -> StoreResult<()> {
        let loaded = self.backend.load(&self.feed_key)?;
        let mut fresh = ReceiverEngine::new(self.engine.config().clone());
        if let Some(state) = loaded.state {
            fresh.load_durable_state(&self.feed_key, state);
        }
        self.engine = fresh;
        self.version = loaded.version;
        self.degraded = false;
        Ok(())
    }

    /// Checks the authoritative backend commit version and reloads durable
    /// receiver state if another process (such as an offline administrative
    /// purge or sweep) committed a newer version.
    ///
    /// Returns `Ok(true)` if an external commit was detected and reloaded, or
    /// `Ok(false)` when local state is already at the authoritative version.
    pub fn sync_from_backend(&mut self) -> StoreResult<bool> {
        if self.degraded {
            return Err(BackendError::CommitUnknown);
        }
        let loaded = self.backend.load(&self.feed_key)?;
        if loaded.version == self.version {
            return Ok(false);
        }
        let mut fresh = ReceiverEngine::new(self.engine.config().clone());
        if let Some(state) = loaded.state {
            fresh.load_durable_state(&self.feed_key, state);
        }
        self.engine = fresh;
        self.version = loaded.version;
        Ok(true)
    }

    /// Synchronizes against external backend commits (such as offline purges)
    /// and then records a transport `304 Not Modified` (advancing in-memory
    /// transport freshness only; never writing `transport_verified_at` to
    /// durable storage).
    pub fn record_not_modified(&mut self, now: OffsetDateTime) -> StoreResult<ApplyOutcome> {
        let _ = self.sync_from_backend()?;
        Ok(self.engine.record_not_modified(&self.feed_key, now))
    }

    pub fn apply_feed_bytes(
        &mut self,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<ApplyOutcome> {
        match parse_incident_feed(bytes) {
            Ok((raw, feed)) => self.apply_feed(&raw, feed, now),
            Err(err) => Ok(ApplyOutcome::Rejected(err.to_string())),
        }
    }

    pub fn apply_detail_bytes(
        &mut self,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<ApplyOutcome> {
        match parse_incident_detail(bytes) {
            Ok((_, detail)) => self.apply_detail(detail, now),
            Err(err) => Ok(ApplyOutcome::Rejected(err.to_string())),
        }
    }

    pub fn apply_resource_feed_bytes(
        &mut self,
        bytes: &[u8],
        now: OffsetDateTime,
    ) -> StoreResult<ApplyOutcome> {
        match parse_resource_feed(bytes) {
            Ok((raw, feed)) => self.apply_resource_feed(&raw, feed, now),
            Err(err) => Ok(ApplyOutcome::Rejected(err.to_string())),
        }
    }

    /// Reconciles an incident feed against `self.feed_key` and durably commits
    /// any state/watermark/quarantine delta atomically.
    pub fn apply_feed(
        &mut self,
        raw_feed: &Value,
        feed: IncidentFeed,
        now: OffsetDateTime,
    ) -> StoreResult<ApplyOutcome> {
        if self.degraded {
            return Err(BackendError::CommitUnknown);
        }
        if feed.publisher != self.feed_key.publisher || feed.feed != self.feed_key.feed {
            return Ok(ApplyOutcome::Rejected(format!(
                "feed identity {}/{} does not match durable scope {}/{}",
                feed.publisher, feed.feed, self.feed_key.publisher, self.feed_key.feed
            )));
        }

        // Detect external commits (e.g., offline purge) before staging even if
        // this feed produces no durable delta (exact replay). If backend load
        // itself fails during a storage outage, STILL stage and apply any
        // protective withdrawals/redactions/quarantines in memory and latch
        // degraded mode before returning the error.
        if let Err(sync_err) = self.sync_from_backend() {
            self.stage_and_apply_feed_protective_fallback(raw_feed, feed, now);
            return Err(sync_err);
        }

        for _ in 0..MAX_CAS_RETRIES {
            let before = self.engine.export_durable_state(&self.feed_key);
            let mut staged = self.engine.clone();
            let outcome = staged.apply_feed(raw_feed, feed.clone(), now);
            let after = staged.export_durable_state(&self.feed_key);
            // Detect newly restored non-empty inline timeline BEFORE classifying
            // any durable delta (even if the durable projection only shows a
            // protective removal of a different incident!).
            let restored_inline_content = self.detect_restored_inline_timeline(&staged);

            let Some(changes) = ReceiverChanges::diff(&before, &after) else {
                // No durable delta (e.g., exact duplicate refreshing transport clock
                // or restoring in-memory inline narrative stripped by durable storage).
                // Restoring sensitive inline timeline into memory after restart is a
                // positive disclosure and MUST obtain required audit acceptance first!
                if restored_inline_content && let Some(am) = &self.audit {
                    let ev = AuditEvent::new(
                        now,
                        AuditFamily::Reconciliation,
                        AuditOperation::FeedRead,
                        AuditOutcome::Succeeded,
                    )
                    .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed);
                    am.record_protected(&ev).map_err(BackendError::Audit)?;
                }
                self.engine = staged;
                return Ok(outcome);
            };

            let is_feed_quarantine = matches!(changes.quarantined_feed, Some(Some(_)));
            let is_quarantine_recovery = matches!(changes.quarantined_feed, Some(None))
                || !changes.remove_quarantined_incident_ids.is_empty();
            let purely_protective = !restored_inline_content
                && !is_quarantine_recovery
                && (outcome == ApplyOutcome::Quarantined
                    || (changes.upsert_incidents.is_empty()
                        && (!changes.remove_incident_ids.is_empty()
                            || !changes.upsert_quarantined_incidents.is_empty()
                            || is_feed_quarantine)));

            let audit_events =
                self.build_reconciliation_audit(&outcome, &changes, now, purely_protective);
            let commit_audit = self.make_commit_audit(&audit_events, purely_protective);
            let used_outbox = !matches!(commit_audit, CommitAudit::BestEffort);

            match self
                .backend
                .commit(&self.feed_key, self.version, &changes, commit_audit)
            {
                Ok(receipt) => {
                    self.version = receipt.version;
                    self.engine = staged;
                    self.finish_audit_committed(
                        &audit_events,
                        used_outbox,
                        purely_protective,
                        receipt.dropped_audit_events,
                    );
                    return Ok(outcome);
                }
                Err(BackendError::Conflict { .. }) => {
                    if let Err(reload_err) = self.reload() {
                        self.apply_feed_protective_fallback(
                            before,
                            staged,
                            &changes,
                            purely_protective,
                        );
                        return Err(reload_err);
                    }
                    continue;
                }
                Err(BackendError::Audit(audit_err)) if !purely_protective => {
                    if audit_err == AuditError::Full
                        && let Some(am) = &self.audit
                    {
                        am.note_outbox_full();
                    }
                    // Mixed-update protective precedence: if this update also
                    // contained removals, quarantines, disclosure/location
                    // reductions, unit/radio removals, or detail-cache
                    // invalidations, apply ONLY the protective effects
                    // independently without committing unaudited positive disclosures.
                    if let Some((protective_only, invalidated_ids)) =
                        extract_protective_changes(&before, &changes)
                    {
                        let prot_events = vec![
                            AuditEvent::new(
                                now,
                                AuditFamily::Reconciliation,
                                AuditOperation::DetailSuppressed,
                                AuditOutcome::ProtectiveApplied,
                            )
                            .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
                            .mark_protective(),
                        ];
                        let prot_audit = self.make_commit_audit(&prot_events, true);
                        let prot_used_outbox = !matches!(prot_audit, CommitAudit::BestEffort);
                        match self.backend.commit(
                            &self.feed_key,
                            self.version,
                            &protective_only,
                            prot_audit,
                        ) {
                            Ok(receipt) => {
                                self.version = receipt.version;
                                self.apply_protective_in_memory(
                                    before,
                                    &protective_only,
                                    &invalidated_ids,
                                );
                                self.finish_audit_committed(
                                    &prot_events,
                                    prot_used_outbox,
                                    true,
                                    receipt.dropped_audit_events,
                                );
                            }
                            Err(BackendError::Conflict { .. }) => {
                                if let Err(reload_err) = self.reload() {
                                    self.degraded = true;
                                    self.apply_protective_in_memory(
                                        before,
                                        &protective_only,
                                        &invalidated_ids,
                                    );
                                    if let Some(am) = &self.audit {
                                        am.note_protective_audit_gap();
                                    }
                                    return Err(reload_err);
                                }
                                continue;
                            }
                            Err(prot_err) => {
                                // Underlying storage failed during protective
                                // persistence: latch degraded mode AND
                                // immediately suppress affected access in memory
                                // so stale/redacted data cannot be read.
                                self.degraded = true;
                                self.apply_protective_in_memory(
                                    before,
                                    &protective_only,
                                    &invalidated_ids,
                                );
                                if let Some(am) = &self.audit {
                                    am.note_protective_audit_gap();
                                }
                                return Err(prot_err);
                            }
                        }
                    }
                    return Err(BackendError::Audit(audit_err));
                }
                Err(BackendError::CommitUnknown) => {
                    self.degraded = true;
                    self.apply_feed_protective_fallback(
                        before,
                        staged,
                        &changes,
                        purely_protective,
                    );
                    return Err(BackendError::CommitUnknown);
                }
                Err(err) => {
                    self.apply_feed_protective_fallback(
                        before,
                        staged,
                        &changes,
                        purely_protective,
                    );
                    return Err(err);
                }
            }
        }
        self.stage_and_apply_feed_protective_fallback(raw_feed, feed, now);
        Err(BackendError::Conflict {
            actual: self.version,
        })
    }

    /// Reconciles an incident detail document and durably commits any watermark,
    /// quarantine, or suppression delta (even when the outcome is `Rejected` or
    /// `Quarantined`).
    ///
    /// Positive detail installations (`ApplyOutcome::Applied`) require ordinary
    /// audit acceptance in `required` mode (even when no durable watermark delta
    /// occurred). If a newer positive detail also supersedes or withdraws
    /// previously cached safety/narrative/unit-history content and required
    /// audit or persistence fails, the superseded cache is immediately
    /// invalidated and its protective watermark is committed independently
    /// without installing unaudited positive additions.
    pub fn apply_detail(
        &mut self,
        detail: IncidentDetail,
        now: OffsetDateTime,
    ) -> StoreResult<ApplyOutcome> {
        if self.degraded {
            return Err(BackendError::CommitUnknown);
        }
        if detail.publisher != self.feed_key.publisher || detail.feed != self.feed_key.feed {
            return Ok(ApplyOutcome::Rejected(format!(
                "detail identity {}/{} does not match durable scope {}/{}",
                detail.publisher, detail.feed, self.feed_key.publisher, self.feed_key.feed
            )));
        }

        let detail_key = IncidentKey::new(&detail.publisher, &detail.feed, &detail.id);
        if let Err(sync_err) = self.sync_from_backend() {
            self.stage_and_apply_detail_protective_fallback(&detail_key, detail, now);
            return Err(sync_err);
        }

        for _ in 0..MAX_CAS_RETRIES {
            let before = self.engine.export_durable_state(&self.feed_key);
            let mut staged = self.engine.clone();
            let outcome = staged.apply_detail(detail.clone(), now);
            let after = staged.export_durable_state(&self.feed_key);

            let is_protective = matches!(
                outcome,
                ApplyOutcome::Quarantined | ApplyOutcome::Rejected(_)
            );
            let is_positive_install = outcome == ApplyOutcome::Applied;
            let supersedes_or_reduces_cache = is_positive_install
                && detail_supersedes_or_reduces_cache(&self.engine, &detail_key, &detail, &staged);

            let mut ev = AuditEvent::new(
                now,
                if is_positive_install {
                    AuditFamily::Read
                } else {
                    AuditFamily::Reconciliation
                },
                match outcome {
                    ApplyOutcome::Quarantined => AuditOperation::CriticalExtensionRejected,
                    ApplyOutcome::Rejected(_) => AuditOperation::DetailSuppressed,
                    ApplyOutcome::Applied => AuditOperation::DetailRead,
                    _ => AuditOperation::DetailRedacted,
                },
                if is_protective {
                    AuditOutcome::ProtectiveApplied
                } else if is_positive_install {
                    AuditOutcome::Succeeded
                } else {
                    AuditOutcome::Rejected
                },
            )
            .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
            .with_incident_id(&detail.id)
            .with_revisions(detail.revision, Some(detail.detail_revision));
            if is_protective {
                ev = ev.mark_protective();
            }

            let Some(changes) = ReceiverChanges::diff(&before, &after) else {
                // No durable watermark delta: positive detail installation MUST
                // still obtain required audit acceptance before installing in memory.
                if is_positive_install {
                    if let Some(am) = &self.audit
                        && let Err(audit_err) = am.record_protected(&ev)
                    {
                        if supersedes_or_reduces_cache {
                            self.engine.details.remove(&detail_key);
                            am.note_protective_audit_gap();
                        }
                        return Err(BackendError::Audit(audit_err));
                    }
                } else if is_protective && let Some(am) = &self.audit {
                    am.record_protective(&ev);
                }
                self.engine = staged;
                return Ok(outcome);
            };

            let audit_events = vec![ev];
            let commit_audit = self.make_commit_audit(&audit_events, is_protective);
            let used_outbox = !matches!(commit_audit, CommitAudit::BestEffort);

            match self
                .backend
                .commit(&self.feed_key, self.version, &changes, commit_audit)
            {
                Ok(receipt) => {
                    self.version = receipt.version;
                    self.engine = staged;
                    self.finish_audit_committed(
                        &audit_events,
                        used_outbox,
                        is_protective,
                        receipt.dropped_audit_events,
                    );
                    return Ok(outcome);
                }
                Err(BackendError::Conflict { .. }) => {
                    if let Err(reload_err) = self.reload() {
                        self.apply_detail_protective_fallback(
                            &detail_key,
                            staged,
                            Some(&changes),
                            is_protective,
                            supersedes_or_reduces_cache,
                        );
                        return Err(reload_err);
                    }
                    continue;
                }
                Err(BackendError::Audit(audit_err)) if !is_protective => {
                    if audit_err == AuditError::Full
                        && let Some(am) = &self.audit
                    {
                        am.note_outbox_full();
                    }
                    // If this newer detail supersedes or withdraws previously
                    // cached safety/narrative/unit-history domains, immediately
                    // invalidate the superseded cache and persist the protective
                    // detail revision watermark WITHOUT installing positive additions.
                    if supersedes_or_reduces_cache {
                        self.engine.details.remove(&detail_key);
                        let prot_events = vec![
                            AuditEvent::new(
                                now,
                                AuditFamily::Reconciliation,
                                AuditOperation::DetailSuppressed,
                                AuditOutcome::ProtectiveApplied,
                            )
                            .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
                            .with_incident_id(&detail.id)
                            .with_revisions(detail.revision, Some(detail.detail_revision))
                            .mark_protective(),
                        ];
                        let prot_audit = self.make_commit_audit(&prot_events, true);
                        let prot_used_outbox = !matches!(prot_audit, CommitAudit::BestEffort);
                        match self.backend.commit(
                            &self.feed_key,
                            self.version,
                            &changes,
                            prot_audit,
                        ) {
                            Ok(receipt) => {
                                self.version = receipt.version;
                                for (id, wm) in &changes.upsert_watermarks {
                                    let ikey = IncidentKey::new(
                                        &self.feed_key.publisher,
                                        &self.feed_key.feed,
                                        id,
                                    );
                                    self.engine.watermarks.insert(ikey, wm.clone());
                                }
                                self.finish_audit_committed(
                                    &prot_events,
                                    prot_used_outbox,
                                    true,
                                    receipt.dropped_audit_events,
                                );
                            }
                            Err(BackendError::Conflict { .. }) => {
                                if let Err(reload_err) = self.reload() {
                                    self.apply_detail_protective_fallback(
                                        &detail_key,
                                        staged,
                                        Some(&changes),
                                        false,
                                        true,
                                    );
                                    return Err(reload_err);
                                }
                                continue;
                            }
                            Err(prot_err) => {
                                self.apply_detail_protective_fallback(
                                    &detail_key,
                                    staged,
                                    Some(&changes),
                                    false,
                                    true,
                                );
                                return Err(prot_err);
                            }
                        }
                    }
                    return Err(BackendError::Audit(audit_err));
                }
                Err(BackendError::CommitUnknown) => {
                    self.degraded = true;
                    self.apply_detail_protective_fallback(
                        &detail_key,
                        staged,
                        Some(&changes),
                        is_protective,
                        supersedes_or_reduces_cache,
                    );
                    return Err(BackendError::CommitUnknown);
                }
                Err(err) => {
                    self.apply_detail_protective_fallback(
                        &detail_key,
                        staged,
                        Some(&changes),
                        is_protective,
                        supersedes_or_reduces_cache,
                    );
                    return Err(err);
                }
            }
        }
        self.stage_and_apply_detail_protective_fallback(&detail_key, detail, now);
        Err(BackendError::Conflict {
            actual: self.version,
        })
    }

    /// Reconciles a fleet resource feed and durably commits any changes.
    pub fn apply_resource_feed(
        &mut self,
        raw_feed: &Value,
        feed: ResourceFeed,
        now: OffsetDateTime,
    ) -> StoreResult<ApplyOutcome> {
        if self.degraded {
            return Err(BackendError::CommitUnknown);
        }
        if feed.publisher != self.feed_key.publisher || feed.feed != self.feed_key.feed {
            return Ok(ApplyOutcome::Rejected(format!(
                "resource feed identity {}/{} does not match durable scope {}/{}",
                feed.publisher, feed.feed, self.feed_key.publisher, self.feed_key.feed
            )));
        }

        if let Err(sync_err) = self.sync_from_backend() {
            self.stage_and_apply_resource_protective_fallback(raw_feed, feed, now);
            return Err(sync_err);
        }

        for _ in 0..MAX_CAS_RETRIES {
            let before = self.engine.export_durable_state(&self.feed_key);
            let mut staged = self.engine.clone();
            let outcome = staged.apply_resource_feed(raw_feed, feed.clone(), now);
            let after = staged.export_durable_state(&self.feed_key);

            let Some(changes) = ReceiverChanges::diff(&before, &after) else {
                self.engine = staged;
                return Ok(outcome);
            };

            let is_quarantine_recovery = matches!(changes.quarantined_feed, Some(None));
            let protective = !is_quarantine_recovery
                && (outcome == ApplyOutcome::Quarantined
                    || (changes.upsert_resources.is_empty()
                        && (!changes.remove_resources.is_empty()
                            || matches!(changes.quarantined_feed, Some(Some(_))))));
            let audit_events = self.build_reconciliation_audit(&outcome, &changes, now, protective);
            let commit_audit = self.make_commit_audit(&audit_events, protective);
            let used_outbox = !matches!(commit_audit, CommitAudit::BestEffort);

            match self
                .backend
                .commit(&self.feed_key, self.version, &changes, commit_audit)
            {
                Ok(receipt) => {
                    self.version = receipt.version;
                    self.engine = staged;
                    self.finish_audit_committed(
                        &audit_events,
                        used_outbox,
                        protective,
                        receipt.dropped_audit_events,
                    );
                    return Ok(outcome);
                }
                Err(BackendError::Conflict { .. }) => {
                    if let Err(reload_err) = self.reload() {
                        self.apply_resource_protective_fallback(
                            before, staged, &changes, protective,
                        );
                        return Err(reload_err);
                    }
                    continue;
                }
                Err(BackendError::Audit(audit_err)) if !protective => {
                    if audit_err == AuditError::Full
                        && let Some(am) = &self.audit
                    {
                        am.note_outbox_full();
                    }
                    // Mixed resource inventory protective precedence: commit
                    // removals, withdrawal watermarks, feed quarantines, and
                    // retired generations independently without installing
                    // unaudited resource additions.
                    if let Some(protective_only) = extract_protective_resource_changes(&changes) {
                        let prot_events = vec![
                            AuditEvent::new(
                                now,
                                AuditFamily::Reconciliation,
                                AuditOperation::DetailSuppressed,
                                AuditOutcome::ProtectiveApplied,
                            )
                            .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
                            .mark_protective(),
                        ];
                        let prot_audit = self.make_commit_audit(&prot_events, true);
                        let prot_used_outbox = !matches!(prot_audit, CommitAudit::BestEffort);
                        match self.backend.commit(
                            &self.feed_key,
                            self.version,
                            &protective_only,
                            prot_audit,
                        ) {
                            Ok(receipt) => {
                                self.version = receipt.version;
                                self.apply_protective_in_memory(before, &protective_only, &[]);
                                self.finish_audit_committed(
                                    &prot_events,
                                    prot_used_outbox,
                                    true,
                                    receipt.dropped_audit_events,
                                );
                            }
                            Err(BackendError::Conflict { .. }) => {
                                if let Err(reload_err) = self.reload() {
                                    self.degraded = true;
                                    self.apply_protective_in_memory(before, &protective_only, &[]);
                                    if let Some(am) = &self.audit {
                                        am.note_protective_audit_gap();
                                    }
                                    return Err(reload_err);
                                }
                                continue;
                            }
                            Err(prot_err) => {
                                self.degraded = true;
                                self.apply_protective_in_memory(before, &protective_only, &[]);
                                if let Some(am) = &self.audit {
                                    am.note_protective_audit_gap();
                                }
                                return Err(prot_err);
                            }
                        }
                    }
                    return Err(BackendError::Audit(audit_err));
                }
                Err(BackendError::CommitUnknown) => {
                    self.degraded = true;
                    self.apply_resource_protective_fallback(before, staged, &changes, protective);
                    return Err(BackendError::CommitUnknown);
                }
                Err(err) => {
                    self.apply_resource_protective_fallback(before, staged, &changes, protective);
                    return Err(err);
                }
            }
        }
        self.stage_and_apply_resource_protective_fallback(raw_feed, feed, now);
        Err(BackendError::Conflict {
            actual: self.version,
        })
    }

    /// Runs a deterministic retention sweep on this receiver feed (protective:
    /// commits even if the audit outbox is saturated). Synchronizes against
    /// external backend commits even when no local retention delta occurs.
    pub fn sweep(
        &mut self,
        now: OffsetDateTime,
        policy: &RetentionPolicy,
        dry_run: bool,
    ) -> StoreResult<SweepReport> {
        if self.degraded {
            return Err(BackendError::CommitUnknown);
        }
        if let Err(sync_err) = self.sync_from_backend() {
            if !dry_run {
                let before = self.engine.export_durable_state(&self.feed_key);
                let mut staged = self.engine.clone();
                let _ = staged.sweep(now, policy, false);
                let after = staged.export_durable_state(&self.feed_key);
                if ReceiverChanges::diff(&before, &after).is_some() {
                    self.degraded = true;
                    self.engine = staged;
                    if let Some(am) = &self.audit {
                        am.note_protective_audit_gap();
                    }
                }
            }
            return Err(sync_err);
        }
        if dry_run {
            let mut preview = self.engine.clone();
            return Ok(preview.sweep(now, policy, true));
        }

        for _ in 0..MAX_CAS_RETRIES {
            let before = self.engine.export_durable_state(&self.feed_key);
            let mut staged = self.engine.clone();
            let report = staged.sweep(now, policy, false);
            let after = staged.export_durable_state(&self.feed_key);

            let Some(changes) = ReceiverChanges::diff(&before, &after) else {
                self.engine = staged;
                return Ok(report);
            };

            let removed = (report.closed_incidents_pruned + report.aged_observations_purged) as u64;
            let audit_events = vec![
                AuditEvent::new(
                    now,
                    AuditFamily::Retention,
                    AuditOperation::RetentionSweep,
                    AuditOutcome::ProtectiveApplied,
                )
                .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
                .with_count(removed)
                .mark_protective(),
            ];
            let commit_audit = self.make_commit_audit(&audit_events, true);
            let used_outbox = !matches!(commit_audit, CommitAudit::BestEffort);
            match self
                .backend
                .commit(&self.feed_key, self.version, &changes, commit_audit)
            {
                Ok(receipt) => {
                    self.version = receipt.version;
                    self.engine = staged;
                    self.finish_audit_committed(
                        &audit_events,
                        used_outbox,
                        true,
                        receipt.dropped_audit_events,
                    );
                    return Ok(report);
                }
                Err(BackendError::Conflict { .. }) => {
                    if let Err(reload_err) = self.reload() {
                        self.apply_always_protective_fallback(staged);
                        return Err(reload_err);
                    }
                    continue;
                }
                Err(BackendError::CommitUnknown) => {
                    self.apply_always_protective_fallback(staged);
                    return Err(BackendError::CommitUnknown);
                }
                Err(err) => {
                    self.apply_always_protective_fallback(staged);
                    return Err(err);
                }
            }
        }
        {
            let before = self.engine.export_durable_state(&self.feed_key);
            let mut staged = self.engine.clone();
            let _ = staged.sweep(now, policy, false);
            let after = staged.export_durable_state(&self.feed_key);
            if ReceiverChanges::diff(&before, &after).is_some() {
                self.apply_always_protective_fallback(staged);
            }
        }
        Err(BackendError::Conflict {
            actual: self.version,
        })
    }

    /// Administratively purges receiver payloads on this feed while preserving
    /// ordering and purge watermarks (protective: commits even if audit outbox
    /// is saturated).
    pub fn purge(
        &mut self,
        incident_id: Option<&str>,
        include_aged_observations: bool,
        now: OffsetDateTime,
        apply: bool,
    ) -> StoreResult<PurgeReport> {
        if self.degraded {
            return Err(BackendError::CommitUnknown);
        }
        if !apply {
            let mut preview = self.engine.clone();
            let count = preview.purge_feed(
                &self.feed_key,
                incident_id,
                include_aged_observations,
                now,
                true,
            );
            return Ok(PurgeReport {
                executed_at: now,
                applied: false,
                role: PurgeRole::Receiver,
                publisher: self.feed_key.publisher.clone(),
                feed: self.feed_key.feed.clone(),
                incidents_affected: count,
                snapshots_cleared: 0,
                feeds_tombstoned: 0,
                staged_generation: None,
            });
        }

        for _ in 0..MAX_CAS_RETRIES {
            let before = self.engine.export_durable_state(&self.feed_key);
            let mut staged = self.engine.clone();
            let count = staged.purge_feed(
                &self.feed_key,
                incident_id,
                include_aged_observations,
                now,
                false,
            );
            let after = staged.export_durable_state(&self.feed_key);

            if let Some(changes) = ReceiverChanges::diff(&before, &after) {
                let mut ev = AuditEvent::new(
                    now,
                    AuditFamily::Retention,
                    AuditOperation::ScopedPurge,
                    AuditOutcome::ProtectiveApplied,
                )
                .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed)
                .with_count(count as u64)
                .mark_protective();
                if let Some(id) = incident_id {
                    ev = ev.with_incident_id(id);
                }
                let audit_events = vec![ev];
                let commit_audit = self.make_commit_audit(&audit_events, true);
                let used_outbox = !matches!(commit_audit, CommitAudit::BestEffort);
                match self
                    .backend
                    .commit(&self.feed_key, self.version, &changes, commit_audit)
                {
                    Ok(receipt) => {
                        self.version = receipt.version;
                        self.engine = staged;
                        self.finish_audit_committed(
                            &audit_events,
                            used_outbox,
                            true,
                            receipt.dropped_audit_events,
                        );
                    }
                    Err(BackendError::Conflict { .. }) => {
                        if let Err(reload_err) = self.reload() {
                            self.apply_always_protective_fallback(staged);
                            return Err(reload_err);
                        }
                        continue;
                    }
                    Err(BackendError::CommitUnknown) => {
                        self.apply_always_protective_fallback(staged);
                        return Err(BackendError::CommitUnknown);
                    }
                    Err(err) => {
                        self.apply_always_protective_fallback(staged);
                        return Err(err);
                    }
                }
            } else {
                self.engine = staged;
            }

            return Ok(PurgeReport {
                executed_at: now,
                applied: true,
                role: PurgeRole::Receiver,
                publisher: self.feed_key.publisher.clone(),
                feed: self.feed_key.feed.clone(),
                incidents_affected: count,
                snapshots_cleared: 0,
                feeds_tombstoned: 0,
                staged_generation: None,
            });
        }
        {
            let before = self.engine.export_durable_state(&self.feed_key);
            let mut staged = self.engine.clone();
            let _ = staged.purge_feed(
                &self.feed_key,
                incident_id,
                include_aged_observations,
                now,
                false,
            );
            let after = staged.export_durable_state(&self.feed_key);
            if ReceiverChanges::diff(&before, &after).is_some() {
                self.apply_always_protective_fallback(staged);
            }
        }
        Err(BackendError::Conflict {
            actual: self.version,
        })
    }

    fn detect_restored_inline_timeline(&self, staged: &ReceiverEngine) -> bool {
        staged.incidents.iter().any(|(k, st)| {
            k.publisher == self.feed_key.publisher
                && k.feed == self.feed_key.feed
                && st.incident.timeline.as_ref().is_some_and(|t| !t.is_empty())
                && self
                    .engine
                    .incidents
                    .get(k)
                    .is_none_or(|cur| cur.incident.timeline != st.incident.timeline)
        })
    }

    fn apply_protective_in_memory(
        &mut self,
        mut before: ReceiverState,
        protective_only: &ReceiverChanges,
        invalidated_ids: &[String],
    ) {
        before.apply_changes(protective_only);
        self.engine.load_durable_state(&self.feed_key, before);
        for id in invalidated_ids {
            let ikey = IncidentKey::new(&self.feed_key.publisher, &self.feed_key.feed, id);
            self.engine.details.remove(&ikey);
        }
    }

    fn apply_always_protective_fallback(&mut self, staged: ReceiverEngine) {
        self.degraded = true;
        self.engine = staged;
        if let Some(am) = &self.audit {
            am.note_protective_audit_gap();
        }
    }

    fn apply_feed_protective_fallback(
        &mut self,
        before: ReceiverState,
        staged: ReceiverEngine,
        changes: &ReceiverChanges,
        purely_protective: bool,
    ) {
        if purely_protective {
            self.apply_always_protective_fallback(staged);
        } else if let Some((protective_only, invalidated_ids)) =
            extract_protective_changes(&before, changes)
        {
            self.degraded = true;
            self.apply_protective_in_memory(before, &protective_only, &invalidated_ids);
            if let Some(am) = &self.audit {
                am.note_protective_audit_gap();
            }
        }
    }

    fn stage_and_apply_feed_protective_fallback(
        &mut self,
        raw_feed: &Value,
        feed: IncidentFeed,
        now: OffsetDateTime,
    ) {
        let before = self.engine.export_durable_state(&self.feed_key);
        let mut staged = self.engine.clone();
        let outcome = staged.apply_feed(raw_feed, feed, now);
        let after = staged.export_durable_state(&self.feed_key);
        if let Some(changes) = ReceiverChanges::diff(&before, &after) {
            let restored_inline = self.detect_restored_inline_timeline(&staged);
            let is_feed_quarantine = matches!(changes.quarantined_feed, Some(Some(_)));
            let is_quarantine_recovery = matches!(changes.quarantined_feed, Some(None))
                || !changes.remove_quarantined_incident_ids.is_empty();
            let purely_protective = !restored_inline
                && !is_quarantine_recovery
                && (outcome == ApplyOutcome::Quarantined
                    || (changes.upsert_incidents.is_empty()
                        && (!changes.remove_incident_ids.is_empty()
                            || !changes.upsert_quarantined_incidents.is_empty()
                            || is_feed_quarantine)));
            self.apply_feed_protective_fallback(before, staged, &changes, purely_protective);
        }
    }

    fn apply_detail_protective_fallback(
        &mut self,
        detail_key: &IncidentKey,
        staged: ReceiverEngine,
        changes: Option<&ReceiverChanges>,
        is_protective: bool,
        supersedes_or_reduces: bool,
    ) {
        if is_protective {
            self.apply_always_protective_fallback(staged);
        } else if supersedes_or_reduces {
            self.degraded = true;
            self.engine.details.remove(detail_key);
            if let Some(ch) = changes {
                for (id, wm) in &ch.upsert_watermarks {
                    let ikey = IncidentKey::new(&self.feed_key.publisher, &self.feed_key.feed, id);
                    self.engine.watermarks.insert(ikey, wm.clone());
                }
            }
            if let Some(am) = &self.audit {
                am.note_protective_audit_gap();
            }
        }
    }

    fn stage_and_apply_detail_protective_fallback(
        &mut self,
        detail_key: &IncidentKey,
        detail: IncidentDetail,
        now: OffsetDateTime,
    ) {
        let before = self.engine.export_durable_state(&self.feed_key);
        let mut staged = self.engine.clone();
        let outcome = staged.apply_detail(detail.clone(), now);
        let after = staged.export_durable_state(&self.feed_key);
        let is_protective = matches!(
            outcome,
            ApplyOutcome::Quarantined | ApplyOutcome::Rejected(_)
        );
        let supersedes_or_reduces = outcome == ApplyOutcome::Applied
            && detail_supersedes_or_reduces_cache(&self.engine, detail_key, &detail, &staged);
        let changes = ReceiverChanges::diff(&before, &after);
        self.apply_detail_protective_fallback(
            detail_key,
            staged,
            changes.as_ref(),
            is_protective,
            supersedes_or_reduces,
        );
    }

    fn apply_resource_protective_fallback(
        &mut self,
        before: ReceiverState,
        staged: ReceiverEngine,
        changes: &ReceiverChanges,
        protective: bool,
    ) {
        if protective {
            self.apply_always_protective_fallback(staged);
        } else if let Some(protective_only) = extract_protective_resource_changes(changes) {
            self.degraded = true;
            self.apply_protective_in_memory(before, &protective_only, &[]);
            if let Some(am) = &self.audit {
                am.note_protective_audit_gap();
            }
        }
    }

    fn stage_and_apply_resource_protective_fallback(
        &mut self,
        raw_feed: &Value,
        feed: ResourceFeed,
        now: OffsetDateTime,
    ) {
        let before = self.engine.export_durable_state(&self.feed_key);
        let mut staged = self.engine.clone();
        let outcome = staged.apply_resource_feed(raw_feed, feed, now);
        let after = staged.export_durable_state(&self.feed_key);
        if let Some(changes) = ReceiverChanges::diff(&before, &after) {
            let is_quarantine_recovery = matches!(changes.quarantined_feed, Some(None));
            let protective = !is_quarantine_recovery
                && (outcome == ApplyOutcome::Quarantined
                    || (changes.upsert_resources.is_empty()
                        && (!changes.remove_resources.is_empty()
                            || matches!(changes.quarantined_feed, Some(Some(_))))));
            self.apply_resource_protective_fallback(before, staged, &changes, protective);
        }
    }

    fn make_commit_audit<'a>(&self, events: &'a [AuditEvent], protective: bool) -> CommitAudit<'a> {
        match &self.audit {
            Some(am) => am.commit_audit(events, protective),
            None => CommitAudit::BestEffort,
        }
    }

    fn finish_audit_committed(
        &self,
        events: &[AuditEvent],
        used_outbox: bool,
        protective: bool,
        dropped_audit_events: u64,
    ) {
        if let Some(am) = &self.audit {
            am.finish_committed_mutation(events, used_outbox, protective, dropped_audit_events);
        }
    }

    fn build_reconciliation_audit(
        &self,
        outcome: &ApplyOutcome,
        changes: &ReceiverChanges,
        now: OffsetDateTime,
        protective: bool,
    ) -> Vec<AuditEvent> {
        let (op, out) = match outcome {
            ApplyOutcome::Quarantined => (
                if matches!(changes.quarantined_feed, Some(Some(_))) {
                    AuditOperation::FeedQuarantined
                } else {
                    AuditOperation::IncidentQuarantined
                },
                AuditOutcome::ProtectiveApplied,
            ),
            ApplyOutcome::ProtocolError(_) => {
                (AuditOperation::ConflictingReplay, AuditOutcome::Rejected)
            }
            ApplyOutcome::Rejected(_) => (AuditOperation::DetailSuppressed, AuditOutcome::Rejected),
            _ => (
                if matches!(changes.quarantined_feed, Some(None))
                    || !changes.remove_quarantined_incident_ids.is_empty()
                {
                    AuditOperation::QuarantineRecovered
                } else if protective {
                    AuditOperation::DetailRedacted
                } else {
                    AuditOperation::FeedRead
                },
                if protective {
                    AuditOutcome::ProtectiveApplied
                } else {
                    AuditOutcome::Succeeded
                },
            ),
        };
        let mut ev = AuditEvent::new(now, AuditFamily::Reconciliation, op, out)
            .with_feed_scope(&self.feed_key.publisher, &self.feed_key.feed);
        if protective {
            ev = ev.mark_protective();
        }
        vec![ev]
    }
}

fn detail_supersedes_or_reduces_cache(
    engine: &ReceiverEngine,
    key: &IncidentKey,
    incoming: &IncidentDetail,
    staged: &ReceiverEngine,
) -> bool {
    let Some(cached) = engine.details.get(key) else {
        return false;
    };
    if incoming.detail_revision > cached.detail_revision {
        return true;
    }
    let Some(next) = staged.details.get(key) else {
        return true;
    };
    if (!cached.safety_suppressed && next.safety_suppressed)
        || (!cached.notes_suppressed && next.notes_suppressed)
        || (!cached.unit_history_suppressed && next.unit_history_suppressed)
    {
        return true;
    }
    let prev_active_safety = cached.detail.safety.as_ref().map_or(0, |s| {
        s.reports
            .iter()
            .filter(|r| r.withdrawn_at.is_none())
            .count()
    });
    let next_active_safety = next.detail.safety.as_ref().map_or(0, |s| {
        s.reports
            .iter()
            .filter(|r| r.withdrawn_at.is_none())
            .count()
    });
    if next_active_safety < prev_active_safety {
        return true;
    }
    if next.detail.timeline.len() < cached.detail.timeline.len() {
        return true;
    }
    false
}

fn tighten_location(
    before: &mut crate::model::Location,
    after: &crate::model::Location,
    location_quality_withheld: bool,
    location_quality_tightened: bool,
) -> bool {
    let mut reduced = false;
    let withheld = location_quality_withheld
        || after.availability == Some(crate::model::LocationAvailability::Withheld);
    let unknown_clears_concrete = after.availability
        == Some(crate::model::LocationAvailability::Unknown)
        && (before.text.is_some()
            || before.place_name.is_some()
            || before.civic.is_some()
            || !before.cross_streets.is_empty()
            || before.detail.is_some()
            || before.point.is_some());

    if withheld || unknown_clears_concrete {
        let target_avail = if withheld {
            Some(crate::model::LocationAvailability::Withheld)
        } else {
            after.availability
        };
        let cleared = crate::model::Location {
            text: None,
            place_name: None,
            civic: None,
            cross_streets: Vec::new(),
            detail: None,
            point: None,
            availability: target_avail,
        };
        if *before != cleared {
            *before = cleared;
            return true;
        }
        return false;
    }

    if before.text.is_some()
        && (after.text.is_none() || (location_quality_tightened && before.text != after.text))
    {
        before.text = None;
        reduced = true;
    }
    if before.place_name.is_some()
        && (after.place_name.is_none()
            || (location_quality_tightened && before.place_name != after.place_name))
    {
        before.place_name = None;
        reduced = true;
    }
    if before.detail.is_some()
        && (after.detail.is_none() || (location_quality_tightened && before.detail != after.detail))
    {
        before.detail = None;
        reduced = true;
    }
    if !before.cross_streets.is_empty() {
        let after_cs: BTreeSet<&str> = after.cross_streets.iter().map(String::as_str).collect();
        let orig = before.cross_streets.len();
        before
            .cross_streets
            .retain(|s| after_cs.contains(s.as_str()));
        if before.cross_streets.len() != orig {
            reduced = true;
        }
    }
    match (&mut before.civic, &after.civic) {
        (Some(_), None) => {
            before.civic = None;
            reduced = true;
        }
        (Some(bc), Some(ac)) => {
            macro_rules! drop_opt {
                ($field:ident) => {
                    if bc.$field.is_some()
                        && (ac.$field.is_none()
                            || (location_quality_tightened && bc.$field != ac.$field))
                    {
                        bc.$field = None;
                        reduced = true;
                    }
                };
            }
            drop_opt!(country);
            drop_opt!(state);
            drop_opt!(county);
            drop_opt!(city);
            drop_opt!(postal_code);
            drop_opt!(house_number);
            drop_opt!(house_number_suffix);
            drop_opt!(prefix_direction);
            drop_opt!(street);
            drop_opt!(street_type);
            drop_opt!(post_direction);
            drop_opt!(building);
            drop_opt!(floor);
            drop_opt!(unit);
        }
        _ => {}
    }
    match (&mut before.point, &after.point) {
        (Some(_), None) => {
            before.point = None;
            reduced = true;
        }
        (Some(bp), Some(ap)) => {
            if location_quality_tightened && bp != ap {
                before.point = None;
                reduced = true;
            } else {
                if bp.altitude_m.is_some() && ap.altitude_m.is_none() {
                    bp.altitude_m = None;
                    bp.vertical_ref = None;
                    reduced = true;
                }
                if bp.uncertainty_m.is_some() && ap.uncertainty_m.is_none() {
                    bp.uncertainty_m = None;
                    reduced = true;
                }
                if bp.method.is_some() && ap.method.is_none() {
                    bp.method = None;
                    reduced = true;
                }
                if bp.observed_at.is_some() && ap.observed_at.is_none() {
                    bp.observed_at = None;
                    reduced = true;
                }
            }
        }
        _ => {}
    }
    reduced
}

fn axis_explicitly_restricted(
    before: Option<&crate::model::QualityAxis>,
    after: Option<&crate::model::QualityAxis>,
) -> bool {
    let Some(b) = before else {
        return false;
    };
    if !matches!(
        b.disclosure,
        DisclosureLevel::Withheld | DisclosureLevel::Filtered
    ) {
        return false;
    }
    after.is_some_and(|a| a.disclosure.rank() <= b.disclosure.rank())
}

/// Returns `true` when ANY restriction already in force on `before` remains in
/// force on `after`, regardless of whether an unrelated domain expands in
/// `after`. Used when a prior `redacted_revision` fence exists so repeated
/// redactions (including radio-channel removals and mixed expansions) continue
/// advancing the fence against delayed older revisions.
fn maintains_existing_restriction(
    before: &DurableIncidentRecord,
    after: &DurableIncidentRecord,
) -> bool {
    let bi = &before.incident;
    let ai = &after.incident;

    axis_explicitly_restricted(bi.quality.notes.as_ref(), ai.quality.notes.as_ref())
        || axis_explicitly_restricted(
            bi.quality.unit_history.as_ref(),
            ai.quality.unit_history.as_ref(),
        )
        || axis_explicitly_restricted(bi.quality.safety.as_ref(), ai.quality.safety.as_ref())
        || axis_explicitly_restricted(bi.quality.units.as_ref(), ai.quality.units.as_ref())
        || axis_explicitly_restricted(bi.quality.location.as_ref(), ai.quality.location.as_ref())
        || (bi.location.availability == Some(crate::model::LocationAvailability::Withheld)
            && ai.location.availability == Some(crate::model::LocationAvailability::Withheld))
        || match (&bi.units, &ai.units) {
            (None, None) => true,
            (Some(bu), Some(au)) => {
                let before_ids: BTreeSet<&str> =
                    bu.iter().map(|u| u.assignment_id.as_str()).collect();
                au.iter()
                    .all(|u| before_ids.contains(u.assignment_id.as_str()))
            }
            _ => false,
        }
        || (bi.radio_channel.is_none() && ai.radio_channel.is_none())
        || bi.serving_agencies.iter().any(|bsa| {
            bsa.radio_channel.is_none()
                && !ai
                    .serving_agencies
                    .iter()
                    .any(|asa| asa.agency == bsa.agency && asa.radio_channel.is_some())
        })
        || (bi.safety_report_available != Some(true) && ai.safety_report_available != Some(true))
}

fn extract_protective_resource_changes(changes: &ReceiverChanges) -> Option<ReceiverChanges> {
    let feed_quarantine = match &changes.quarantined_feed {
        Some(Some(qf)) => Some(Some(qf.clone())),
        _ => None,
    };
    let has_protective = feed_quarantine.is_some()
        || !changes.add_retired_generations.is_empty()
        || !changes.remove_resources.is_empty();
    if !has_protective {
        return None;
    }
    let removed_res: BTreeSet<&ResourceKey> = changes.remove_resources.iter().collect();
    let protective_res_wms: Vec<(ResourceKey, ResourceWatermark)> = changes
        .upsert_resource_watermarks
        .iter()
        .filter(|(k, _)| removed_res.contains(k))
        .cloned()
        .collect();
    Some(ReceiverChanges {
        feed_meta: None,
        quarantined_feed: feed_quarantine,
        add_retired_generations: changes.add_retired_generations.clone(),
        upsert_incidents: Vec::new(),
        remove_incident_ids: Vec::new(),
        upsert_watermarks: Vec::new(),
        remove_watermark_ids: Vec::new(),
        upsert_quarantined_incidents: Vec::new(),
        remove_quarantined_incident_ids: Vec::new(),
        upsert_resources: Vec::new(),
        remove_resources: changes.remove_resources.clone(),
        upsert_resource_watermarks: protective_res_wms,
        remove_resource_watermarks: Vec::new(),
        protocol_errors: changes.protocol_errors,
        critical_rejections: changes.critical_rejections,
    })
}

fn tighten_quality_axis(
    before: &mut Option<crate::model::QualityAxis>,
    after: Option<&crate::model::QualityAxis>,
) -> bool {
    let before_rank = before
        .as_ref()
        .map(|q| q.disclosure)
        .unwrap_or(DisclosureLevel::Unknown)
        .rank();
    let after_disc = after
        .map(|q| q.disclosure)
        .unwrap_or(DisclosureLevel::Unknown);
    if after_disc.rank() < before_rank {
        if let Some(q) = before.as_mut() {
            q.disclosure = after_disc;
        } else if let Some(aq) = after {
            *before = Some(aq.clone());
        }
        return true;
    }
    false
}

/// Extracts ONLY protective effects from a mixed `ReceiverChanges` delta:
/// - feed-level quarantine (`Some(Some(_))`, NEVER recovery `Some(None)`),
/// - retired generations,
/// - incident and resource removals,
/// - incident quarantines,
/// - same-incident disclosure reductions (withholding/tightening `notes`,
///   `unit_history`, `safety`, `units`), unit removals, radio-channel removal,
///   safety-availability removal, and `detailRevision` cache invalidations
///   applied strictly to the pre-existing `before` record so NO unaudited
///   positive fields enter durable storage!
///
/// Returns `(protective_changes, incident_ids_requiring_detail_invalidation)`.
fn extract_protective_changes(
    before: &ReceiverState,
    changes: &ReceiverChanges,
) -> Option<(ReceiverChanges, Vec<String>)> {
    let feed_quarantine = match &changes.quarantined_feed {
        Some(Some(qf)) => Some(Some(qf.clone())),
        _ => None,
    };

    let mut redacted_upserts = Vec::new();
    let mut protective_watermarks: BTreeMap<String, IncidentWatermark> = BTreeMap::new();
    let mut invalidated_ids: Vec<String> = Vec::new();

    // Collect protective watermarks for removed/quarantined incidents.
    let removed_or_q: BTreeSet<&str> = changes
        .remove_incident_ids
        .iter()
        .map(String::as_str)
        .chain(
            changes
                .upsert_quarantined_incidents
                .iter()
                .map(|(id, _)| id.as_str()),
        )
        .collect();
    for (id, wm) in &changes.upsert_watermarks {
        if removed_or_q.contains(id.as_str()) {
            protective_watermarks.insert(id.clone(), wm.clone());
        }
    }
    for id in &removed_or_q {
        invalidated_ids.push((*id).to_owned());
    }

    // Inspect same-incident upserts for protective disclosure reductions or
    // sensitive-field removals / detail cache invalidations.
    for after_rec in &changes.upsert_incidents {
        let Some(before_rec) = before.incidents.get(&after_rec.incident_id) else {
            continue;
        };
        let mut redacted = before_rec.clone();
        let mut reduced = false;

        if tighten_quality_axis(
            &mut redacted.incident.quality.notes,
            after_rec.incident.quality.notes.as_ref(),
        ) {
            reduced = true;
        }
        if tighten_quality_axis(
            &mut redacted.incident.quality.unit_history,
            after_rec.incident.quality.unit_history.as_ref(),
        ) {
            reduced = true;
        }
        if tighten_quality_axis(
            &mut redacted.incident.quality.safety,
            after_rec.incident.quality.safety.as_ref(),
        ) {
            reduced = true;
        }
        if tighten_quality_axis(
            &mut redacted.incident.quality.units,
            after_rec.incident.quality.units.as_ref(),
        ) {
            reduced = true;
        }
        let loc_tightened = tighten_quality_axis(
            &mut redacted.incident.quality.location,
            after_rec.incident.quality.location.as_ref(),
        );
        if loc_tightened {
            reduced = true;
        }

        // Location disclosure tightening (`full -> filtered` clearing superseded
        // exact fields), withdrawal (`availability = "withheld"`), or partial
        // civic/point field removal.
        let loc_withheld = redacted
            .incident
            .quality
            .location
            .as_ref()
            .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        if tighten_location(
            &mut redacted.incident.location,
            &after_rec.incident.location,
            loc_withheld,
            loc_tightened,
        ) {
            reduced = true;
        }

        // Units withheld or specific assignments removed.
        let units_withheld = redacted
            .incident
            .quality
            .units
            .as_ref()
            .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        if units_withheld || after_rec.incident.units.is_none() {
            if redacted.incident.units.take().is_some() {
                reduced = true;
            }
        } else if let (Some(before_units), Some(after_units)) = (
            redacted.incident.units.as_mut(),
            after_rec.incident.units.as_ref(),
        ) {
            let after_assigns: BTreeSet<&str> = after_units
                .iter()
                .map(|u| u.assignment_id.as_str())
                .collect();
            let orig_len = before_units.len();
            before_units.retain(|u| after_assigns.contains(u.assignment_id.as_str()));
            if before_units.len() != orig_len {
                reduced = true;
            }
        }

        // Radio channel removed (incident-level or per-serving-agency).
        if redacted.incident.radio_channel.is_some() && after_rec.incident.radio_channel.is_none() {
            redacted.incident.radio_channel = None;
            reduced = true;
        }
        for sa in &mut redacted.incident.serving_agencies {
            if sa.radio_channel.is_some() {
                let still_has_radio = after_rec
                    .incident
                    .serving_agencies
                    .iter()
                    .any(|asa| asa.agency == sa.agency && asa.radio_channel.is_some());
                if !still_has_radio {
                    sa.radio_channel = None;
                    reduced = true;
                }
            }
        }

        // Safety report availability withdrawn.
        if redacted.incident.safety_report_available == Some(true)
            && after_rec.incident.safety_report_available != Some(true)
        {
            redacted.incident.safety_report_available = None;
            reduced = true;
        }

        // Detail revision advanced or withdrawn (invalidates cached detail).
        let detail_invalidated = match (
            before_rec.incident.detail_revision,
            after_rec.incident.detail_revision,
        ) {
            (Some(b), Some(a)) if a > b => true,
            (Some(_), None) => true,
            (None, Some(_)) => true,
            _ => false,
        };
        if detail_invalidated {
            redacted.incident.detail_revision = after_rec.incident.detail_revision;
            reduced = true;
        }

        let advances_existing_fence = before
            .watermarks
            .get(&after_rec.incident_id)
            .and_then(|w| w.redacted_revision)
            .is_some_and(|prev_r| {
                after_rec.raw_revision > prev_r
                    && maintains_existing_restriction(before_rec, after_rec)
            });

        if reduced {
            scrub_incident_inline_timeline(&mut redacted.incident);
            scrub_incident_for_durable_storage(&mut redacted.incident);
            // Update stored hash so replaying the older unredacted revision
            // fails equal-revision hash comparison instead of restoring data.
            redacted.raw_wire_sha256 = canonical_struct_sha256(&redacted.incident);
            redacted_upserts.push(redacted);
            invalidated_ids.push(after_rec.incident_id.clone());
        }

        if reduced || advances_existing_fence {
            // Advance protective detail/rejection watermarks AND record
            // `redacted_revision = max(prev, after_rec.raw_revision)` while
            // keeping `max_revision` at `before`'s level so:
            // - delayed intermediate older revisions (`rev < after_rec.raw_revision`)
            //   CANNOT undo this redaction (including repeated redactions!)
            //   after audit recovers; and
            // - full positive updates from `after_rec.raw_revision` (or newer)
            //   can still apply cleanly once audit recovers.
            let mut prot_wm = before
                .watermarks
                .get(&after_rec.incident_id)
                .cloned()
                .unwrap_or(IncidentWatermark {
                    max_revision: before_rec.raw_revision,
                    redacted_revision: None,
                    max_detail_revision: before_rec.incident.detail_revision,
                    rejected_detail_revision: None,
                    purged_revision: None,
                    ever_worked: false,
                    terminal_closed: false,
                    first_terminal_at: None,
                });
            prot_wm.redacted_revision = Some(
                prot_wm
                    .redacted_revision
                    .map_or(after_rec.raw_revision, |prev| {
                        prev.max(after_rec.raw_revision)
                    }),
            );
            if let Some((_, after_wm)) = changes
                .upsert_watermarks
                .iter()
                .find(|(id, _)| id == &after_rec.incident_id)
            {
                if let Some(a_drev) = after_wm.max_detail_revision
                    && prot_wm.max_detail_revision.is_none_or(|b| a_drev > b)
                {
                    prot_wm.max_detail_revision = Some(a_drev);
                }
                if let Some(a_rej) = after_wm.rejected_detail_revision
                    && prot_wm.rejected_detail_revision.is_none_or(|b| a_rej > b)
                {
                    prot_wm.rejected_detail_revision = Some(a_rej);
                }
            }
            protective_watermarks.insert(after_rec.incident_id.clone(), prot_wm);
        }
    }

    let has_protective = feed_quarantine.is_some()
        || !changes.add_retired_generations.is_empty()
        || !changes.remove_incident_ids.is_empty()
        || !changes.upsert_quarantined_incidents.is_empty()
        || !changes.remove_resources.is_empty()
        || !redacted_upserts.is_empty()
        || !protective_watermarks.is_empty();
    if !has_protective {
        return None;
    }

    let removed_res: BTreeSet<&ResourceKey> = changes.remove_resources.iter().collect();
    let protective_res_wms: Vec<(ResourceKey, ResourceWatermark)> = changes
        .upsert_resource_watermarks
        .iter()
        .filter(|(k, _)| removed_res.contains(k))
        .cloned()
        .collect();

    Some((
        ReceiverChanges {
            feed_meta: None,
            quarantined_feed: feed_quarantine,
            add_retired_generations: changes.add_retired_generations.clone(),
            upsert_incidents: redacted_upserts,
            remove_incident_ids: changes.remove_incident_ids.clone(),
            upsert_watermarks: protective_watermarks.into_iter().collect(),
            remove_watermark_ids: Vec::new(),
            upsert_quarantined_incidents: changes.upsert_quarantined_incidents.clone(),
            remove_quarantined_incident_ids: Vec::new(),
            upsert_resources: Vec::new(),
            remove_resources: changes.remove_resources.clone(),
            upsert_resource_watermarks: protective_res_wms,
            remove_resource_watermarks: Vec::new(),
            protocol_errors: changes.protocol_errors,
            critical_rejections: changes.critical_rejections,
        },
        invalidated_ids,
    ))
}
