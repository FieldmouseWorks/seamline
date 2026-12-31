//! Production `SIX` v0.1 reconciliation engine, durable checkpointing,
//! independent three-clock freshness tracking, dynamic safety evaluation,
//! and three-bucket operational views.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use crate::model::{
    ClosureCapability, Coverage, Discipline, DisclosureLevel, FleetResource, Incident,
    IncidentDetail, IncidentFeed, QueueState, ResourceFeed, SceneStatus, SourceMode, TimelineKind,
    parse_incident_detail, parse_incident_feed, parse_resource_feed,
};
use crate::storage::{StorageError, atomic_write_json_bounded, read_optional_json};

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
struct IncidentWatermark {
    max_revision: i64,
    max_detail_revision: Option<i64>,
    /// Exclusive lower bound for detail revisions rejected due to unknown critical
    /// extensions (checked with `detail_rev <= rejected_detail_revision`, no `+ 1` overflow).
    rejected_detail_revision: Option<i64>,
    /// Highest incident revision explicitly purged/pruned from active display
    /// (aged observation purge or expired closed retention); reinstating the
    /// incident requires a strictly newer revision (`rev > purged_revision`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    purged_revision: Option<i64>,
    ever_worked: bool,
    terminal_closed: bool,
    /// First accepted terminal transition timestamp; never extended by heartbeats
    /// or restarts so `recently_closed` retention remains strictly bounded.
    #[serde(with = "time::serde::rfc3339::option")]
    first_terminal_at: Option<OffsetDateTime>,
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
struct QuarantinedFeed {
    generation: String,
    sequence: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ResourceMeta {
    feed_key: FeedKey,
    raw_revision: i64,
    raw_wire_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ResourceWatermark {
    max_revision: i64,
    last_wire_sha256: String,
    withdrawn: bool,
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

    /// Atomically persists durable receiver state with `0o600` permissions,
    /// stripping inline narrative remarks from stored incidents, excluding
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
                if let Some(tl) = cloned.incident.timeline.as_mut() {
                    tl.retain(|ev| ev.kind != TimelineKind::Remark);
                    if tl.is_empty() {
                        cloned.incident.timeline = None;
                    }
                }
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

            // Check persistent revision & purge watermarks BEFORE quarantine/detail
            // changes so a stale or already-purged revision cannot re-quarantine or
            // reinstate an incident, while preserving complete-roster presence bookkeeping.
            if self.watermarks.get(&key).is_some_and(|wm| {
                rev < wm.max_revision || wm.purged_revision.is_some_and(|p| rev <= p)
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

        // Detail MUST match the current authorized incident revision.
        if detail.revision != roster.raw_revision {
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

        let notes_suppressed = !domain_allowed(
            incident_disclosure(&roster.incident, Domain::Notes),
            detail_disclosure(&detail, Domain::Notes),
        );
        let unit_history_suppressed = !domain_allowed(
            incident_disclosure(&roster.incident, Domain::UnitHistory),
            detail_disclosure(&detail, Domain::UnitHistory),
        );
        let safety_suppressed = !domain_allowed(
            incident_disclosure(&roster.incident, Domain::Safety),
            detail_disclosure(&detail, Domain::Safety),
        );

        let supersedes_cache = self
            .details
            .get(&key)
            .is_some_and(|c| detail_rev > c.detail_revision);
        let rejected_only_by_withholding = [Domain::Notes, Domain::UnitHistory, Domain::Safety]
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

#[derive(Clone, Copy)]
enum Domain {
    Notes,
    UnitHistory,
    Safety,
}

fn incident_disclosure(inc: &Incident, dom: Domain) -> Option<DisclosureLevel> {
    match dom {
        Domain::Notes => inc.quality.notes.as_ref().map(|q| q.disclosure),
        Domain::UnitHistory => inc.quality.unit_history.as_ref().map(|q| q.disclosure),
        Domain::Safety => inc.quality.safety.as_ref().map(|q| q.disclosure),
    }
}

fn detail_disclosure(det: &IncidentDetail, dom: Domain) -> Option<DisclosureLevel> {
    match dom {
        Domain::Notes => det.quality.notes.as_ref().map(|q| q.disclosure),
        Domain::UnitHistory => det.quality.unit_history.as_ref().map(|q| q.disclosure),
        Domain::Safety => det.quality.safety.as_ref().map(|q| q.disclosure),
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

fn scrub_incident_inline_timeline(inc: &mut Incident) {
    let notes_withheld = incident_disclosure(inc, Domain::Notes) == Some(DisclosureLevel::Withheld);
    let uh_withheld =
        incident_disclosure(inc, Domain::UnitHistory) == Some(DisclosureLevel::Withheld);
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
