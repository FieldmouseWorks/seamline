//! Explicit retention policies, deterministic sweep reports, and scoped
//! administrative purge plans for `SIX` v0.1 stores.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::receiver::FeedKey;

/// Default periodic retention sweep cadence in seconds.
pub const DEFAULT_RETENTION_SWEEP_SECONDS: u64 = 60;
/// Maximum permitted retention sweep interval (24 hours).
pub const MAX_RETENTION_SWEEP_SECONDS: u64 = 86_400;
/// Maximum permitted retention duration (365 days).
pub const MAX_RETENTION_DURATION_SECONDS: i64 = 365 * 86_400;

/// Retention policy governing deterministic sweeps across receiver, publisher,
/// and exchange stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionPolicy {
    /// Periodic sweep cadence in seconds (default: 60s).
    #[serde(default = "default_sweep_seconds")]
    pub sweep_seconds: u64,
    /// Automatically purge dispatch-only observations once aged past
    /// `observation_age_seconds` (default: false; aging never infers closure).
    #[serde(default)]
    pub purge_aged_observations: bool,
    /// Optional exchange payload expiry in seconds. When set, live exchange
    /// payloads older than this threshold transition to metadata-only fenced
    /// tombstones. `None` preserves existing indefinite retention.
    #[serde(default)]
    pub exchange_payload_seconds: Option<i64>,
    /// Closed/cancelled incident retention window in seconds (default: 1800s / 30m).
    #[serde(default = "default_closed_retention_seconds")]
    pub closed_retention_seconds: i64,
    /// Dispatch-only observation aging threshold in seconds (default: 3600s / 60m).
    #[serde(default = "default_observation_age_seconds")]
    pub observation_age_seconds: i64,
}

const fn default_sweep_seconds() -> u64 {
    DEFAULT_RETENTION_SWEEP_SECONDS
}

const fn default_closed_retention_seconds() -> i64 {
    1800
}

const fn default_observation_age_seconds() -> i64 {
    3600
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            sweep_seconds: default_sweep_seconds(),
            purge_aged_observations: false,
            exchange_payload_seconds: None,
            closed_retention_seconds: default_closed_retention_seconds(),
            observation_age_seconds: default_observation_age_seconds(),
        }
    }
}

/// Deterministic summary produced by a retention sweep (live or `--dry-run`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepReport {
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
    pub dry_run: bool,
    pub closed_incidents_pruned: usize,
    pub aged_observations_flagged: usize,
    pub aged_observations_purged: usize,
    pub details_cleared: usize,
    pub exchange_feeds_tombstoned: usize,
    pub publisher_snapshots_pruned: usize,
}

impl SweepReport {
    pub fn empty(checked_at: OffsetDateTime, dry_run: bool) -> Self {
        Self {
            checked_at,
            dry_run,
            closed_incidents_pruned: 0,
            aged_observations_flagged: 0,
            aged_observations_purged: 0,
            details_cleared: 0,
            exchange_feeds_tombstoned: 0,
            publisher_snapshots_pruned: 0,
        }
    }

    pub fn any_mutation(&self) -> bool {
        self.closed_incidents_pruned > 0
            || self.aged_observations_purged > 0
            || self.details_cleared > 0
            || self.exchange_feeds_tombstoned > 0
            || self.publisher_snapshots_pruned > 0
    }
}

/// Target role for explicit administrative purge commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PurgeRole {
    Receiver,
    Publisher,
    Exchange,
}

/// Explicit scope for an administrative purge operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PurgeScope {
    /// Purge active/closed payloads on one receiver feed (or one incident),
    /// preserving ordering and purge watermarks to prevent stale replay.
    Receiver {
        feed: FeedKey,
        incident_id: Option<String>,
        include_aged_observations: bool,
    },
    /// Coordinated publisher observation purge: clears retained canonical
    /// observation snapshots and stages a fresh generation (`next_sequence = 0`)
    /// while preserving canonical identities and revision watermarks.
    PublisherObservations { feed: FeedKey },
    /// Tombstone an exchange feed payload while preserving generation,
    /// sequence, and retired-generation fences.
    ExchangePayload { feed: FeedKey },
}

/// Dry-run plan or applied outcome of a scoped administrative purge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeReport {
    #[serde(with = "time::serde::rfc3339")]
    pub executed_at: OffsetDateTime,
    pub applied: bool,
    pub role: PurgeRole,
    pub publisher: String,
    pub feed: String,
    pub incidents_affected: usize,
    pub snapshots_cleared: usize,
    pub feeds_tombstoned: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_generation: Option<String>,
}
