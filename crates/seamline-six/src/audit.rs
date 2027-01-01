//! Structured, PII-free operational audit contracts, transactional outbox
//! delivery, and local durable JSONL audit journal.
//!
//! By construction, [`AuditEvent`] uses closed enums and opaque identifiers
//! only — it cannot carry incident narratives, civic addresses, unit callsigns,
//! raw local CAD incident numbers, document payloads, HTTP headers, URLs,
//! credentials, token hashes, or arbitrary error strings.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

/// Default maximum pending events in a durable [`AuditOutbox`].
pub const DEFAULT_AUDIT_OUTBOX_MAX_EVENTS: usize = 10_000;
/// Default maximum pending serialized bytes in a durable [`AuditOutbox`] (16 MiB).
pub const DEFAULT_AUDIT_OUTBOX_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Upper safety ceiling for configured outbox max events.
pub const MAX_AUDIT_OUTBOX_EVENTS_LIMIT: usize = 1_000_000;
/// Upper safety ceiling for configured outbox max bytes (256 MiB).
pub const MAX_AUDIT_OUTBOX_BYTES_LIMIT: usize = 256 * 1024 * 1024;

/// Stable unique identifier for one audit event, enabling idempotent
/// at-least-once delivery and receiver-side deduplication.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuditEventId(pub String);

impl AuditEventId {
    pub fn generate() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AuditEventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Closed audit event family vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditFamily {
    Authentication,
    Read,
    Publication,
    Reconciliation,
    Retention,
    Administration,
}

/// Closed audit operation vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOperation {
    // Authentication & trust lifecycle
    TlsAccepted,
    TlsRejected,
    AuthDenied,
    CredentialReload,
    GrantReload,

    // Read operations
    DiscoveryRead,
    FeedRead,
    DetailRead,
    EidoRead,
    NotModifiedRead,

    // Publication operations
    FeedCreate,
    FeedReplace,
    GenerationReset,
    PreconditionFailed,
    InvalidGeneration,
    PolicyRejected,
    UncertainCommit,
    ObservationPublished,
    RosterPublished,
    IdentityAllocated,

    // Reconciliation operations
    FeedQuarantined,
    IncidentQuarantined,
    QuarantineRecovered,
    ConflictingReplay,
    CriticalExtensionRejected,
    DetailRedacted,
    DetailSuppressed,

    // Retention operations
    RetentionSweep,
    ScopedPurge,
    ObservationPurgeReset,
    FeedTombstoned,
    FeedReactivated,

    // Administration & health
    PolicyChanged,
    BackendDegraded,
    BackendRecovered,
    OutboxSaturated,
    AuditDeliveryFailed,
}

/// Closed audit outcome vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Succeeded,
    Denied,
    Rejected,
    Failed,
    Degraded,
    ProtectiveApplied,
}

/// Configured audit enforcement mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    /// Permit operations after audit failure while recording health counters.
    #[default]
    BestEffort,
    /// Require durable local acceptance before releasing protected reads or
    /// committing protected mutations. Protective actions still proceed.
    Required,
}

/// Bounded capacity settings for a durable [`AuditOutbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditOutboxLimits {
    pub max_events: usize,
    pub max_bytes: usize,
}

impl Default for AuditOutboxLimits {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_AUDIT_OUTBOX_MAX_EVENTS,
            max_bytes: DEFAULT_AUDIT_OUTBOX_MAX_BYTES,
        }
    }
}

/// Structured, PII-free audit event record.
///
/// Only UTC timestamps, closed enums, numeric metadata, and validated opaque
/// protocol identifiers (`principal_id`, `publisher`, `feed`, opaque canonical
/// `incident_id`, UUID `generation`) are representable on both construction
/// and deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawAuditEvent", rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: AuditEventId,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub family: AuditFamily,
    pub operation: AuditOperation,
    pub outcome: AuditOutcome,
    /// Opaque principal identifier (64-char lowercase leaf cert SHA-256 hex or `"local-operator"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    /// Approved publisher DNS identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Approved feed slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed: Option<String>,
    /// Opaque incident reference (`six-<32-hex>` or `sha256:<64-hex>`; never a
    /// raw CAD incident number or arbitrary caller-supplied string).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    /// HTTP status code when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// Validated RFC 4122 feed generation UUID when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    /// Feed sequence number when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// Incident revision when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    /// Detail revision when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_revision: Option<i64>,
    /// Item count (e.g. swept/purged/allocated count) when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// Monotonic authorization reload epoch when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_epoch: Option<u64>,
    /// Marks protective security/retention actions (revocation, redaction,
    /// suppression, quarantine, purge).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protective: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAuditEvent {
    id: AuditEventId,
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
    family: AuditFamily,
    operation: AuditOperation,
    outcome: AuditOutcome,
    #[serde(default)]
    principal_id: Option<String>,
    #[serde(default)]
    publisher: Option<String>,
    #[serde(default)]
    feed: Option<String>,
    #[serde(default)]
    incident_id: Option<String>,
    #[serde(default)]
    status_code: Option<u16>,
    #[serde(default)]
    generation: Option<String>,
    #[serde(default)]
    sequence: Option<u64>,
    #[serde(default)]
    revision: Option<i64>,
    #[serde(default)]
    detail_revision: Option<i64>,
    #[serde(default)]
    count: Option<u64>,
    #[serde(default)]
    auth_epoch: Option<u64>,
    #[serde(default)]
    protective: Option<bool>,
}

impl TryFrom<RawAuditEvent> for AuditEvent {
    type Error = &'static str;

    fn try_from(raw: RawAuditEvent) -> Result<Self, Self::Error> {
        let ev = Self {
            id: raw.id,
            at: raw.at,
            family: raw.family,
            operation: raw.operation,
            outcome: raw.outcome,
            principal_id: raw.principal_id,
            publisher: raw.publisher,
            feed: raw.feed,
            incident_id: raw.incident_id,
            status_code: raw.status_code,
            generation: raw.generation,
            sequence: raw.sequence,
            revision: raw.revision,
            detail_revision: raw.detail_revision,
            count: raw.count,
            auth_epoch: raw.auth_epoch,
            protective: raw.protective,
        };
        ev.validate_fields()?;
        Ok(ev)
    }
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_event_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_principal_id(s: &str) -> bool {
    s == "local-operator" || is_lower_hex(s, 64)
}

fn is_valid_publisher(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn is_valid_feed_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
}

/// Returns true iff `s` is already an opaque canonical audit incident token
/// (`six-<32-lowercase-hex>` or `sha256:<64-lowercase-hex>`).
pub fn is_valid_opaque_incident_id(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("six-") {
        is_lower_hex(rest, 32)
    } else if let Some(rest) = s.strip_prefix("sha256:") {
        is_lower_hex(rest, 64)
    } else {
        false
    }
}

/// Converts any caller/wire incident identifier into a deterministic, opaque
/// PII-free audit reference (`six-<32-hex>` preserved, all other strings
/// converted to `sha256:<64-hex>`).
pub fn opaque_audit_incident_id(raw: &str) -> String {
    if is_valid_opaque_incident_id(raw) {
        raw.to_owned()
    } else {
        format!("sha256:{}", hex::encode(Sha256::digest(raw.as_bytes())))
    }
}

fn is_valid_generation_uuid(s: &str) -> bool {
    Uuid::parse_str(s).is_ok()
}

impl AuditEvent {
    pub fn new(
        at: OffsetDateTime,
        family: AuditFamily,
        operation: AuditOperation,
        outcome: AuditOutcome,
    ) -> Self {
        Self {
            id: AuditEventId::generate(),
            at,
            family,
            operation,
            outcome,
            principal_id: None,
            publisher: None,
            feed: None,
            incident_id: None,
            status_code: None,
            generation: None,
            sequence: None,
            revision: None,
            detail_revision: None,
            count: None,
            auth_epoch: None,
            protective: None,
        }
    }

    pub fn with_principal(mut self, principal_id: impl Into<String>) -> Self {
        let raw = principal_id.into();
        let norm = raw.to_ascii_lowercase();
        if is_valid_principal_id(&norm) {
            self.principal_id = Some(norm);
        } else {
            self.principal_id = None;
        }
        self
    }

    pub fn with_feed_scope(
        mut self,
        publisher: impl Into<String>,
        feed: impl Into<String>,
    ) -> Self {
        let p = publisher.into();
        let f = feed.into();
        self.publisher = if is_valid_publisher(&p) {
            Some(p)
        } else {
            None
        };
        self.feed = if is_valid_feed_slug(&f) {
            Some(f)
        } else {
            None
        };
        self
    }

    /// Attaches an opaque incident reference (`six-<32-hex>` or deterministic
    /// `sha256:<64-hex>` digest), ensuring untrusted or PII-bearing incident
    /// strings can never enter the audit journal.
    pub fn with_incident_id(mut self, incident_id: impl Into<String>) -> Self {
        let raw = incident_id.into();
        self.incident_id = if raw.is_empty() {
            None
        } else {
            Some(opaque_audit_incident_id(&raw))
        };
        self
    }

    pub fn with_status(mut self, status_code: u16) -> Self {
        self.status_code = Some(status_code);
        self
    }

    /// Attaches sequence and generation when `generation` is a valid RFC 4122
    /// UUID; non-UUID untrusted generation strings are omitted to preserve the
    /// PII-free audit guarantee.
    pub fn with_generation_sequence(
        mut self,
        generation: impl Into<String>,
        sequence: u64,
    ) -> Self {
        let raw = generation.into();
        self.generation = if is_valid_generation_uuid(&raw) {
            Some(raw.to_ascii_lowercase())
        } else {
            None
        };
        self.sequence = Some(sequence);
        self
    }

    pub fn with_revisions(mut self, revision: i64, detail_revision: Option<i64>) -> Self {
        self.revision = Some(revision);
        self.detail_revision = detail_revision;
        self
    }

    pub fn with_count(mut self, count: u64) -> Self {
        self.count = Some(count);
        self
    }

    pub fn with_auth_epoch(mut self, epoch: u64) -> Self {
        self.auth_epoch = Some(epoch);
        self
    }

    pub fn mark_protective(mut self) -> Self {
        self.protective = Some(true);
        self
    }

    fn validate_fields(&self) -> Result<(), &'static str> {
        if !is_valid_event_id(self.id.as_str()) {
            return Err("invalid audit event id");
        }
        if let Some(p) = &self.principal_id
            && !is_valid_principal_id(p)
        {
            return Err(
                "invalid audit principalId (must be 64-char hex fingerprint or local-operator)",
            );
        }
        if let Some(pub_id) = &self.publisher
            && !is_valid_publisher(pub_id)
        {
            return Err("invalid audit publisher identifier");
        }
        if let Some(feed) = &self.feed
            && !is_valid_feed_slug(feed)
        {
            return Err("invalid audit feed slug");
        }
        if let Some(inc) = &self.incident_id
            && !is_valid_opaque_incident_id(inc)
        {
            return Err(
                "invalid audit incidentId (must be opaque six-<32-hex> or sha256:<64-hex>)",
            );
        }
        if let Some(gen_id) = &self.generation
            && !is_valid_generation_uuid(gen_id)
        {
            return Err("invalid audit generation (must be RFC 4122 UUID)");
        }
        Ok(())
    }

    /// Validates PII-free identifier constraints and serializes the event as
    /// compact single-line JSON for bounded outbox accounting and JSONL emission.
    pub fn to_json_line(&self) -> Result<String, AuditError> {
        self.validate_fields().map_err(|_| AuditError::Corrupt)?;
        serde_json::to_string(self).map_err(|_| AuditError::Corrupt)
    }
}

/// Errors returned by audit sinks and durable outboxes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditError {
    #[error("audit outbox capacity exceeded")]
    Full,
    #[error("audit subsystem unavailable")]
    Unavailable,
    #[error("audit persistence failed")]
    PersistenceFailed,
    #[error("audit delivery to downstream sink failed")]
    DeliveryFailed,
    #[error("corrupt audit journal or outbox")]
    Corrupt,
    #[error("unsupported audit configuration or format")]
    Unsupported,
}

/// Transactional audit intent passed into storage backend commits.
#[derive(Debug, Clone, Copy)]
pub enum CommitAudit<'a> {
    /// No transactional audit requirement (best-effort delivery occurs separately).
    BestEffort,
    /// Protected mutation: commit `events` into the durable outbox atomically
    /// with the state mutation, failing with [`AuditError::Full`] or
    /// [`AuditError::PersistenceFailed`] if durable acceptance cannot succeed.
    Required(&'a [AuditEvent]),
    /// Protective mutation (revocation, redaction, suppression, quarantine,
    /// purge): ALWAYS apply the state mutation even when the outbox is full,
    /// recording events wherever durable capacity remains.
    Protective(&'a [AuditEvent]),
}

impl<'a> CommitAudit<'a> {
    pub fn events(&self) -> &'a [AuditEvent] {
        match self {
            Self::BestEffort => &[],
            Self::Required(events) | Self::Protective(events) => events,
        }
    }

    pub fn is_protective(&self) -> bool {
        matches!(self, Self::Protective(_))
    }

    pub fn is_required(&self) -> bool {
        matches!(self, Self::Required(_))
    }
}

/// Downstream audit delivery sink (e.g. local JSONL journal, SQLite audit
/// table, or a deployment-specific SIEM forwarder).
pub trait AuditSink: Send + Sync {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError>;
}

/// Local durable audit outbox separating transactional acceptance from
/// downstream delivery.
pub trait AuditOutbox: Send + Sync {
    fn enqueue(&self, event: &AuditEvent) -> Result<(), AuditError>;

    fn pending(&self, limit: usize) -> Result<Vec<AuditEvent>, AuditError>;

    fn acknowledge(&self, id: AuditEventId) -> Result<(), AuditError>;
}

/// Snapshot of operational audit health counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditHealthSnapshot {
    pub enqueued: u64,
    pub delivered: u64,
    pub delivery_failures: u64,
    pub outbox_full_rejections: u64,
    pub audit_gaps: u64,
    pub best_effort_drops: u64,
    pub protective_overrides: u64,
}

/// Result of one [`AuditManager::drain_once`] delivery pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrainReport {
    pub inspected: usize,
    pub delivered: usize,
    pub failed: usize,
}

/// Coordinates [`AuditMode`], durable [`AuditOutbox`] acceptance, asynchronous
/// [`AuditSink`] draining, protective-action precedence, and health telemetry.
pub struct AuditManager {
    mode: AuditMode,
    outbox: Option<Arc<dyn AuditOutbox>>,
    sink: Arc<dyn AuditSink>,
    enqueued: AtomicU64,
    delivered: AtomicU64,
    delivery_failures: AtomicU64,
    outbox_full_rejections: AtomicU64,
    audit_gaps: AtomicU64,
    best_effort_drops: AtomicU64,
    protective_overrides: AtomicU64,
}

impl AuditManager {
    pub fn new(
        mode: AuditMode,
        outbox: Option<Arc<dyn AuditOutbox>>,
        sink: Arc<dyn AuditSink>,
    ) -> Result<Self, AuditError> {
        if mode == AuditMode::Required && outbox.is_none() {
            return Err(AuditError::Unsupported);
        }
        Ok(Self {
            mode,
            outbox,
            sink,
            enqueued: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            delivery_failures: AtomicU64::new(0),
            outbox_full_rejections: AtomicU64::new(0),
            audit_gaps: AtomicU64::new(0),
            best_effort_drops: AtomicU64::new(0),
            protective_overrides: AtomicU64::new(0),
        })
    }

    /// Creates a no-op best-effort manager for tests or unconfigured callers.
    pub fn best_effort_noop() -> Self {
        Self {
            mode: AuditMode::BestEffort,
            outbox: None,
            sink: Arc::new(NullAuditSink),
            enqueued: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            delivery_failures: AtomicU64::new(0),
            outbox_full_rejections: AtomicU64::new(0),
            audit_gaps: AtomicU64::new(0),
            best_effort_drops: AtomicU64::new(0),
            protective_overrides: AtomicU64::new(0),
        }
    }

    pub fn mode(&self) -> AuditMode {
        self.mode
    }

    pub fn outbox(&self) -> Option<&Arc<dyn AuditOutbox>> {
        self.outbox.as_ref()
    }

    pub fn sink(&self) -> &Arc<dyn AuditSink> {
        &self.sink
    }

    pub fn health(&self) -> AuditHealthSnapshot {
        AuditHealthSnapshot {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            delivered: self.delivered.load(Ordering::Relaxed),
            delivery_failures: self.delivery_failures.load(Ordering::Relaxed),
            outbox_full_rejections: self.outbox_full_rejections.load(Ordering::Relaxed),
            audit_gaps: self.audit_gaps.load(Ordering::Relaxed),
            best_effort_drops: self.best_effort_drops.load(Ordering::Relaxed),
            protective_overrides: self.protective_overrides.load(Ordering::Relaxed),
        }
    }

    /// Builds the appropriate [`CommitAudit`] directive for a storage mutation.
    pub fn commit_audit<'a>(&self, events: &'a [AuditEvent], protective: bool) -> CommitAudit<'a> {
        if protective {
            if self.outbox.is_some() {
                CommitAudit::Protective(events)
            } else {
                CommitAudit::BestEffort
            }
        } else if self.mode == AuditMode::Required {
            CommitAudit::Required(events)
        } else {
            CommitAudit::BestEffort
        }
    }

    /// Records a protected read or non-mutating operational event.
    ///
    /// - In [`AuditMode::Required`]: durably enqueues into the local outbox
    ///   BEFORE returning `Ok(())`. Returns `Err(AuditError::Full | ...)` if
    ///   local durable acceptance fails; downstream sink outages alone NEVER
    ///   fail the operation.
    /// - In [`AuditMode::BestEffort`]: attempts sink delivery (or outbox
    ///   enqueue if configured) and increments `best_effort_drops` on failure.
    pub fn record_protected(&self, event: &AuditEvent) -> Result<(), AuditError> {
        if self.mode == AuditMode::Required {
            let Some(outbox) = &self.outbox else {
                return Err(AuditError::Unavailable);
            };
            match outbox.enqueue(event) {
                Ok(()) => {
                    self.enqueued.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Err(AuditError::Full) => {
                    self.outbox_full_rejections.fetch_add(1, Ordering::Relaxed);
                    Err(AuditError::Full)
                }
                Err(err) => Err(err),
            }
        } else {
            self.record_best_effort(event);
            Ok(())
        }
    }

    /// Records a best-effort non-blocking event (e.g. failed auth, metrics, or
    /// events emitted when `mode == BestEffort`).
    pub fn record_best_effort(&self, event: &AuditEvent) {
        if let Some(outbox) = &self.outbox
            && outbox.enqueue(event).is_ok()
        {
            self.enqueued.fetch_add(1, Ordering::Relaxed);
            let _ = self.drain_once(32);
            return;
        }
        if self.sink.record(event).is_ok() {
            self.delivered.fetch_add(1, Ordering::Relaxed);
        } else {
            self.best_effort_drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a protective security or retention event (revocation, redaction,
    /// suppression, quarantine, purge). NEVER fails or blocks the protective
    /// action, even when the outbox is full or downstream delivery is broken;
    /// increments `audit_gaps` and `protective_overrides` when durable capacity
    /// is exhausted.
    pub fn record_protective(&self, event: &AuditEvent) {
        if let Some(outbox) = &self.outbox {
            match outbox.enqueue(event) {
                Ok(()) => {
                    self.enqueued.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(AuditError::Full) => {
                    self.protective_overrides.fetch_add(1, Ordering::Relaxed);
                    if self.sink.record(event).is_ok() {
                        self.delivered.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.audit_gaps.fetch_add(1, Ordering::Relaxed);
                    }
                    return;
                }
                Err(_) => {
                    self.protective_overrides.fetch_add(1, Ordering::Relaxed);
                    self.audit_gaps.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        }
        if self.sink.record(event).is_ok() {
            self.delivered.fetch_add(1, Ordering::Relaxed);
        } else {
            self.protective_overrides.fetch_add(1, Ordering::Relaxed);
            self.audit_gaps.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records that a storage backend rejected a required commit due to outbox
    /// saturation, updating health metrics.
    pub fn note_outbox_full(&self) {
        self.outbox_full_rejections.fetch_add(1, Ordering::Relaxed);
    }

    /// Records that a protective commit proceeded while outbox capacity was
    /// exhausted, raising an explicit audit-gap alarm counter.
    pub fn note_protective_audit_gap(&self) {
        self.protective_overrides.fetch_add(1, Ordering::Relaxed);
        self.audit_gaps.fetch_add(1, Ordering::Relaxed);
    }

    /// Records that a best-effort audit event was dropped (for example when a
    /// bounded async blocking worker pool was saturated).
    pub fn note_best_effort_drop(&self) {
        self.best_effort_drops.fetch_add(1, Ordering::Relaxed);
    }

    /// Records events that were already durably committed inside a backend
    /// mutation transaction, updating enqueued metrics.
    pub fn note_committed_events(&self, count: usize) {
        if count > 0 {
            self.enqueued.fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    /// Finalizes audit accounting after a storage mutation commits:
    /// - If the mutation committed events transactionally into the outbox
    ///   (`CommitAudit::Required` or `CommitAudit::Protective`), updates
    ///   enqueued/audit-gap counters from THIS transaction's exact
    ///   `dropped_audit_events` count.
    /// - If the mutation ran under `CommitAudit::BestEffort` (best-effort mode
    ///   or no outbox), delivers each event through the configured best-effort
    ///   or protective sink path so configured journals record successful
    ///   mutations and counters reflect actual outcomes.
    pub fn finish_committed_mutation(
        &self,
        events: &[AuditEvent],
        was_transactional_outbox: bool,
        protective: bool,
        dropped_audit_events: u64,
    ) {
        if events.is_empty() {
            return;
        }
        if was_transactional_outbox {
            let total = events.len() as u64;
            let dropped = dropped_audit_events.min(total);
            let accepted = total.saturating_sub(dropped);
            if accepted > 0 {
                self.enqueued.fetch_add(accepted, Ordering::Relaxed);
            }
            if dropped > 0 {
                self.audit_gaps.fetch_add(dropped, Ordering::Relaxed);
                self.protective_overrides.fetch_add(1, Ordering::Relaxed);
            }
        } else if protective {
            for ev in events {
                self.record_protective(ev);
            }
        } else {
            for ev in events {
                self.record_best_effort(ev);
            }
        }
    }

    /// Delivers up to `limit` pending events from the local durable outbox to
    /// the configured [`AuditSink`], acknowledging each event ONLY after
    /// confirmed sink delivery.
    pub fn drain_once(&self, limit: usize) -> Result<DrainReport, AuditError> {
        let Some(outbox) = &self.outbox else {
            return Ok(DrainReport::default());
        };
        if limit == 0 {
            return Ok(DrainReport::default());
        }
        let pending = outbox.pending(limit)?;
        let mut report = DrainReport {
            inspected: pending.len(),
            delivered: 0,
            failed: 0,
        };
        for event in pending {
            match self.sink.record(&event) {
                Ok(()) => {
                    outbox.acknowledge(event.id)?;
                    report.delivered += 1;
                    self.delivered.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    report.failed += 1;
                    self.delivery_failures.fetch_add(1, Ordering::Relaxed);
                    // Stop draining on first downstream delivery failure so
                    // outbox ordering is preserved and retries stay bounded.
                    break;
                }
            }
        }
        Ok(report)
    }

    /// Drains all currently pending outbox entries in batches of `batch_size`
    /// until either empty or downstream delivery fails.
    pub fn drain_all(&self, batch_size: usize) -> Result<DrainReport, AuditError> {
        let step = batch_size.max(1);
        let mut total = DrainReport::default();
        loop {
            let chunk = self.drain_once(step)?;
            total.inspected += chunk.inspected;
            total.delivered += chunk.delivered;
            total.failed += chunk.failed;
            if chunk.failed > 0 || chunk.inspected < step {
                break;
            }
        }
        Ok(total)
    }
}

/// No-op sink for unit tests or unconfigured best-effort paths.
#[derive(Debug, Default)]
pub struct NullAuditSink;

impl AuditSink for NullAuditSink {
    fn record(&self, _event: &AuditEvent) -> Result<(), AuditError> {
        Ok(())
    }
}

/// Local durable JSONL audit journal with `0o600` permissions, `sync_all()` on
/// each appended event, and bounded deduplication by [`AuditEventId`] so
/// at-least-once outbox retries never duplicate delivered lines.
pub struct JsonlAuditSink {
    path: PathBuf,
    state: Mutex<JsonlSinkState>,
}

struct JsonlSinkState {
    seen_set: BTreeSet<String>,
    seen_order: VecDeque<String>,
}

const MAX_DEDUP_IDS: usize = 65_536;

impl JsonlAuditSink {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuditError> {
        let path = path.into();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|_| AuditError::PersistenceFailed)?;
        }

        let mut seen_set = BTreeSet::new();
        let mut seen_order = VecDeque::new();

        match fs::File::open(&path) {
            Ok(file) => {
                let reader = BufReader::new(file);
                for line in reader.lines() {
                    let line = line.map_err(|_| AuditError::Corrupt)?;
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let ev: AuditEvent =
                        serde_json::from_str(trimmed).map_err(|_| AuditError::Corrupt)?;
                    record_seen(&mut seen_set, &mut seen_order, ev.id.0);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(AuditError::PersistenceFailed),
        }

        Ok(Self {
            path,
            state: Mutex::new(JsonlSinkState {
                seen_set,
                seen_order,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn record_seen(set: &mut BTreeSet<String>, order: &mut VecDeque<String>, id: String) {
    if set.insert(id.clone()) {
        order.push_back(id);
        while order.len() > MAX_DEDUP_IDS {
            if let Some(evicted) = order.pop_front() {
                set.remove(&evicted);
            }
        }
    }
}

impl AuditSink for JsonlAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let mut guard = self.state.lock().map_err(|_| AuditError::Unavailable)?;
        if guard.seen_set.contains(event.id.as_str()) {
            // Idempotent deduplication of at-least-once outbox retry.
            return Ok(());
        }
        let line = event.to_json_line()?;

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&self.path)
            .map_err(|_| AuditError::DeliveryFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        writeln!(file, "{line}").map_err(|_| AuditError::DeliveryFailed)?;
        file.sync_all().map_err(|_| AuditError::DeliveryFailed)?;

        let state = &mut *guard;
        record_seen(
            &mut state.seen_set,
            &mut state.seen_order,
            event.id.0.clone(),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonl_sink_deduplicates_retries_and_sets_restrictive_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let sink = JsonlAuditSink::open(&path).expect("open");
        let ev = AuditEvent::new(
            OffsetDateTime::UNIX_EPOCH,
            AuditFamily::Read,
            AuditOperation::FeedRead,
            AuditOutcome::Succeeded,
        )
        .with_principal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .with_feed_scope("cad.harlow.example", "regional-fire")
        .with_status(200);

        sink.record(&ev).expect("first write");
        sink.record(&ev).expect("dedup retry");

        let lines: Vec<String> = fs::read_to_string(&path)
            .expect("read")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reopen sink from disk and confirm retry after restart still deduplicates.
        let reopened = JsonlAuditSink::open(&path).expect("reopen");
        reopened.record(&ev).expect("dedup after restart");
        let lines2: Vec<String> = fs::read_to_string(&path)
            .expect("read2")
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines2.len(), 1);
    }
}
