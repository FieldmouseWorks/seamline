//! Seamline Incident Exchange (`SIX`) v0.1 runtime library.
//!
//! Provides:
//! - [`model`]: strictly typed `SIX` v0.1 wire documents (`Discovery`,
//!   `IncidentFeed`, `IncidentDetail`, `ResourceFeed`) and independent
//!   validation-first parsing backed by `seamline_check::six`;
//! - [`storage`]: synchronous object-safe storage backend contracts
//!   (`ReceiverBackend`, `PublisherBackend`, `PublishedBundleReader`,
//!   `ExchangeBackend`), crash-safe atomic file helpers, and the `FsStore`
//!   reference implementation;
//! - [`audit`]: closed-enum PII-free audit contracts (`AuditSink`,
//!   `AuditOutbox`, `AuditManager`, `JsonlAuditSink`) with `best_effort` and
//!   bounded `required` modes plus protective-action precedence;
//! - [`retention`]: explicit retention policies, deterministic sweeps, and
//!   scoped administrative purge plans;
//! - [`gateway`]: narrow `EidoResolver` contract (zero `seamline-eido` imports);
//! - [`policy`]: publisher-side per-recipient disclosure policy (`DisclosurePolicy`);
//! - [`config`]: strict TOML configuration (`#[serde(deny_unknown_fields)]`);
//! - [`publisher`]: durable observation & explicit roster publication with
//!   stable identities, recipient revisions, pending-export crash recovery, and
//!   generation reset staging;
//! - [`receiver`]: deterministic production reconciliation engine, durable
//!   `DurableReceiver`, independent three-clock freshness, dynamic safety
//!   evaluation, and three-bucket operational views;
//! - [`http`] (feature `http`): explicit TLS 1.3 mTLS server (`Direct` &
//!   `Exchange` conditional `PUT` + `Prefer: wait` long-poll), PKI injection &
//!   atomic reload, client (`pull` / `push`), bounded streaming gzip codec,
//!   and RFC 9457 Problem Details.

pub mod audit;
pub mod config;
pub mod gateway;
#[cfg(feature = "http")]
pub mod http;
pub mod model;
pub mod policy;
pub mod publisher;
pub mod receiver;
pub mod retention;
pub mod storage;

pub use audit::{
    AuditError, AuditEvent, AuditEventId, AuditFamily, AuditHealthSnapshot, AuditManager,
    AuditMode, AuditOperation, AuditOutbox, AuditOutboxLimits, AuditOutcome, AuditSink,
    CommitAudit, DrainReport, JsonlAuditSink, NullAuditSink, is_valid_opaque_incident_id,
    opaque_audit_incident_id,
};
pub use config::{
    AuditConfig, ConfigError, DirectSource, FeedConfig, FeedEidoConfig, LongPollConfig,
    RetentionConfig, ServerConfig, ServerMode, SixConfig, StorageBackendKind, StorageConfig,
    TlsConfig,
};
pub use gateway::{AuthorizedIncident, EidoFidelity, EidoResolveError, EidoResolver, ResolvedEido};
pub use model::{
    AgencyEntry, AssignedIncidentRef, Capabilities, CaptureLevel, CivicAddress, ClosureCapability,
    CommonMapping, Coverage, Discipline, DisclosureLevel, Discovery, Disposition, ExternalId,
    FeedKind, FeedSummary, FleetResource, GeoPoint, Incident, IncidentDetail, IncidentFeed,
    IncidentStatus, IncidentType, Limits, Location, LocationAvailability, NoteCompleteness,
    Priority, Provenance, ProvenanceOrigin, ProvenanceTransformation, ProvenanceVerification,
    QualityAxis, QualityMap, QueueState, ResourceFeed, Role, SafetyReport, SafetySection,
    SafetySource, SceneStatus, ServingAgency, SixParseError, SourceInfo, SourceMode, TimelineEvent,
    TimelineKind, UnitAssignment, UnitKind, UnitStatus, VerticalRef, parse_discovery,
    parse_incident_detail, parse_incident_feed, parse_resource_feed,
};
pub use policy::{DisclosurePolicy, PolicyViolation, Release, prune_orphaned_agencies};
pub use publisher::{
    CanonicalIncident, CanonicalRosterBatch, PublishResult, PublisherError, PublisherStore,
};
pub use receiver::{
    ApplyOutcome, DisclosureDomain, DurableReceiver, FeedFreshness, FeedKey, IncidentKey,
    IncidentView, ReceiverConfig, ReceiverEngine, ReceiverView, ResourceKey, SafetyEvaluation,
    detail_contains_prohibited_withheld_content, detail_domain_allowed,
    detail_exceeds_roster_ceiling, matches_home_agency, matches_home_units,
};
pub use retention::{PurgeReport, PurgeRole, PurgeScope, RetentionPolicy, SweepReport};
pub use storage::{
    AtomicWriteError, BackendError, CommitReceipt, CommitVersion, DurableFeedMeta,
    DurableIncidentRecord, DurableResourceRecord, ExchangeBackend, ExchangeHead, ExchangeHeadState,
    FsStore, IdentityReader, IdentityRequest, IdentityScope, IncidentWatermark, Loaded,
    PendingPublication, ProcessLock, PublishedBundle, PublishedBundleReader, PublishedDetail,
    PublishedIncidentRecord, PublisherBackend, PublisherChanges, PublisherState, QuarantinedFeed,
    ReadOnlyIdentityHandle, ReadOnlyPublishedHandle, ReceiverBackend, ReceiverChanges,
    ReceiverState, ResolvedIdentity, ResourceWatermark, StorageError, StoreResult,
    scrub_incident_for_durable_storage,
};
