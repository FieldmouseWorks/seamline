//! Seamline Incident Exchange (`SIX`) v0.1 runtime library.
//!
//! Provides:
//! - [`model`]: strictly typed `SIX` v0.1 wire documents (`Discovery`,
//!   `IncidentFeed`, `IncidentDetail`, `ResourceFeed`) and independent
//!   validation-first parsing backed by `seamline_check::six`;
//! - [`storage`]: crash-safe atomic file writes (`fsync` + rename + dir `fsync`),
//!   bounded reads, and exclusive process locking (`std::fs::File::lock`);
//! - [`policy`]: publisher-side per-recipient disclosure policy (`DisclosurePolicy`);
//! - [`config`]: strict TOML configuration (`#[serde(deny_unknown_fields)]`);
//! - [`publisher`]: durable observation & explicit roster publication with
//!   stable identities, recipient revisions, and generation reset staging;
//! - [`receiver`]: deterministic production reconciliation engine, durable
//!   checkpoints, independent three-clock freshness, dynamic safety evaluation,
//!   and three-bucket operational views;
//! - [`http`] (feature `http`): explicit TLS 1.3 mTLS server (`Direct` &
//!   `Exchange` conditional `PUT`), client (`pull` / `push`), bounded streaming
//!   gzip codec, and RFC 9457 Problem Details.

pub mod config;
#[cfg(feature = "http")]
pub mod http;
pub mod model;
pub mod policy;
pub mod publisher;
pub mod receiver;
pub mod storage;

pub use config::{ConfigError, FeedConfig, ServerConfig, ServerMode, SixConfig, TlsConfig};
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
    ApplyOutcome, FeedFreshness, FeedKey, IncidentKey, IncidentView, ReceiverConfig,
    ReceiverEngine, ReceiverView, ResourceKey, SafetyEvaluation, matches_home_agency,
    matches_home_units,
};
pub use storage::{AtomicWriteError, ProcessLock, StorageError};
