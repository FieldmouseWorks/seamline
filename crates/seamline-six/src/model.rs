//! Strongly typed `SIX` v0.1 wire documents and validation-first parsers.
//!
//! Every `parse_*` entry point runs [`seamline_check::six`] (independent
//! Draft 2020-12 JSON Schema + format + US registry validation on raw
//! [`serde_json::Value`]) BEFORE deserializing typed Rust structs.

use std::collections::BTreeMap;

use seamline_check::six::{SixDocumentKind, SixReport, check_expected};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;

/// Errors returned when validating or decoding a `SIX` v0.1 JSON document.
#[derive(Debug, Error)]
pub enum SixParseError {
    #[error("SIX {kind:?} payload of {bytes} bytes exceeds {limit} byte limit")]
    TooLarge {
        kind: SixDocumentKind,
        bytes: usize,
        limit: usize,
    },
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("SIX validation failed: {summary}")]
    Validation {
        report: Box<SixReport>,
        summary: String,
    },
    #[error("typed deserialization failed after validation: {0}")]
    Decode(serde_json::Error),
}

fn validate_and_decode<T: for<'de> Deserialize<'de>>(
    expected_kind: SixDocumentKind,
    bytes: &[u8],
) -> Result<(Value, T), SixParseError> {
    let limit = expected_kind.default_max_decompressed_bytes();
    if bytes.len() > limit {
        return Err(SixParseError::TooLarge {
            kind: expected_kind,
            bytes: bytes.len(),
            limit,
        });
    }
    let raw: Value = serde_json::from_slice(bytes)?;
    let report = check_expected(expected_kind, Some(bytes.len()), &raw);
    if !report.passed() {
        let mut parts = Vec::new();
        parts.extend(report.schema_errors.iter().cloned());
        parts.extend(report.registry_errors.iter().cloned());
        return Err(SixParseError::Validation {
            summary: parts.join("; "),
            report: Box::new(report),
        });
    }
    let typed: T = serde_json::from_value(raw.clone()).map_err(SixParseError::Decode)?;
    Ok((raw, typed))
}

/// Validates raw bytes independently and decodes a `Discovery` manifest.
pub fn parse_discovery(bytes: &[u8]) -> Result<(Value, Discovery), SixParseError> {
    validate_and_decode(SixDocumentKind::Discovery, bytes)
}

/// Validates raw bytes independently and decodes an `IncidentFeed`.
pub fn parse_incident_feed(bytes: &[u8]) -> Result<(Value, IncidentFeed), SixParseError> {
    validate_and_decode(SixDocumentKind::IncidentFeed, bytes)
}

/// Validates raw bytes independently and decodes an `IncidentDetail`.
pub fn parse_incident_detail(bytes: &[u8]) -> Result<(Value, IncidentDetail), SixParseError> {
    validate_and_decode(SixDocumentKind::IncidentDetail, bytes)
}

/// Validates raw bytes independently and decodes a `ResourceFeed`.
pub fn parse_resource_feed(bytes: &[u8]) -> Result<(Value, ResourceFeed), SixParseError> {
    validate_and_decode(SixDocumentKind::ResourceFeed, bytes)
}

/// Protocol conformance role advertised in `GET /six/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    ObservationExporter,
    RosterPublisher,
    Receiver,
    Exchange,
    EidoGateway,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    Incidents,
    Resources,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceMode {
    Roster,
    Observations,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosureCapability {
    Explicit,
    Inferred,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Complete,
    Partial,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureLevel {
    Complete,
    Partial,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosureLevel {
    Withheld,
    Unknown,
    Filtered,
    Full,
}

impl DisclosureLevel {
    /// Numeric ordering matching `spec/core.md`: `withheld < unknown < filtered < full`.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Withheld => 0,
            Self::Unknown => 1,
            Self::Filtered => 2,
            Self::Full => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Discipline {
    Police,
    Fire,
    Ems,
    Crisis,
    Rescue,
    Other,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueState {
    Holding,
    Scheduled,
    Working,
    OpenUnassigned,
    Closed,
    Cancelled,
    Unknown,
}

impl QueueState {
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerticalRef {
    Wgs84Ellipsoidal,
    Haae,
    Agl,
    Msl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationAvailability {
    Unknown,
    Withheld,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SceneStatus {
    ReportedSecure,
    NotSecure,
    StagingRequired,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetySource {
    DispatcherConfirmed,
    OnSceneCommand,
    FieldUnit,
    ExternalSystem,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineKind {
    Remark,
    UnitStatus,
    IncidentStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteCompleteness {
    Full,
    Preview,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceOrigin {
    Dispatcher,
    FieldUnit,
    Caller,
    Sensor,
    Alarm,
    AerialAsset,
    ExternalSystem,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceTransformation {
    None,
    HumanSummary,
    MachineTranscription,
    MachineTranslation,
    MachineSummary,
    Normalized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceVerification {
    HumanVerified,
    Unreviewed,
    Disputed,
    Unknown,
}

/// Exact representation of the mutually exclusive mapped/unmapped/omitted
/// common-code shapes required by `spec/schemas/common.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CommonMapping {
    /// Mapped to a registry common code (`"common": "FSTRU"`).
    Mapped(String),
    /// Explicitly unmapped (`"common": null, "unmapped": true`).
    Unmapped,
    /// Neither mapped nor flagged unmapped (fields omitted).
    #[default]
    Omitted,
}

impl CommonMapping {
    pub fn as_mapped(&self) -> Option<&str> {
        match self {
            Self::Mapped(s) => Some(s.as_str()),
            Self::Unmapped | Self::Omitted => None,
        }
    }

    pub fn is_unmapped(&self) -> bool {
        matches!(self, Self::Unmapped)
    }

    fn from_raw(code: Option<Option<String>>, unmapped: Option<bool>) -> Self {
        match (code, unmapped) {
            (Some(Some(s)), _) => Self::Mapped(s),
            (_, Some(true)) => Self::Unmapped,
            _ => Self::Omitted,
        }
    }
}

/// Distinguishes absent field (`None`) from explicit JSON `null` (`Some(None)`).
fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::deserialize(deserializer)?))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalId {
    pub system: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgencyEntry {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_ids: Vec<ExternalId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceInfo {
    pub mode: SourceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closures: Option<ClosureCapability>,
    pub coverage: Coverage,
    #[serde(with = "time::serde::rfc3339::option")]
    pub verified_at: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub last_observation_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualityAxis {
    pub capture: CaptureLevel,
    pub disclosure: DisclosureLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualityMap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<QualityAxis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<QualityAxis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_history: Option<QualityAxis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<QualityAxis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety: Option<QualityAxis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<QualityAxis>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub origin: ProvenanceOrigin,
    pub transformation: ProvenanceTransformation,
    pub verification: ProvenanceVerification,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub observed_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentType {
    pub local: String,
    pub text: Option<String>,
    pub common: CommonMapping,
}

impl Serialize for IncidentType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("local", &self.local)?;
        if let Some(text) = &self.text {
            map.serialize_entry("text", text)?;
        }
        match &self.common {
            CommonMapping::Mapped(code) => map.serialize_entry("common", code)?,
            CommonMapping::Unmapped => {
                map.serialize_entry("common", &Option::<&str>::None)?;
                map.serialize_entry("unmapped", &true)?;
            }
            CommonMapping::Omitted => {}
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for IncidentType {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Raw {
            local: String,
            #[serde(default)]
            text: Option<String>,
            #[serde(default, deserialize_with = "deserialize_double_option")]
            common: Option<Option<String>>,
            #[serde(default)]
            unmapped: Option<bool>,
        }
        let raw = Raw::deserialize(deserializer)?;
        Ok(Self {
            local: raw.local,
            text: raw.text,
            common: CommonMapping::from_raw(raw.common, raw.unmapped),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentStatus {
    pub local: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub common: Vec<String>,
    pub queue: QueueState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmapped: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Priority {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServingAgency {
    pub agency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discipline: Option<Discipline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_channel: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CivicAddress {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub county: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub house_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub house_number_suffix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_direction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub street: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub street_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_direction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub building: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoPoint {
    pub lat: f64,
    pub lon: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub altitude_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vertical_ref: Option<VerticalRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncertainty_m: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub observed_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub civic: Option<CivicAddress>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cross_streets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<GeoPoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<LocationAvailability>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitKind {
    pub local: String,
    pub common: CommonMapping,
}

impl Serialize for UnitKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("local", &self.local)?;
        match &self.common {
            CommonMapping::Mapped(code) => map.serialize_entry("common", code)?,
            CommonMapping::Unmapped => {
                map.serialize_entry("common", &Option::<&str>::None)?;
                map.serialize_entry("unmapped", &true)?;
            }
            CommonMapping::Omitted => {}
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for UnitKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Raw {
            local: String,
            #[serde(default, deserialize_with = "deserialize_double_option")]
            common: Option<Option<String>>,
            #[serde(default)]
            unmapped: Option<bool>,
        }
        let raw = Raw::deserialize(deserializer)?;
        Ok(Self {
            local: raw.local,
            common: CommonMapping::from_raw(raw.common, raw.unmapped),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitStatus {
    pub local: String,
    pub primary: CommonMapping,
    pub secondary: Vec<String>,
}

impl Serialize for UnitStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("local", &self.local)?;
        match &self.primary {
            CommonMapping::Mapped(code) => map.serialize_entry("primary", code)?,
            CommonMapping::Unmapped => {
                map.serialize_entry("primary", &Option::<&str>::None)?;
                map.serialize_entry("unmapped", &true)?;
            }
            CommonMapping::Omitted => {}
        }
        if !self.secondary.is_empty() {
            map.serialize_entry("secondary", &self.secondary)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for UnitStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Raw {
            local: String,
            #[serde(default, deserialize_with = "deserialize_double_option")]
            primary: Option<Option<String>>,
            #[serde(default)]
            secondary: Vec<String>,
            #[serde(default)]
            unmapped: Option<bool>,
        }
        let raw = Raw::deserialize(deserializer)?;
        Ok(Self {
            local: raw.local,
            primary: CommonMapping::from_raw(raw.primary, raw.unmapped),
            secondary: raw.secondary,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnitAssignment {
    pub assignment_id: String,
    pub agency: String,
    pub id: String,
    pub callsign: String,
    pub kind: UnitKind,
    pub status: UnitStatus,
    pub active: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub dispatched_at: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub status_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disposition {
    pub local: Option<String>,
    pub common: CommonMapping,
    pub agency: Option<String>,
    pub primary: Option<bool>,
}

impl Serialize for Disposition {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        if let Some(local) = &self.local {
            map.serialize_entry("local", local)?;
        }
        match &self.common {
            CommonMapping::Mapped(code) => map.serialize_entry("common", code)?,
            CommonMapping::Unmapped => {
                map.serialize_entry("common", &Option::<&str>::None)?;
                map.serialize_entry("unmapped", &true)?;
            }
            CommonMapping::Omitted => {}
        }
        if let Some(agency) = &self.agency {
            map.serialize_entry("agency", agency)?;
        }
        if let Some(primary) = self.primary {
            map.serialize_entry("primary", &primary)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Disposition {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Raw {
            #[serde(default)]
            local: Option<String>,
            #[serde(default, deserialize_with = "deserialize_double_option")]
            common: Option<Option<String>>,
            #[serde(default)]
            agency: Option<String>,
            #[serde(default)]
            primary: Option<bool>,
            #[serde(default)]
            unmapped: Option<bool>,
        }
        let raw = Raw::deserialize(deserializer)?;
        Ok(Self {
            local: raw.local,
            common: CommonMapping::from_raw(raw.common, raw.unmapped),
            agency: raw.agency,
            primary: raw.primary,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetyReport {
    pub id: String,
    pub scene_status: SceneStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_by_agency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SafetySource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applies_to: Option<Vec<Discipline>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_location: Option<Location>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub asserted_at: OffsetDateTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub withdrawn_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafetySection {
    pub reports: Vec<SafetyReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEvent {
    pub id: String,
    pub kind: TimelineKind,
    #[serde(with = "time::serde::rfc3339::option")]
    pub at: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callsign: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<UnitStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_status: Option<IncidentStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<NoteCompleteness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Incident {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracking_id: Option<String>,
    pub revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_revision: Option<i64>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub opened_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated_at: Option<OffsetDateTime>,
    #[serde(rename = "type")]
    pub incident_type: IncidentType,
    pub status: IncidentStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<Priority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disciplines: Option<Vec<Discipline>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serving_agencies: Vec<ServingAgency>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_channel: Option<String>,
    pub location: Location,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<Vec<UnitAssignment>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dispositions: Vec<Disposition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeline: Option<Vec<TimelineEvent>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_report_available: Option<bool>,
    pub quality: QualityMap,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critical_extensions: Vec<String>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentFeed {
    pub version: String,
    pub kind: FeedKind,
    pub publisher: String,
    pub agency: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agencies: Vec<AgencyEntry>,
    pub feed: String,
    pub generation: String,
    pub sequence: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub published_at: OffsetDateTime,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registries: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_revision: Option<String>,
    pub source: SourceInfo,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critical_extensions: Vec<String>,
    pub incidents: Vec<Incident>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentDetail {
    pub version: String,
    pub kind: String,
    pub publisher: String,
    pub feed: String,
    pub id: String,
    pub revision: i64,
    pub detail_revision: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub published_at: OffsetDateTime,
    pub quality: QualityMap,
    pub timeline: Vec<TimelineEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety: Option<SafetySection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critical_extensions: Vec<String>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignedIncidentRef {
    pub publisher: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetResource {
    pub id: String,
    pub revision: i64,
    pub agency: String,
    pub callsign: String,
    pub kind: UnitKind,
    pub status: UnitStatus,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub status_at: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_incident: Option<AssignedIncidentRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<GeoPoint>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceFeed {
    pub version: String,
    pub kind: FeedKind,
    pub publisher: String,
    pub agency: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agencies: Vec<AgencyEntry>,
    pub feed: String,
    pub generation: String,
    pub sequence: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub published_at: OffsetDateTime,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registries: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping_revision: Option<String>,
    pub source: SourceInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<QualityMap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub critical_extensions: Vec<String>,
    pub resources: Vec<FleetResource>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_poll: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wait_seconds: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gzip: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eido_export: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_feeds: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exchange_put: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_compressed_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_decompressed_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_poll_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedSummary {
    pub id: String,
    pub kind: FeedKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SourceMode>,
    pub href: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Discovery {
    pub versions: Vec<String>,
    pub publisher: String,
    pub agency: String,
    pub roles: Vec<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Capabilities>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registries: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    pub feeds: Vec<FeedSummary>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions_data: BTreeMap<String, Value>,
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::*;

    fn conformance_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance")
    }

    #[test]
    fn every_valid_conformance_fixture_decodes_and_revalidates_cleanly() {
        let dir = conformance_dir().join("valid");
        let mut count = 0usize;
        for entry in fs::read_dir(&dir).expect("read valid dir") {
            let path = entry.expect("entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path).expect("read fixture");
            let raw: Value = serde_json::from_slice(&bytes).expect("parse json");
            let kind = seamline_check::six::detect_kind(&raw).expect("detect kind");
            let roundtrip = match kind {
                SixDocumentKind::Discovery => {
                    let (_, doc) = parse_discovery(&bytes).expect("parse discovery");
                    serde_json::to_value(&doc).expect("serialize discovery")
                }
                SixDocumentKind::IncidentFeed => {
                    let (_, doc) = parse_incident_feed(&bytes).expect("parse incident feed");
                    serde_json::to_value(&doc).expect("serialize incident feed")
                }
                SixDocumentKind::IncidentDetail => {
                    let (_, doc) = parse_incident_detail(&bytes).expect("parse detail");
                    serde_json::to_value(&doc).expect("serialize detail")
                }
                SixDocumentKind::ResourceFeed => {
                    let (_, doc) = parse_resource_feed(&bytes).expect("parse resource feed");
                    serde_json::to_value(&doc).expect("serialize resource feed")
                }
            };
            let report = seamline_check::six::check(&roundtrip);
            assert!(
                report.passed(),
                "round-tripped {} failed independent validation:\n{}",
                path.display(),
                report.render()
            );
            count += 1;
        }
        assert!(count >= 10, "expected >= 10 valid fixtures, saw {count}");
    }

    #[test]
    fn every_invalid_conformance_fixture_is_rejected_before_decoding() {
        let dir = conformance_dir().join("invalid");
        let mut count = 0usize;
        for entry in fs::read_dir(&dir).expect("read invalid dir") {
            let path = entry.expect("entry").path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path).expect("read fixture");
            let raw: Value = serde_json::from_slice(&bytes).expect("parse json");
            let kind = seamline_check::six::detect_kind(&raw).expect("detect kind");
            let failed = match kind {
                SixDocumentKind::Discovery => parse_discovery(&bytes).is_err(),
                SixDocumentKind::IncidentFeed => parse_incident_feed(&bytes).is_err(),
                SixDocumentKind::IncidentDetail => parse_incident_detail(&bytes).is_err(),
                SixDocumentKind::ResourceFeed => parse_resource_feed(&bytes).is_err(),
            };
            assert!(failed, "invalid fixture {} was accepted!", path.display());
            count += 1;
        }
        assert!(count >= 11, "expected >= 11 invalid fixtures, saw {count}");
    }

    #[test]
    fn oversized_payload_fails_before_json_parsing() {
        // Deliberately invalid JSON exceeding the 1 MiB detail ceiling: must
        // fail with TooLarge rather than Json.
        let oversized = vec![b'{'; seamline_check::six::DEFAULT_MAX_DETAIL_BYTES + 1];
        let err = parse_incident_detail(&oversized).expect_err("must fail size check first");
        assert!(matches!(err, SixParseError::TooLarge { .. }));
    }
}
