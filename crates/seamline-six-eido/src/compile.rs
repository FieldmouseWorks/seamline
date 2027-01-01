//! Deterministic conditional `SIX` v0.1 -> NENA `EIDO` 1.0 incident compiler
//! with strict registry resolution, injective identifier construction, `G-08`
//! unit-role agents, hard blocking on missing `secondaryUnitStatus`, and the
//! independent `seamline-check` + reverse-subset validation gate.

use std::collections::{BTreeMap, BTreeSet};

use seamline_check::{Schema, Status as CheckStatus, check_bytes};
use seamline_eido::ids::{AgencyId, AgentId, Unique, component_id, incident_tracking_id};
use seamline_eido::model::{
    Agency, Agent, Dispatch, Disposition, Eido, EidoVersion, EmergencyResource,
    Incident as EidoIncident, Location as EidoLocation, LocationContent, Note, OneOrMore, Prologue,
    Reference,
};
use seamline_eido::pidf::{
    self, CivicAddress as PidfCivic, GeoPoint as PidfPoint, PidfOptions, UsageRules,
};
use seamline_eido::registry::{
    AgencyRole, CommonPriority, DispositionCode, IncidentStatusCommon, IncidentTypeCommon,
    LocationType, PrimaryUnitStatus, ResourceTypeCommon, SecondaryUnitStatus,
};
use seamline_six::{
    AuthorizedIncident, BackendError, CaptureLevel, CommitAudit, DisclosureDomain, DisclosureLevel,
    EidoFidelity, IdentityRequest, IdentityScope, PublisherBackend, TimelineEvent, TimelineKind,
    VerticalRef, detail_domain_allowed,
};
use serde::{Deserialize, Serialize};
use time::Duration;

use crate::profile::AgencyProfile;
use crate::project::{project_raw_eido, verify_subset_equality};

/// Maximum permitted serialized EIDO JSON payload (STA-024 §3.8.1 / R12: 10 MiB).
pub const MAX_EIDO_BYTES: usize = 10 * 1024 * 1024;
/// Exact SHA-256 hex digest of NENA's pinned `Schema/openapi.yaml`
/// (`scripts/fetch-nena-schema.sh`, commit `1ea5750ba2ef4ea3ec5726222e8bf571d68b1d32`).
pub const PINNED_NENA_OPENAPI_SHA256: &str =
    "33d7261c3b7ae73facfca18268c2774455e1167d2f7c3c627ebb62b5a5789512";

/// Whole-document fidelity classification (`spec/profiles/us-nena.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fidelity {
    Exact,
    Projected,
    Blocked,
}

impl From<Fidelity> for EidoFidelity {
    fn from(value: Fidelity) -> Self {
        match value {
            Fidelity::Exact => EidoFidelity::Exact,
            Fidelity::Projected => EidoFidelity::Projected,
            Fidelity::Blocked => EidoFidelity::Blocked,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiagnosticCode {
    // Blocking prerequisite failures
    UnsupportedCriticalExtension,
    MissingTrackingId,
    InvalidTrackingId,
    NonIncidentRootForbidden,
    UnverifiedRegistry,
    MissingIncidentTypeCommon,
    InvalidIncidentTypeCommon,
    InvalidIncidentStatusCommon,
    InvalidPriorityCommon,
    MissingUnitResourceType,
    InvalidUnitResourceType,
    MissingPrimaryUnitStatus,
    InvalidPrimaryUnitStatus,
    MissingSecondaryUnitStatus,
    InvalidSecondaryUnitStatus,
    MissingCrewAgent,
    DuplicateUnitAssignment,
    InvalidAgencyId,
    InvalidUnitId,
    MissingDispositionCode,
    InvalidDispositionCode,
    InvalidLocation,
    ValidationGateFailed,
    ReverseProjectionMismatch,
    OutputTooLarge,

    // Projected / informational losses
    IssuedEidoTrackingId,
    QueueStateOmitted,
    RevisionOmitted,
    DetailRevisionOmitted,
    QualityMetadataOmitted,
    UnitRoleAgent,
    UnitAssignmentMetadataOmitted,
    UnitHistoryOmitted,
    SafetyReportsOmitted,
    DispositionAgencyOmitted,
    NonEllipsoidalAltitudeOmitted,
    UncertaintyOmitted,
    PointTimestampOmitted,
    FreeTextLocationProjected,
    LocationUnavailable,
    IncompleteNarrativeAdvisory,
}

impl DiagnosticCode {
    pub fn as_code_str(self) -> String {
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("{self:?}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub path: String,
    pub severity: Severity,
}

impl Diagnostic {
    fn info(code: DiagnosticCode, path: impl Into<String>) -> Self {
        Self {
            code,
            path: path.into(),
            severity: Severity::Info,
        }
    }

    fn warn(code: DiagnosticCode, path: impl Into<String>) -> Self {
        Self {
            code,
            path: path.into(),
            severity: Severity::Warning,
        }
    }

    fn error(code: DiagnosticCode, path: impl Into<String>) -> Self {
        Self {
            code,
            path: path.into(),
            severity: Severity::Error,
        }
    }
}

/// Complete output of [`compile_incident`], including validated JSON bytes when
/// compilation succeeded and passed the independent validation + reverse-subset
/// gate.
#[derive(Debug, Clone)]
pub struct CompileResult {
    pub eido: Option<Eido>,
    pub json_bytes: Option<Vec<u8>>,
    pub fidelity: Fidelity,
    pub subset_exact: bool,
    pub diagnostics: Vec<Diagnostic>,
}

/// Explicitly issues (or retrieves) a durable EIDO Incident Tracking URN for
/// `(profile.issuing_element, publisher, six_incident_id)` via
/// [`PublisherBackend::resolve_ids`].
///
/// MUST ONLY be invoked from publication preparation or an explicit CLI
/// operation — NEVER during read-only HTTP `GET`.
pub fn issue_or_lookup_tracking_id(
    backend: &dyn PublisherBackend,
    profile: &AgencyProfile,
    publisher: &str,
    six_incident_id: &str,
    audit: CommitAudit<'_>,
) -> Result<(String, bool), BackendError> {
    if !profile.allow_identity_issuance {
        return Err(BackendError::IdentityConflict);
    }
    // Encode `(publisher, six_incident_id)` injectively so two distinct
    // publishers sharing one issuing element NEVER collide on the same URN.
    let id_tuple = encode_tuple(&[publisher.as_bytes(), six_incident_id.as_bytes()]);
    let unique =
        Unique::from_bytes_hex("six", &id_tuple).map_err(|_| BackendError::IdentityConflict)?;
    let proposed = incident_tracking_id(&unique, &profile.issuing_element);
    let resolved = backend.resolve_ids(
        &[IdentityRequest {
            publisher: publisher.to_owned(),
            scope: IdentityScope::EidoIncident {
                issuer: profile.issuing_element.to_string(),
            },
            source_id: six_incident_id.to_owned(),
            proposed_id: Some(proposed),
        }],
        audit,
    )?;
    let entry = resolved.into_iter().next().ok_or(BackendError::Corrupt)?;
    Ok((entry.canonical_id, entry.newly_allocated))
}

/// Compiles one authorized `SIX` v0.1 incident into a validated NENA `EIDO` 1.0
/// document, enforcing:
/// - Verified local NENA STA-021.1b registry editions for every consumed registry;
/// - Deterministic injective component & agent IDs (never lossy punctuation stripping);
/// - Hard `Blocked` on missing/empty `secondaryUnitStatus`, unmapped required
///   codes, or `require_crew_agents` violation;
/// - Independent `seamline_check::check_bytes` gate requiring the pinned NENA
///   OpenAPI schema, 0 schema errors, 0 rule failures, AND 0 warnings;
/// - Independent reverse-subset equality check over emitted raw JSON + PIDF XML.
pub fn compile_incident(
    input: &AuthorizedIncident<'_>,
    profile: &AgencyProfile,
    issued_tracking_id: Option<&str>,
    schema: &Schema,
) -> CompileResult {
    let mut diags: Vec<Diagnostic> = Vec::new();
    let mut subset_exact = true;
    let inc = input.incident;

    // 0. Block unsupported critical extensions at ALL three scopes (feed,
    //    incident, detail) BEFORE any translation occurs.
    if !input.feed_critical_extensions.is_empty() {
        diags.push(Diagnostic::error(
            DiagnosticCode::UnsupportedCriticalExtension,
            "feed.criticalExtensions",
        ));
    }
    if !inc.critical_extensions.is_empty() {
        diags.push(Diagnostic::error(
            DiagnosticCode::UnsupportedCriticalExtension,
            "incident.criticalExtensions",
        ));
    }
    if input
        .detail
        .is_some_and(|d| !d.critical_extensions.is_empty())
    {
        diags.push(Diagnostic::error(
            DiagnosticCode::UnsupportedCriticalExtension,
            "detail.criticalExtensions",
        ));
    }
    if !diags.is_empty() {
        return blocked(diags);
    }

    // 0b. Enforce pinned NENA OpenAPI schema digest before running the gate.
    if schema.sha256 != PINNED_NENA_OPENAPI_SHA256 {
        diags.push(Diagnostic::error(
            DiagnosticCode::ValidationGateFailed,
            "schema.sha256",
        ));
        return blocked(diags);
    }

    // 1. Validate & resolve root Incident Tracking URN.
    let (root_urn, used_issued_urn) = match &inc.tracking_id {
        Some(urn) => match validate_tracking_urn(urn) {
            Ok(()) => (urn.clone(), false),
            Err(code) => {
                diags.push(Diagnostic::error(code, "incident.trackingId"));
                return blocked(diags);
            }
        },
        None => match issued_tracking_id {
            Some(urn) => match validate_tracking_urn(urn) {
                Ok(()) => {
                    diags.push(Diagnostic::info(
                        DiagnosticCode::IssuedEidoTrackingId,
                        "incident.trackingId",
                    ));
                    (urn.to_owned(), true)
                }
                Err(code) => {
                    diags.push(Diagnostic::error(code, "incident.trackingId"));
                    return blocked(diags);
                }
            },
            None => {
                diags.push(Diagnostic::error(
                    DiagnosticCode::MissingTrackingId,
                    "incident.trackingId",
                ));
                return blocked(diags);
            }
        },
    };

    // 2. Always diagnose mandatory SIX v0.1 operational fields that EIDO cannot represent.
    diags.push(Diagnostic::info(
        DiagnosticCode::RevisionOmitted,
        "incident.revision",
    ));
    diags.push(Diagnostic::info(
        DiagnosticCode::QueueStateOmitted,
        "incident.status.queue",
    ));
    diags.push(Diagnostic::info(
        DiagnosticCode::QualityMetadataOmitted,
        "incident.quality",
    ));
    if inc.detail_revision.is_some() {
        diags.push(Diagnostic::info(
            DiagnosticCode::DetailRevisionOmitted,
            "incident.detailRevision",
        ));
    }

    // 3. Resolve & verify EVERY consumed registry edition against pinned STA-021.1b editions.
    let resolve_reg = |key: &str, expected: &str| -> bool {
        let ed = input
            .registries
            .get(key)
            .or_else(|| profile.default_registries.get(key))
            .map(String::as_str);
        ed == Some(expected)
    };

    if !resolve_reg("incidentType", "nena:sta021.1b:3.2") {
        diags.push(Diagnostic::error(
            DiagnosticCode::UnverifiedRegistry,
            "registries.incidentType",
        ));
    }
    if !inc.status.common.is_empty() && !resolve_reg("incidentStatus", "nena:sta021.1b:3.3") {
        diags.push(Diagnostic::error(
            DiagnosticCode::UnverifiedRegistry,
            "registries.incidentStatus",
        ));
    }
    if !inc.dispositions.is_empty() && !resolve_reg("disposition", "nena:sta021.1b:3.5") {
        diags.push(Diagnostic::error(
            DiagnosticCode::UnverifiedRegistry,
            "registries.disposition",
        ));
    }
    let units = inc.units.as_deref().unwrap_or(&[]);
    if !units.is_empty() {
        if !resolve_reg("primaryUnitStatus", "nena:sta021.1b:3.9") {
            diags.push(Diagnostic::error(
                DiagnosticCode::UnverifiedRegistry,
                "registries.primaryUnitStatus",
            ));
        }
        if !resolve_reg("secondaryUnitStatus", "nena:sta021.1b:3.10") {
            diags.push(Diagnostic::error(
                DiagnosticCode::UnverifiedRegistry,
                "registries.secondaryUnitStatus",
            ));
        }
        if !resolve_reg("resourceType", "nena:sta021.1b:3.11") {
            diags.push(Diagnostic::error(
                DiagnosticCode::UnverifiedRegistry,
                "registries.resourceType",
            ));
        }
    }

    // 4. Validate incident type, statuses, priority, and dispositions.
    let inc_type_common = match inc.incident_type.common.as_mapped() {
        Some(code) => match IncidentTypeCommon::new(code) {
            Ok(valid) => Some(valid),
            Err(_) => {
                diags.push(Diagnostic::error(
                    DiagnosticCode::InvalidIncidentTypeCommon,
                    "incident.type.common",
                ));
                None
            }
        },
        None => {
            diags.push(Diagnostic::error(
                DiagnosticCode::MissingIncidentTypeCommon,
                "incident.type.common",
            ));
            None
        }
    };

    let mut inc_statuses = Vec::with_capacity(inc.status.common.len());
    for (idx, code) in inc.status.common.iter().enumerate() {
        match IncidentStatusCommon::new(code) {
            Ok(valid) => inc_statuses.push(valid),
            Err(_) => diags.push(Diagnostic::error(
                DiagnosticCode::InvalidIncidentStatusCommon,
                format!("incident.status.common[{idx}]"),
            )),
        }
    }

    let common_priority = match inc.priority.as_ref().and_then(|p| p.common) {
        Some(p) => match CommonPriority::new(i64::from(p)) {
            Ok(valid) => Some(valid),
            Err(_) => {
                diags.push(Diagnostic::error(
                    DiagnosticCode::InvalidPriorityCommon,
                    "incident.priority.common",
                ));
                None
            }
        },
        None => None,
    };

    // Owning agency & base timestamp.
    let owning_agency = profile.owning_agency.clone();
    let owning_agency_ref = Reference::to(owning_agency.as_str());
    let base_ts = inc
        .updated_at
        .or(inc.opened_at)
        .unwrap_or(input.published_at);

    // 5. Build agency directory (owning agency FIRST, incidentOwningAgencyIndicator=true).
    let mut agencies_map: BTreeMap<String, Agency> = BTreeMap::new();
    let owning_roles = OneOrMore::new(profile.owning_agency_roles.clone())
        .expect("validated profile owning_agency_roles");
    let owning_types = OneOrMore::new(profile.owning_agency_type.clone())
        .expect("validated profile owning_agency_type");
    let owning_entry = Agency {
        prologue: Prologue {
            id: owning_agency.to_string(),
            last_update: base_ts,
            updated_by_agency: owning_agency_ref.clone(),
            updated_by_agent: None,
        },
        agency_role_description_registry_text: owning_roles,
        agency_type: owning_types,
        incident_owning_agency_indicator: Some(true),
    };

    let mut ensure_partner_agency = |domain: &str,
                                     path: &str,
                                     default_service: &str,
                                     diags: &mut Vec<Diagnostic>|
     -> Option<AgencyId> {
        let aid = match AgencyId::new(domain) {
            Ok(a) => a,
            Err(_) => {
                diags.push(Diagnostic::error(DiagnosticCode::InvalidAgencyId, path));
                return None;
            }
        };
        if aid != owning_agency && !agencies_map.contains_key(aid.as_str()) {
            let (roles, types) = if let Some(entry) = profile.agencies.get(aid.as_str()) {
                (
                    OneOrMore::new(entry.roles.clone()).expect("validated roles"),
                    OneOrMore::new(entry.agency_type.clone()).expect("validated types"),
                )
            } else {
                (
                    OneOrMore::one(AgencyRole::new("Dispatched").expect("static role")),
                    OneOrMore::one(default_service.to_owned()),
                )
            };
            agencies_map.insert(
                aid.to_string(),
                Agency {
                    prologue: Prologue {
                        id: aid.to_string(),
                        last_update: base_ts,
                        updated_by_agency: owning_agency_ref.clone(),
                        updated_by_agent: None,
                    },
                    agency_role_description_registry_text: roles,
                    agency_type: types,
                    incident_owning_agency_indicator: None,
                },
            );
        }
        Some(aid)
    };

    for (idx, sa) in inc.serving_agencies.iter().enumerate() {
        let svc = sa
            .discipline
            .map(discipline_to_service_type)
            .unwrap_or("psap");
        let _ = ensure_partner_agency(
            &sa.agency,
            &format!("incident.servingAgencies[{idx}].agency"),
            svc,
            &mut diags,
        );
    }

    // 6. Compile units -> EmergencyResource + Dispatch + injective G-08 Unit-Role Agent.
    let mut agents_by_id: BTreeMap<String, Agent> = BTreeMap::new();
    let mut resources: Vec<EmergencyResource> = Vec::new();
    let mut resources_by_agency: BTreeMap<String, Vec<Reference>> = BTreeMap::new();
    let mut seen_res_ids: BTreeSet<String> = BTreeSet::new();

    for (idx, u) in units.iter().enumerate() {
        let upath = format!("incident.units[{idx}]");
        if profile.require_crew_agents {
            diags.push(Diagnostic::error(
                DiagnosticCode::MissingCrewAgent,
                format!("{upath}.agents"),
            ));
            continue;
        }
        let Some(unit_agency) =
            ensure_partner_agency(&u.agency, &format!("{upath}.agency"), "psap", &mut diags)
        else {
            continue;
        };

        let res_type = match u.kind.common.as_mapped() {
            Some(c) => match ResourceTypeCommon::new(c) {
                Ok(v) => Some(v),
                Err(_) => {
                    diags.push(Diagnostic::error(
                        DiagnosticCode::InvalidUnitResourceType,
                        format!("{upath}.kind.common"),
                    ));
                    None
                }
            },
            None => {
                diags.push(Diagnostic::error(
                    DiagnosticCode::MissingUnitResourceType,
                    format!("{upath}.kind.common"),
                ));
                None
            }
        };

        let pri_status = match u.status.primary.as_mapped() {
            Some(c) => match PrimaryUnitStatus::new(c) {
                Ok(v) => Some(v),
                Err(_) => {
                    diags.push(Diagnostic::error(
                        DiagnosticCode::InvalidPrimaryUnitStatus,
                        format!("{upath}.status.primary"),
                    ));
                    None
                }
            },
            None => {
                diags.push(Diagnostic::error(
                    DiagnosticCode::MissingPrimaryUnitStatus,
                    format!("{upath}.status.primary"),
                ));
                None
            }
        };

        // HARD BLOCK on missing or empty secondaryUnitStatus (Blueprint §5.3).
        let mut sec_statuses = Vec::with_capacity(u.status.secondary.len());
        if u.status.secondary.is_empty() {
            diags.push(Diagnostic::error(
                DiagnosticCode::MissingSecondaryUnitStatus,
                format!("{upath}.status.secondary"),
            ));
        } else {
            for (s_idx, s) in u.status.secondary.iter().enumerate() {
                match SecondaryUnitStatus::new(s) {
                    Ok(v) => sec_statuses.push(v),
                    Err(_) => diags.push(Diagnostic::error(
                        DiagnosticCode::InvalidSecondaryUnitStatus,
                        format!("{upath}.status.secondary[{s_idx}]"),
                    )),
                }
            }
        }

        let unit_agent_id = match AgentId::unit_role(&u.id, &unit_agency) {
            Ok(id) => id,
            Err(_) => {
                diags.push(Diagnostic::error(
                    DiagnosticCode::InvalidUnitId,
                    format!("{upath}.id"),
                ));
                continue;
            }
        };

        let (Some(res_type), Some(pri_status), Ok(sec_one_or_more)) =
            (res_type, pri_status, OneOrMore::new(sec_statuses))
        else {
            continue;
        };

        diags.push(Diagnostic::info(DiagnosticCode::UnitRoleAgent, &upath));
        diags.push(Diagnostic::info(
            DiagnosticCode::UnitAssignmentMetadataOmitted,
            format!("{upath}.assignmentId"),
        ));

        let unit_ts = u.status_at.or(u.dispatched_at).unwrap_or(base_ts);
        let agent_id_str = unit_agent_id.to_string();
        agents_by_id
            .entry(agent_id_str.clone())
            .or_insert_with(|| Agent {
                prologue: Prologue {
                    id: agent_id_str.clone(),
                    last_update: unit_ts,
                    updated_by_agency: owning_agency_ref.clone(),
                    updated_by_agent: None,
                },
                agent_role_registry_text: OneOrMore::one(profile.unit_role_agent_role.clone()),
                agency_reference: Reference::to(unit_agency.as_str()),
                agent_workstation_position_identification: None,
            });

        // Injective assignment component ID from length-prefixed tuple (assignment_id, agency, id).
        let tuple_bytes = encode_tuple(&[
            inc.id.as_bytes(),
            u.assignment_id.as_bytes(),
            u.agency.as_bytes(),
            u.id.as_bytes(),
        ]);
        let res_unique = match Unique::from_bytes_hex("res", &tuple_bytes) {
            Ok(unq) => unq,
            Err(_) => {
                diags.push(Diagnostic::error(DiagnosticCode::InvalidUnitId, &upath));
                continue;
            }
        };
        let res_comp_id = component_id(&res_unique, &unit_agency);
        if !seen_res_ids.insert(res_comp_id.clone()) {
            // Never fall back to array position: block ambiguous duplicate assignment tuples.
            diags.push(Diagnostic::error(
                DiagnosticCode::DuplicateUnitAssignment,
                format!("{upath}.assignmentId"),
            ));
            continue;
        }

        resources_by_agency
            .entry(unit_agency.to_string())
            .or_default()
            .push(Reference::to(&res_comp_id));

        resources.push(EmergencyResource {
            prologue: Prologue {
                id: res_comp_id,
                last_update: unit_ts,
                updated_by_agency: owning_agency_ref.clone(),
                updated_by_agent: None,
            },
            emergency_resource_type_common_registry_text: res_type,
            emergency_resource_type_internal_text: Some(u.kind.local.clone()),
            resource_attribute_registry_text: Vec::new(),
            emergency_resource_name: Some(u.callsign.clone()),
            primary_unit_status_registry_text: pri_status,
            secondary_unit_status_registry_text: sec_one_or_more,
            unit_status_internal: vec![u.status.local.clone()],
            agent_reference: OneOrMore::one(Reference::to(agent_id_str)),
            unit_location_reference: None,
            eta: None,
        });
    }

    // 7. Compile dispositions.
    let mut eido_dispositions = Vec::with_capacity(inc.dispositions.len());
    for (idx, d) in inc.dispositions.iter().enumerate() {
        let dpath = format!("incident.dispositions[{idx}]");
        let code = match d.common.as_mapped() {
            Some(c) => match DispositionCode::new(c) {
                Ok(valid) => valid,
                Err(_) => {
                    diags.push(Diagnostic::error(
                        DiagnosticCode::InvalidDispositionCode,
                        format!("{dpath}.common"),
                    ));
                    continue;
                }
            },
            None => {
                diags.push(Diagnostic::error(
                    DiagnosticCode::MissingDispositionCode,
                    format!("{dpath}.common"),
                ));
                continue;
            }
        };
        if d.agency.is_some() {
            diags.push(Diagnostic::info(
                DiagnosticCode::DispositionAgencyOmitted,
                format!("{dpath}.agency"),
            ));
        }
        let disp_bytes = encode_tuple(&[
            inc.id.as_bytes(),
            &idx.to_be_bytes(),
            code.as_str().as_bytes(),
        ]);
        let disp_unique = Unique::from_bytes_hex("disp", &disp_bytes).expect("hex unique");
        eido_dispositions.push(Disposition {
            prologue: Prologue {
                id: component_id(&disp_unique, &owning_agency),
                last_update: base_ts,
                updated_by_agency: owning_agency_ref.clone(),
                updated_by_agent: None,
            },
            disposition_common_registry_code: code,
            disposition_primary_indicator: d.primary,
            disposition_description_text: d.local.clone(),
        });
    }

    // 8. Compile Location -> PIDF-LO (`locationComponent`).
    let mut location_components = Vec::new();
    let mut location_refs = Vec::new();
    let mut allow_point_altitude_omission = false;

    let retention_expires = match profile.pidf_retention_seconds {
        Some(secs) => {
            if !(1..=crate::profile::MAX_PIDF_RETENTION_SECONDS).contains(&secs) {
                diags.push(Diagnostic::error(
                    DiagnosticCode::InvalidLocation,
                    "profile.pidfRetentionSeconds",
                ));
                None
            } else {
                match input.published_at.checked_add(Duration::seconds(secs)) {
                    Some(exp) => Some(exp),
                    None => {
                        diags.push(Diagnostic::error(
                            DiagnosticCode::InvalidLocation,
                            "profile.pidfRetentionSeconds",
                        ));
                        None
                    }
                }
            }
        }
        None => None,
    };

    let usage_rules = UsageRules {
        retransmission_allowed: profile.pidf_retransmission_allowed,
        retention_expires,
    };

    let civic_opt: Option<PidfCivic> = build_pidf_civic(inc, &mut diags);
    let (point_opt, point_method): (Option<PidfPoint>, Option<&str>) = match &inc.location.point {
        Some(pt) => {
            if pt.uncertainty_m.is_some() {
                diags.push(Diagnostic::warn(
                    DiagnosticCode::UncertaintyOmitted,
                    "incident.location.point.uncertaintyM",
                ));
                subset_exact = false;
            }
            if pt.observed_at.is_some() {
                diags.push(Diagnostic::warn(
                    DiagnosticCode::PointTimestampOmitted,
                    "incident.location.point.observedAt",
                ));
                subset_exact = false;
            }
            let alt = match (pt.altitude_m, pt.vertical_ref) {
                (Some(a), Some(VerticalRef::Wgs84Ellipsoidal | VerticalRef::Haae)) => Some(a),
                (Some(_), _) => {
                    diags.push(Diagnostic::warn(
                        DiagnosticCode::NonEllipsoidalAltitudeOmitted,
                        "incident.location.point.altitudeM",
                    ));
                    subset_exact = false;
                    allow_point_altitude_omission = true;
                    None
                }
                (None, _) => None,
            };
            let m = pt
                .method
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            (
                Some(PidfPoint {
                    latitude: pt.lat,
                    longitude: pt.lon,
                    altitude_meters: alt,
                }),
                m,
            )
        }
        None => (None, None),
    };

    if civic_opt.is_some() || point_opt.is_some() {
        let loc_unique = Unique::from_bytes_hex("loc", inc.id.as_bytes()).expect("hex unique");
        let loc_comp_id = component_id(&loc_unique, &owning_agency);
        let entity = format!("pres:{}@{}", loc_unique.as_str(), owning_agency);

        let pidf_opts = PidfOptions {
            civic_method: None,
            point_method,
            usage_rules: usage_rules.clone(),
        };
        match pidf::location_with_options(&entity, civic_opt.as_ref(), point_opt, &pidf_opts) {
            Ok(xml) => {
                let mut cross_streets = Vec::new();
                for cs in &inc.location.cross_streets {
                    if cs.trim().is_empty() {
                        continue;
                    }
                    let cs_civic = PidfCivic {
                        loc: Some(cs.clone()),
                        ..PidfCivic::default()
                    };
                    match pidf::location_with_options(&entity, Some(&cs_civic), None, &pidf_opts) {
                        Ok(cs_xml) => cross_streets.push(cs_xml),
                        Err(_) => diags.push(Diagnostic::error(
                            DiagnosticCode::InvalidLocation,
                            "incident.location.crossStreets",
                        )),
                    }
                }
                let desc = inc
                    .location
                    .detail
                    .clone()
                    .or_else(|| inc.location.text.clone())
                    .or_else(|| inc.location.place_name.clone());
                location_refs.push(Reference::to(&loc_comp_id));
                location_components.push(EidoLocation {
                    prologue: Prologue {
                        id: loc_comp_id,
                        last_update: base_ts,
                        updated_by_agency: owning_agency_ref.clone(),
                        updated_by_agent: None,
                    },
                    location_type_description_registry_text: LocationType::new("CurrentIncident")
                        .expect("static LocationType"),
                    content: LocationContent::ByValue(xml),
                    location_description_text: desc,
                    cross_street_by_value: cross_streets,
                    intersecting_street_by_value: Vec::new(),
                });
            }
            Err(_) => {
                diags.push(Diagnostic::error(
                    DiagnosticCode::InvalidLocation,
                    "incident.location",
                ));
            }
        }
    } else if inc.location.availability.is_some() {
        diags.push(Diagnostic::info(
            DiagnosticCode::LocationUnavailable,
            "incident.location.availability",
        ));
    }

    // 9. Compile authorized plain-text remarks -> notesComponent (NEVER flatten
    //    safety reports; enforce the SAME per-domain disclosure ceiling as the receiver!).
    let notes_permitted = match input.detail {
        Some(det) => detail_domain_allowed(inc, det, DisclosureDomain::Notes),
        None => inc.quality.notes.as_ref().map(|q| q.disclosure) != Some(DisclosureLevel::Withheld),
    };

    let source_timeline: &[TimelineEvent] = match input.detail {
        Some(det) => &det.timeline,
        None => inc.timeline.as_deref().unwrap_or(&[]),
    };

    let has_unit_history = source_timeline
        .iter()
        .any(|ev| ev.kind == TimelineKind::UnitStatus);
    if has_unit_history {
        diags.push(Diagnostic::info(
            DiagnosticCode::UnitHistoryOmitted,
            "timeline.unitStatus",
        ));
    }
    if inc.safety_report_available == Some(true)
        || input
            .detail
            .and_then(|d| d.safety.as_ref())
            .is_some_and(|s| !s.reports.is_empty())
    {
        diags.push(Diagnostic::info(
            DiagnosticCode::SafetyReportsOmitted,
            "detail.safety.reports",
        ));
    }

    let mut remark_events: Vec<&TimelineEvent> = if notes_permitted {
        source_timeline
            .iter()
            .filter(|ev| ev.kind == TimelineKind::Remark && ev.text.is_some())
            .collect()
    } else {
        Vec::new()
    };
    remark_events.sort_by(|a, b| {
        a.at.cmp(&b.at)
            .then_with(|| a.sequence.cmp(&b.sequence))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.text.cmp(&b.text))
    });

    let mut notes_components = Vec::new();
    let mut notes_refs = Vec::new();

    for (idx, ev) in remark_events.into_iter().enumerate() {
        let text = ev.text.as_deref().expect("filtered Some");
        let note_bytes = encode_tuple(&[inc.id.as_bytes(), ev.id.as_bytes(), &idx.to_be_bytes()]);
        let note_unique = Unique::from_bytes_hex("note", &note_bytes).expect("hex unique");
        let note_id = component_id(&note_unique, &owning_agency);
        notes_refs.push(Reference::to(&note_id));
        notes_components.push(Note {
            prologue: Prologue {
                id: note_id,
                last_update: ev.at.unwrap_or(base_ts),
                updated_by_agency: owning_agency_ref.clone(),
                updated_by_agent: None,
            },
            notes_action_comments: Note::html_from_text(text),
            agent_reference: None,
        });
    }

    let notes_partial = inc
        .quality
        .notes
        .as_ref()
        .is_some_and(|q| matches!(q.capture, CaptureLevel::Partial | CaptureLevel::Unknown))
        || input
            .detail
            .and_then(|d| d.quality.notes.as_ref())
            .is_some_and(|q| matches!(q.capture, CaptureLevel::Partial | CaptureLevel::Unknown));
    let mut advisory_note_id: Option<String> = None;
    if profile.compatibility_advisory && notes_partial {
        let adv_unique = Unique::from_bytes_hex("adv", inc.id.as_bytes()).expect("hex unique");
        let adv_id = component_id(&adv_unique, &owning_agency);
        advisory_note_id = Some(adv_id.clone());
        notes_refs.push(Reference::to(&adv_id));
        notes_components.push(Note {
            prologue: Prologue {
                id: adv_id,
                last_update: base_ts,
                updated_by_agency: owning_agency_ref.clone(),
                updated_by_agent: None,
            },
            notes_action_comments: Note::html_from_text(
                "[INCOMPLETE NARRATIVE] Source narrative capture is partial or unknown in SIX.",
            ),
            agent_reference: None,
        });
        diags.push(Diagnostic::info(
            DiagnosticCode::IncompleteNarrativeAdvisory,
            "incident.quality.notes",
        ));
    }

    // Abort BEFORE constructing EIDO if any blocking diagnostic occurred.
    if diags.iter().any(|d| d.severity == Severity::Error) {
        return blocked(diags);
    }

    let inc_type_common = inc_type_common.expect("checked no error diagnostics");

    // 10. Assemble deterministic EIDO 1.0 struct.
    let inc_unique = Unique::from_bytes_hex("inc", inc.id.as_bytes()).expect("hex unique");
    let inc_comp_id = component_id(&inc_unique, &owning_agency);
    let beat_or_group = inc
        .serving_agencies
        .iter()
        .find_map(|sa| sa.beat.clone().or_else(|| sa.dispatch_group.clone()));

    let mut dispatch_components = Vec::new();
    for (ag_id_str, res_refs) in resources_by_agency {
        let disp_bytes = encode_tuple(&[inc.id.as_bytes(), ag_id_str.as_bytes()]);
        let disp_unique = Unique::from_bytes_hex("dcomp", &disp_bytes).expect("hex unique");
        dispatch_components.push(Dispatch {
            prologue: Prologue {
                id: component_id(&disp_unique, &owning_agency),
                last_update: base_ts,
                updated_by_agency: owning_agency_ref.clone(),
                updated_by_agent: None,
            },
            agency_reference: Some(Reference::to(ag_id_str)),
            agent_reference: None,
            emergency_resource_reference: res_refs,
        });
    }

    let mut all_agencies = vec![owning_entry];
    all_agencies.extend(agencies_map.into_values());

    let eido = Eido {
        prologue: Prologue {
            id: root_urn,
            last_update: base_ts,
            updated_by_agency: owning_agency_ref.clone(),
            updated_by_agent: None,
        },
        eido_version: EidoVersion::V1_0,
        issuing_element_identification: profile.issuing_element.clone(),
        incident_component: Some(EidoIncident {
            prologue: Prologue {
                id: inc_comp_id,
                last_update: base_ts,
                updated_by_agency: owning_agency_ref,
                updated_by_agent: None,
            },
            incident_type_internal_code: Some(inc.incident_type.local.clone()),
            incident_type_internal_text: inc.incident_type.text.clone(),
            incident_type_common_registry_text: inc_type_common,
            incident_status_internal_text: vec![inc.status.local.clone()],
            incident_status_common_registry_text: inc_statuses,
            internal_incident_id: inc.number.clone(),
            agent_reference: Vec::new(),
            location_reference: location_refs,
            incident_priority_internal_text: inc.priority.as_ref().and_then(|p| p.local.clone()),
            incident_common_priority_number: common_priority,
            beat_or_dispatch_group_text: beat_or_group,
            disposition_component: eido_dispositions,
            notes_reference: notes_refs,
        }),
        dispatch_component: dispatch_components,
        agency_component: OneOrMore::new(all_agencies).expect("owning agency present"),
        agent_component: agents_by_id.into_values().collect(),
        notes_component: notes_components,
        location_component: location_components,
        emergency_resource_component: resources,
    };

    // 11. Independent Validation Gate (Blueprint §5.6):
    //     - Exact byte size ceiling (<= 10 MiB)
    //     - Raw JSON through `seamline_check::check_bytes` with pinned NENA OpenAPI schema
    //     - ZERO schema errors, ZERO rule failures, ZERO warnings!
    //     - Independent reverse-subset equality check over emitted raw JSON + PIDF XML!
    let mut json_bytes = match serde_json::to_vec_pretty(&eido) {
        Ok(b) => b,
        Err(_) => {
            diags.push(Diagnostic::error(DiagnosticCode::ValidationGateFailed, "$"));
            return blocked(diags);
        }
    };
    json_bytes.push(b'\n');

    if json_bytes.len() > MAX_EIDO_BYTES {
        diags.push(Diagnostic::error(DiagnosticCode::OutputTooLarge, "$"));
        return blocked(diags);
    }

    let raw_val: serde_json::Value = match serde_json::from_slice(&json_bytes) {
        Ok(v) => v,
        Err(_) => {
            diags.push(Diagnostic::error(DiagnosticCode::ValidationGateFailed, "$"));
            return blocked(diags);
        }
    };

    let report = check_bytes(json_bytes.len(), &raw_val, Some(schema));
    let schema_ok = report.schema_errors.as_ref().is_some_and(Vec::is_empty);
    let no_fails_or_warns = report
        .rules
        .iter()
        .all(|r| r.status != CheckStatus::Fail && r.status != CheckStatus::Warn);
    if !schema_ok || !no_fails_or_warns {
        diags.push(Diagnostic::error(DiagnosticCode::ValidationGateFailed, "$"));
        return blocked(diags);
    }

    // Reverse-subset projection check (independently derives expected remarks
    // from authorized source without trusting forward-compiler filtering).
    match project_raw_eido(&raw_val, used_issued_urn, advisory_note_id.as_deref()) {
        Ok(projected) => {
            let mismatches = verify_subset_equality(
                inc,
                input.detail,
                &projected,
                allow_point_altitude_omission,
            );
            if !mismatches.is_empty() {
                diags.push(Diagnostic::error(
                    DiagnosticCode::ReverseProjectionMismatch,
                    mismatches.join("; "),
                ));
                return blocked(diags);
            }
        }
        Err(err) => {
            diags.push(Diagnostic::error(
                DiagnosticCode::ReverseProjectionMismatch,
                err.to_string(),
            ));
            return blocked(diags);
        }
    }

    let fidelity = if diags.is_empty() && subset_exact {
        Fidelity::Exact
    } else {
        Fidelity::Projected
    };

    CompileResult {
        eido: Some(eido),
        json_bytes: Some(json_bytes),
        fidelity,
        subset_exact,
        diagnostics: diags,
    }
}

fn blocked(diagnostics: Vec<Diagnostic>) -> CompileResult {
    CompileResult {
        eido: None,
        json_bytes: None,
        fidelity: Fidelity::Blocked,
        subset_exact: false,
        diagnostics,
    }
}

fn build_pidf_civic(
    inc: &seamline_six::Incident,
    diags: &mut Vec<Diagnostic>,
) -> Option<PidfCivic> {
    let mut civic = PidfCivic::default();
    if let Some(c) = &inc.location.civic {
        civic.country = c.country.clone();
        civic.a1 = c.state.clone();
        civic.a2 = c.county.clone();
        civic.a3 = c.city.clone();
        civic.pc = c.postal_code.clone();
        civic.hno = c.house_number.clone();
        civic.hns = c.house_number_suffix.clone();
        civic.prd = c.prefix_direction.clone();
        civic.rd = c.street.clone();
        civic.sts = c.street_type.clone();
        civic.pod = c.post_direction.clone();
        civic.bld = c.building.clone();
        civic.flr = c.floor.clone();
        civic.unit = c.unit.clone();
    }
    if let Some(place) = &inc.location.place_name
        && !place.trim().is_empty()
    {
        civic.nam = Some(place.clone());
    }
    if let Some(detail) = &inc.location.detail
        && !detail.trim().is_empty()
    {
        civic.loc = Some(detail.clone());
    }

    if civic.has_meaningful_content() {
        return Some(civic);
    }

    // Free-text-only fallback when neither structured civic nor point exists.
    if inc.location.point.is_none()
        && let Some(text) = &inc.location.text
        && !text.trim().is_empty()
    {
        civic.loc = Some(text.clone());
        diags.push(Diagnostic::info(
            DiagnosticCode::FreeTextLocationProjected,
            "incident.location.text",
        ));
        return Some(civic);
    }

    None
}

fn validate_tracking_urn(urn: &str) -> Result<(), DiagnosticCode> {
    let rest = urn
        .strip_prefix("urn:emergency:uid:incidentid:")
        .ok_or(DiagnosticCode::InvalidTrackingId)?;
    let (unique, element) = rest
        .split_once(':')
        .ok_or(DiagnosticCode::InvalidTrackingId)?;
    if unique == "0" {
        return Err(DiagnosticCode::NonIncidentRootForbidden);
    }
    if Unique::new(unique).is_err() || seamline_eido::ids::ElementId::new(element).is_err() {
        return Err(DiagnosticCode::InvalidTrackingId);
    }
    Ok(())
}

fn discipline_to_service_type(d: seamline_six::Discipline) -> &'static str {
    match d {
        seamline_six::Discipline::Police => "police",
        seamline_six::Discipline::Fire => "fire",
        seamline_six::Discipline::Ems => "ems",
        seamline_six::Discipline::Rescue => "rescue",
        seamline_six::Discipline::Crisis
        | seamline_six::Discipline::Other
        | seamline_six::Discipline::Unknown => "psap",
    }
}

/// Length-prefixed tuple encoder guaranteeing injective byte concatenation
/// (`("a", "bc")` != `("ab", "c")`).
fn encode_tuple(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}
