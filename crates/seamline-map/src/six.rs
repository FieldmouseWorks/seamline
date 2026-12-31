//! Conservative `SourceIncident` + `Mapping v1` -> `SIX` v0.1 canonical adapter.
//!
//! Deliberately keeps `SIX` strictness separate from `to_eido`:
//! - Unmapped local incident types, statuses, priorities, or dispositions are
//!   preserved honestly (`unmapped: true`, `common: null`, or omitted common
//!   priority) instead of suppressing an active emergency.
//! - Never fabricates `Holding` from empty units or `Active` alone (`queue`
//!   defaults to `unknown` unless explicitly supplied by a roster batch).
//! - Because `SourceIncident::units` carries radio callsigns without durable
//!   `assignmentId` or explicit `active` booleans, assignments lacking
//!   defensible identity/activity evidence are omitted and unit capture is
//!   declared honestly as `partial` / `unknown` with explicit diagnostics.

use std::collections::BTreeMap;

use seamline_six::{
    AgencyEntry, CanonicalIncident, CanonicalRosterBatch, CaptureLevel, CivicAddress,
    ClosureCapability, CommonMapping, Coverage, Discipline, DisclosureLevel, Disposition, GeoPoint,
    Incident, IncidentDetail, IncidentStatus, IncidentType, Location, LocationAvailability,
    Priority, QualityAxis, QualityMap, QueueState, SourceMode, TimelineEvent, TimelineKind,
    VerticalRef,
};
use serde::Deserialize;
use time::OffsetDateTime;

use crate::mapping::Mapping;
use crate::source::{SourceAddress, SourceIncident};

/// Explicit complete roster batch JSON envelope accepted by `seamline six adapt --roster`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceRosterBatch {
    pub mode: SourceMode,
    pub coverage: Coverage,
    #[serde(with = "time::serde::rfc3339")]
    pub verified_at: OffsetDateTime,
    pub batch_revision: u64,
    #[serde(default)]
    pub closures: Option<ClosureCapability>,
    pub incidents: Vec<SourceRosterItem>,
}

/// One incident entry inside [`SourceRosterBatch`].
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceRosterItem {
    pub source_id: String,
    pub source_revision: i64,
    #[serde(default)]
    pub queue: Option<QueueState>,
    #[serde(default)]
    pub disciplines: Option<Vec<Discipline>>,
    pub incident: SourceIncident,
}

/// Result of converting a [`SourceIncident`] into a canonical unprojected
/// [`CanonicalIncident`] plus explicit limitation diagnostics.
#[derive(Debug, Clone)]
pub struct AdaptedSixIncident {
    pub canonical: CanonicalIncident,
    pub diagnostics: Vec<String>,
}

/// Converts one [`SourceIncident`] and agency [`Mapping`] into a canonical
/// unprojected `SIX` v0.1 incident ready for [`seamline_six::PublisherStore`].
pub fn adapt_source_incident(
    source_id: impl Into<String>,
    source_revision: i64,
    source: &SourceIncident,
    mapping: &Mapping,
    explicit_queue: Option<QueueState>,
    explicit_disciplines: Option<Vec<Discipline>>,
) -> AdaptedSixIncident {
    let source_id = source_id.into();
    let mut diagnostics = Vec::new();

    // 1. Incident type (preserve unmapped loudly without dropping incident).
    let incident_type = match mapping.incident_type.get(&source.nature_code) {
        Some(common) => IncidentType {
            local: source.nature_code.clone(),
            text: non_empty_owned(&source.nature_text),
            common: CommonMapping::Mapped(common.as_str().to_owned()),
        },
        None => {
            diagnostics.push(format!(
                "unmapped incident_type {:?}; marked unmapped=true in SIX",
                source.nature_code
            ));
            IncidentType {
                local: source.nature_code.clone(),
                text: non_empty_owned(&source.nature_text),
                common: CommonMapping::Unmapped,
            }
        }
    };

    // 2. Incident status & queue (never fabricate Holding from empty units or Active!).
    let (status_common, status_unmapped) = match mapping.incident_status.get(&source.status) {
        Some(list) => (list.iter().map(|c| c.as_str().to_owned()).collect(), None),
        None => {
            diagnostics.push(format!(
                "unmapped incident_status {:?}; marked unmapped=true in SIX",
                source.status
            ));
            (Vec::new(), Some(true))
        }
    };
    let queue = explicit_queue.unwrap_or_else(|| {
        if status_common.iter().any(|s| s == "Closed") {
            QueueState::Closed
        } else if status_common.iter().any(|s| s == "Cancelled") {
            QueueState::Cancelled
        } else {
            QueueState::Unknown
        }
    });
    let status = IncidentStatus {
        local: source.status.clone(),
        common: status_common,
        queue,
        unmapped: status_unmapped,
    };

    // 3. Priority (omit unknown common priority; omit entire object if neither
    //    local nor common is present to satisfy common.schema.json).
    let local_priority = non_empty_owned(&source.priority);
    let common_priority = mapping.priority.get(&source.priority).map(|p| p.get());
    let priority = if local_priority.is_some() || common_priority.is_some() {
        if common_priority.is_none() {
            diagnostics.push(format!(
                "unmapped priority {:?}; omitted priority.common in SIX",
                source.priority
            ));
        }
        Some(Priority {
            local: local_priority,
            common: common_priority,
        })
    } else {
        None
    };

    // 4. Location (preserve place_name independently; enforce all-or-nothing coordinates).
    let location = adapt_location(source, mapping, &mut diagnostics);

    // 5. Agencies directory: include originating dispatch center only.
    //    NEVER infer servingAgencies from source.units[].agency because mutual-aid
    //    resource ownership is distinct from serving jurisdiction (Core §2.1).
    let mut agencies: BTreeMap<String, AgencyEntry> = BTreeMap::new();
    agencies.insert(
        mapping.source.agency_id.as_str().to_owned(),
        AgencyEntry {
            id: mapping.source.agency_id.as_str().to_owned(),
            name: mapping.source.name.clone(),
            external_ids: vec![],
        },
    );
    let serving_agencies = Vec::new();

    // 6. Units: SourceIncident lacks stable assignmentId and explicit active booleans.
    //    Do NOT fabricate assignment identities from radio callsigns; omit units and
    //    declare honest capture limits.
    let units_quality = if source.units.is_empty() {
        QualityAxis {
            capture: CaptureLevel::Unknown,
            disclosure: DisclosureLevel::Unknown,
            reasons: vec!["source_missing_assignment_identity".to_owned()],
        }
    } else {
        diagnostics.push(format!(
            "omitted {} unit(s) because SourceIncident lacks stable assignmentId/active evidence",
            source.units.len()
        ));
        QualityAxis {
            capture: CaptureLevel::Partial,
            disclosure: DisclosureLevel::Unknown,
            reasons: vec!["source_missing_assignment_identity".to_owned()],
        }
    };

    // 7. Dispositions (preserve local + mapped or unmapped).
    let dispositions: Vec<Disposition> = source
        .dispositions
        .iter()
        .map(|local| match mapping.disposition.get(local) {
            Some(c) => Disposition {
                local: Some(local.clone()),
                common: CommonMapping::Mapped(c.as_str().to_owned()),
                agency: None,
                primary: None,
            },
            None => {
                diagnostics.push(format!(
                    "unmapped disposition {local:?}; marked unmapped=true in SIX"
                ));
                Disposition {
                    local: Some(local.clone()),
                    common: CommonMapping::Unmapped,
                    agency: None,
                    primary: None,
                }
            }
        })
        .collect();

    // 8. Notes -> timeline remarks (omit raw operator login `by` for conservative hygiene).
    let timeline: Vec<TimelineEvent> = source
        .notes
        .iter()
        .map(|n| TimelineEvent {
            id: format!("note-{}", n.sequence),
            kind: TimelineKind::Remark,
            at: Some(n.at),
            sequence: Some(u64::from(n.sequence.max(1))),
            agency: None,
            author: None,
            assignment_id: None,
            unit_id: None,
            callsign: None,
            status: None,
            incident_status: None,
            text: Some(n.text.clone()),
            completeness: None,
            system: None,
            provenance: None,
        })
        .collect();

    // SourceIncident.notes defaults to an empty Vec without proving narrative
    // completeness; report unknown capture/disclosure conservatively.
    let notes_quality = QualityAxis {
        capture: CaptureLevel::Unknown,
        disclosure: DisclosureLevel::Unknown,
        reasons: vec!["source_capture_unverified".to_owned()],
    };

    let detail = if timeline.is_empty() {
        None
    } else {
        Some(IncidentDetail {
            version: "0.1".into(),
            kind: "incident_detail".into(),
            publisher: mapping.source.element_id.as_str().to_owned(),
            feed: "unassigned".into(),
            id: source_id.clone(),
            revision: 1,
            detail_revision: 1,
            published_at: source.updated_at,
            quality: QualityMap {
                notes: Some(notes_quality.clone()),
                unit_history: Some(QualityAxis {
                    capture: CaptureLevel::Unknown,
                    disclosure: DisclosureLevel::Unknown,
                    reasons: vec!["source_missing_assignment_history".to_owned()],
                }),
                ..Default::default()
            },
            timeline: timeline.clone(),
            safety: None,
            critical_extensions: vec![],
            extensions: Default::default(),
        })
    };

    let incident = Incident {
        id: source_id.clone(),
        number: non_empty_owned(&source.incident_number),
        tracking_id: None,
        revision: 1,
        detail_revision: detail.as_ref().map(|_| 1),
        opened_at: Some(source.created_at),
        updated_at: Some(source.updated_at),
        incident_type,
        status,
        priority,
        disciplines: explicit_disciplines,
        serving_agencies,
        radio_channel: None,
        location,
        units: None,
        dispositions,
        timeline: if timeline.is_empty() {
            None
        } else {
            Some(timeline)
        },
        safety_report_available: None,
        quality: QualityMap {
            units: Some(units_quality),
            notes: Some(notes_quality),
            unit_history: Some(QualityAxis {
                capture: CaptureLevel::Unknown,
                disclosure: DisclosureLevel::Unknown,
                reasons: vec!["source_missing_assignment_history".to_owned()],
            }),
            ..Default::default()
        },
        critical_extensions: vec![],
        extensions: Default::default(),
    };

    let mut registries = BTreeMap::new();
    registries.insert("incidentType".into(), "nena:sta021.1b:3.2".into());
    registries.insert("incidentStatus".into(), "nena:sta021.1b:3.3".into());
    registries.insert("disposition".into(), "nena:sta021.1b:3.5".into());

    AdaptedSixIncident {
        canonical: CanonicalIncident {
            source_id,
            source_revision,
            incident,
            detail,
            agencies: agencies.into_values().collect(),
            registries,
            mapping_revision: Some("mapping-v1".into()),
        },
        diagnostics,
    }
}

/// Converts a [`SourceRosterBatch`] into a [`CanonicalRosterBatch`] ready for
/// [`seamline_six::PublisherStore::publish_roster_batch`].
pub fn adapt_source_roster_batch(
    batch: &SourceRosterBatch,
    mapping: &Mapping,
) -> Result<(CanonicalRosterBatch, Vec<String>), String> {
    if batch.mode != SourceMode::Roster {
        return Err(format!(
            "roster batch must declare mode=\"roster\", found {:?}",
            batch.mode
        ));
    }
    if batch.coverage != Coverage::Complete {
        return Err(format!(
            "roster batch must declare coverage=\"complete\", found {:?}",
            batch.coverage
        ));
    }

    let mut all_diags = Vec::new();
    let mut agencies: BTreeMap<String, AgencyEntry> = BTreeMap::new();
    let mut incidents = Vec::with_capacity(batch.incidents.len());

    agencies.insert(
        mapping.source.agency_id.as_str().to_owned(),
        AgencyEntry {
            id: mapping.source.agency_id.as_str().to_owned(),
            name: mapping.source.name.clone(),
            external_ids: vec![],
        },
    );

    for item in &batch.incidents {
        let adapted = adapt_source_incident(
            &item.source_id,
            item.source_revision,
            &item.incident,
            mapping,
            item.queue,
            item.disciplines.clone(),
        );
        for ag in &adapted.canonical.agencies {
            agencies.entry(ag.id.clone()).or_insert_with(|| ag.clone());
        }
        all_diags.extend(adapted.diagnostics);
        incidents.push(adapted.canonical);
    }

    let mut registries = BTreeMap::new();
    registries.insert("incidentType".into(), "nena:sta021.1b:3.2".into());
    registries.insert("incidentStatus".into(), "nena:sta021.1b:3.3".into());
    registries.insert("disposition".into(), "nena:sta021.1b:3.5".into());

    Ok((
        CanonicalRosterBatch {
            batch_revision: batch.batch_revision,
            verified_at: batch.verified_at,
            closures: batch.closures.unwrap_or(ClosureCapability::Unavailable),
            agencies: agencies.into_values().collect(),
            registries,
            mapping_revision: Some("mapping-v1".into()),
            incidents,
        },
        all_diags,
    ))
}

fn adapt_location(
    source: &SourceIncident,
    mapping: &Mapping,
    diagnostics: &mut Vec<String>,
) -> Location {
    let mut loc = Location::default();

    if let Some(addr) = &source.address {
        loc.place_name = addr.place_name.as_deref().and_then(non_empty_owned);
        loc.civic = Some(CivicAddress {
            country: Some(mapping.source.country.as_str().to_owned()),
            state: non_empty_owned(&addr.state),
            county: addr.county.as_deref().and_then(non_empty_owned),
            city: non_empty_owned(&addr.city),
            postal_code: addr.postal_code.as_deref().and_then(non_empty_owned),
            house_number: addr.number.as_deref().and_then(non_empty_owned),
            house_number_suffix: addr
                .house_number_suffix
                .as_deref()
                .and_then(non_empty_owned),
            prefix_direction: addr.prefix_direction.as_deref().and_then(non_empty_owned),
            street: non_empty_owned(&addr.street),
            street_type: addr.street_type.as_deref().and_then(non_empty_owned),
            post_direction: addr.post_direction.as_deref().and_then(non_empty_owned),
            building: addr.building.as_deref().and_then(non_empty_owned),
            floor: addr.floor.as_deref().and_then(non_empty_owned),
            unit: addr.unit.as_deref().and_then(non_empty_owned),
        });
        loc.text = format_address_line(addr);
        loc.detail = source
            .location_description
            .as_deref()
            .and_then(non_empty_owned)
            .or_else(|| addr.location_detail.as_deref().and_then(non_empty_owned));
    } else {
        loc.text = source
            .location_description
            .as_deref()
            .and_then(non_empty_owned);
    }

    for cs in &source.cross_streets {
        if let Some(line) = format_address_line(cs) {
            loc.cross_streets.push(line);
        }
    }

    match (source.latitude, source.longitude) {
        (Some(lat), Some(lon))
            if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) =>
        {
            loc.point = Some(GeoPoint {
                lat,
                lon,
                altitude_m: source.altitude_meters,
                vertical_ref: source
                    .altitude_meters
                    .map(|_| VerticalRef::Wgs84Ellipsoidal),
                uncertainty_m: None,
                method: source
                    .coordinates_method
                    .as_deref()
                    .and_then(non_empty_owned),
                observed_at: source.location_updated_at,
            });
        }
        (Some(_), None) | (None, Some(_)) => {
            diagnostics.push("dropped half coordinate pair (both lat and lon required)".into());
        }
        (Some(lat), Some(lon)) => {
            diagnostics.push(format!("dropped out-of-range coordinates ({lat}, {lon})"));
        }
        (None, None) => {}
    }

    if loc.text.is_none() && loc.place_name.is_none() && loc.civic.is_none() && loc.point.is_none()
    {
        loc.availability = Some(LocationAvailability::Unknown);
    }

    loc
}

fn format_address_line(addr: &SourceAddress) -> Option<String> {
    let mut street_parts: Vec<&str> = Vec::new();
    if let Some(n) = addr.number.as_deref().and_then(non_empty) {
        street_parts.push(n);
    }
    if let Some(s) = addr.house_number_suffix.as_deref().and_then(non_empty) {
        street_parts.push(s);
    }
    if let Some(p) = addr.prefix_direction.as_deref().and_then(non_empty) {
        street_parts.push(p);
    }
    if let Some(st) = non_empty(&addr.street) {
        street_parts.push(st);
    }
    if let Some(t) = addr.street_type.as_deref().and_then(non_empty) {
        street_parts.push(t);
    }
    if let Some(d) = addr.post_direction.as_deref().and_then(non_empty) {
        street_parts.push(d);
    }
    let street = street_parts.join(" ");
    let mut chunks = Vec::new();
    if !street.is_empty() {
        chunks.push(street);
    }
    if let Some(city) = non_empty(&addr.city) {
        chunks.push(city.to_owned());
    }
    if let Some(state) = non_empty(&addr.state) {
        chunks.push(state.to_owned());
    }
    if chunks.is_empty() {
        None
    } else {
        Some(chunks.join(", "))
    }
}

fn non_empty(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn non_empty_owned(s: &str) -> Option<String> {
    non_empty(s).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{SourceNote, SourceUnit};

    const HARLOW: &str = include_str!("../../../fixtures/mappings/harlow-county-911.toml");

    #[test]
    fn unmapped_codes_preserve_incident_and_missing_assignment_ids_limit_unit_capture() {
        let mapping = Mapping::from_toml(HARLOW).expect("load mapping");
        let now = OffsetDateTime::UNIX_EPOCH;
        let src = SourceIncident {
            incident_number: "26-9999".into(),
            nature_code: "NOVELTYPE".into(),
            nature_text: "NOVEL LOCAL CODE".into(),
            priority: "P99".into(),
            status: "MYSTERY".into(),
            dispatch_group: None,
            address: Some(SourceAddress {
                place_name: Some("River Park".into()),
                street: String::new(),
                city: "Riverbend".into(),
                state: "KS".into(),
                ..Default::default()
            }),
            location_description: None,
            cross_streets: vec![],
            intersecting_streets: vec![],
            latitude: Some(38.5),
            longitude: None, // half coordinate pair -> must drop cleanly!
            altitude_meters: None,
            coordinates_method: None,
            location_updated_at: None,
            location_updated_by: None,
            units: vec![SourceUnit {
                id: "E41".into(),
                kind: "ENG".into(),
                status: "ONS".into(),
                agency: "RFD".into(),
                dispatched_at: now,
                status_at: now,
            }],
            notes: vec![SourceNote {
                sequence: 1,
                at: now,
                by: "disp01".into(),
                text: "Caller reports smoke".into(),
            }],
            dispositions: vec!["UNKNOWN_DISP".into()],
            created_at: now,
            updated_at: now,
            updated_by: "disp01".into(),
        };

        let adapted = adapt_source_incident("life-1", 1, &src, &mapping, None, None);
        let inc = &adapted.canonical.incident;
        assert!(inc.incident_type.common.is_unmapped());
        assert_eq!(inc.status.queue, QueueState::Unknown);
        assert_eq!(inc.status.unmapped, Some(true));
        assert_eq!(inc.priority.as_ref().and_then(|p| p.common), None);
        assert!(inc.location.point.is_none());
        assert_eq!(inc.location.place_name.as_deref(), Some("River Park"));
        assert!(inc.units.is_none());
        // Mutual-aid unit ownership MUST NOT fabricate servingAgencies!
        assert!(inc.serving_agencies.is_empty());
        assert_eq!(
            inc.quality.units.as_ref().map(|q| q.capture),
            Some(CaptureLevel::Partial)
        );
        // Narrative capture must stay conservatively unknown for SourceIncident.
        assert_eq!(
            inc.quality.notes.as_ref().map(|q| q.capture),
            Some(CaptureLevel::Unknown)
        );
        // Operator login `disp01` is omitted from timeline remarks by default.
        assert_eq!(inc.timeline.as_deref().unwrap_or(&[])[0].author, None);
        assert!(adapted.diagnostics.len() >= 4);
    }

    #[test]
    fn mapped_cancelled_status_and_omitted_roster_closures_are_conservative() {
        let with_cancel = HARLOW.replace(
            "CLO = [\"Closed\"]",
            "CLO = [\"Closed\"]\nCAN = [\"Cancelled\"]",
        );
        let mapping = Mapping::from_toml(&with_cancel).expect("load mapping");
        let now = OffsetDateTime::UNIX_EPOCH;
        let src = SourceIncident {
            incident_number: "26-9998".into(),
            nature_code: "STRF".into(),
            nature_text: "STRUCTURE FIRE".into(),
            priority: "P1".into(),
            status: "CAN".into(),
            dispatch_group: None,
            address: None,
            location_description: Some("100 Main St".into()),
            cross_streets: vec![],
            intersecting_streets: vec![],
            latitude: None,
            longitude: None,
            altitude_meters: None,
            coordinates_method: None,
            location_updated_at: None,
            location_updated_by: None,
            units: vec![],
            notes: vec![],
            dispositions: vec![],
            created_at: now,
            updated_at: now,
            updated_by: "disp01".into(),
        };
        let adapted = adapt_source_incident("life-can", 1, &src, &mapping, None, None);
        assert_eq!(
            adapted.canonical.incident.status.queue,
            QueueState::Cancelled
        );

        // Blank/whitespace unmapped priority MUST omit the priority object altogether
        // rather than emitting schema-invalid `{}`.
        let mut blank_pri = src;
        blank_pri.priority = "   ".into();
        let adapted_blank =
            adapt_source_incident("life-blank", 1, &blank_pri, &mapping, None, None);
        assert!(adapted_blank.canonical.incident.priority.is_none());

        let batch = SourceRosterBatch {
            mode: SourceMode::Roster,
            coverage: Coverage::Complete,
            verified_at: now,
            batch_revision: 1,
            closures: None,
            incidents: vec![],
        };
        let (canonical_batch, _) =
            adapt_source_roster_batch(&batch, &mapping).expect("adapt batch");
        assert_eq!(canonical_batch.closures, ClosureCapability::Unavailable);
    }
}
