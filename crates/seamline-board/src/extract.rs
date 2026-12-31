//! Safe extraction of a dispatch-ready [`BoardIncident`] from raw NENA EIDO JSON.
//!
//! Validates every incoming document with `seamline-check`, parses embedded
//! PIDF-LO XML using `roxmltree`, strips/unescapes HTML in narrative notes so
//! hostile CAD text can never execute in a browser (`docs/GAPS.md`, G-19), and
//! detects `[INCOMPLETE NARRATIVE]` advisories (`G-30`, `G-43`).

use std::collections::{BTreeMap, BTreeSet};

use seamline_check::{Status, rules};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::labels::{
    discipline_from_agency_type, discipline_from_resource_type, disposition_label,
    incident_status_label, incident_type_label, primary_incident_status_label, unit_status_label,
    unit_status_short, unit_type_label,
};

/// Queue band classification: Holding/Pending separated from Active and Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueBucket {
    Holding,
    Active,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardLocation {
    pub address_line: String,
    pub city: String,
    pub state: Option<String>,
    pub place_name: Option<String>,
    pub landmark: Option<String>,
    pub detail: Option<String>,
    pub cross_streets: Vec<String>,
    pub intersecting_streets: Vec<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub altitude_meters: Option<f64>,
    pub location_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardUnit {
    pub id: String,
    pub radio_name: String,
    pub agency_id: Option<String>,
    pub discipline: Option<String>,
    pub common_type_code: String,
    pub common_type_label: String,
    pub local_type: Option<String>,
    pub primary_status: String,
    pub secondary_statuses: Vec<String>,
    pub status_label: String,
    pub status_short: String,
    pub local_statuses: Vec<String>,
    pub is_cleared: bool,
    pub last_update: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardNote {
    pub id: String,
    pub timestamp: Option<String>,
    pub author: Option<String>,
    pub text: String,
    pub is_advisory: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardDisposition {
    pub code: String,
    pub label: String,
    pub description: Option<String>,
    pub primary: bool,
}

/// Normalized dispatch projection of one EIDO snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardIncident {
    pub tracking_id: String,
    pub incident_number: String,
    pub issuing_element: String,
    pub owning_agency: Option<String>,
    pub agencies: Vec<String>,
    pub disciplines: Vec<String>,
    pub bucket: QueueBucket,
    pub priority_common: Option<u8>,
    pub priority_local: Option<String>,
    pub beat: Option<String>,
    pub type_common_code: String,
    pub type_common_label: String,
    pub type_local_code: Option<String>,
    pub type_local_text: Option<String>,
    pub status_common: Vec<String>,
    pub status_label: String,
    pub status_local: Vec<String>,
    pub location: BoardLocation,
    pub units: Vec<BoardUnit>,
    pub active_unit_count: usize,
    pub notes: Vec<BoardNote>,
    pub narrative_incomplete: bool,
    pub narrative_warnings: Vec<String>,
    pub dispositions: Vec<BoardDisposition>,
    pub opened_at: Option<String>,
    pub opened_at_ms: Option<i64>,
    pub last_update: Option<String>,
    pub last_update_ms: Option<i64>,
    pub check_failures: Vec<String>,
    pub check_warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ExtractError {
    #[error("incoming JSON is not an object")]
    NotObject,
    #[error("EIDO missing root `$id` incident tracking identifier")]
    MissingTrackingId,
}

/// Projects one raw EIDO JSON object into a safe [`BoardIncident`].
pub fn extract_incident(eido: &Value) -> Result<BoardIncident, ExtractError> {
    let obj = eido.as_object().ok_or(ExtractError::NotObject)?;
    let tracking_id = obj
        .get("$id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or(ExtractError::MissingTrackingId)?
        .to_owned();

    let issuing_element = obj
        .get("issuingElementIdentification")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();

    let root_last_update = obj
        .get("lastUpdateTimeStamp")
        .and_then(Value::as_str)
        .map(str::to_owned);

    // Run seamline-check rules so malformed/incomplete external EIDOs are visible.
    let mut check_failures = Vec::new();
    let mut check_warnings = Vec::new();
    for res in rules::check(eido) {
        match res.status {
            Status::Fail => check_failures.push(format!("{}: {}", res.id, res.detail)),
            Status::Warn => check_warnings.push(format!("{}: {}", res.id, res.detail)),
            Status::Pass | Status::NotApplicable => {}
        }
    }

    // Index agencies and agents so units and notes resolve to clean agency/discipline info.
    let mut owning_agency: Option<String> = None;
    let mut agencies: Vec<String> = Vec::new();
    let mut agency_disciplines: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut disciplines_set: BTreeSet<String> = BTreeSet::new();
    let mut timestamps: Vec<OffsetDateTime> = Vec::new();

    if let Some(ts) = root_last_update.as_deref().and_then(parse_ts) {
        timestamps.push(ts);
    }

    if let Some(arr) = obj.get("agencyComponent").and_then(Value::as_array) {
        for agency in arr {
            if let Some(ts) = agency
                .get("lastUpdateTimeStamp")
                .and_then(Value::as_str)
                .and_then(parse_ts)
            {
                timestamps.push(ts);
            }
            if let Some(id) = agency.get("$id").and_then(Value::as_str) {
                agencies.push(id.to_owned());
                if agency
                    .get("incidentOwningAgencyIndicator")
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    owning_agency = Some(id.to_owned());
                }
                let mut discs = Vec::new();
                if let Some(types) = agency.get("agencyType").and_then(Value::as_array) {
                    for t in types.iter().filter_map(Value::as_str) {
                        if let Some(d) = discipline_from_agency_type(t) {
                            discs.push(d.to_owned());
                            disciplines_set.insert(d.to_owned());
                        }
                    }
                }
                agency_disciplines.insert(id.to_owned(), discs);
            }
        }
    }
    if owning_agency.is_none() {
        owning_agency = agencies.first().cloned();
    }

    let mut agent_to_agency: BTreeMap<String, String> = BTreeMap::new();
    if let Some(arr) = obj.get("agentComponent").and_then(Value::as_array) {
        for agent in arr {
            if let Some(ts) = agent
                .get("lastUpdateTimeStamp")
                .and_then(Value::as_str)
                .and_then(parse_ts)
            {
                timestamps.push(ts);
            }
            if let (Some(id), Some(ag)) = (
                agent.get("$id").and_then(Value::as_str),
                agent
                    .get("agencyReference")
                    .and_then(|r| r.get("$ref"))
                    .and_then(Value::as_str),
            ) {
                agent_to_agency.insert(id.to_owned(), ag.to_owned());
            }
        }
    }

    // Incident component fields.
    let inc = obj.get("incidentComponent");
    if let Some(ts) = inc
        .and_then(|i| i.get("lastUpdateTimeStamp"))
        .and_then(Value::as_str)
        .and_then(parse_ts)
    {
        timestamps.push(ts);
    }

    let incident_number = inc
        .and_then(|i| i.get("internalIncidentId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| fallback_incident_number(&tracking_id));

    let type_common_code = inc
        .and_then(|i| i.get("incidentTypeCommonRegistryText"))
        .and_then(Value::as_str)
        .unwrap_or("UNKN")
        .to_owned();
    let type_common_label = incident_type_label(&type_common_code);
    let type_local_code = inc
        .and_then(|i| i.get("incidentTypeInternalCode"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let type_local_text = inc
        .and_then(|i| i.get("incidentTypeInternalText"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let priority_common = inc
        .and_then(|i| i.get("incidentCommonPriorityNumber"))
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok());
    let priority_local = inc
        .and_then(|i| i.get("incidentPriorityInternalText"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let beat = inc
        .and_then(|i| i.get("beatOrDispatchGroupText"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let status_common: Vec<String> = inc
        .and_then(|i| i.get("incidentStatusCommonRegistryText"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let status_local: Vec<String> = inc
        .and_then(|i| i.get("incidentStatusInternalText"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let dispositions: Vec<BoardDisposition> = inc
        .and_then(|i| i.get("dispositionComponent"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|d| {
                    let code = d.get("dispositionCommonRegistryCode")?.as_str()?.to_owned();
                    let description = d
                        .get("dispositionDescriptionText")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let label = description
                        .clone()
                        .or_else(|| disposition_label(&code).map(str::to_owned))
                        .unwrap_or_else(|| format!("Code {code}"));
                    let primary = d
                        .get("dispositionPrimaryIndicator")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    Some(BoardDisposition {
                        code,
                        label,
                        description,
                        primary,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    // Units (emergencyResourceComponent).
    let mut units = Vec::new();
    if let Some(arr) = obj
        .get("emergencyResourceComponent")
        .and_then(Value::as_array)
    {
        for res in arr {
            let unit_ts = res
                .get("lastUpdateTimeStamp")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(ts) = unit_ts.as_deref().and_then(parse_ts) {
                timestamps.push(ts);
            }
            let id = res
                .get("$id")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let radio_name = res
                .get("emergencyResourceName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| fallback_incident_number(&id));

            let common_type_code = res
                .get("emergencyResourceTypeCommonRegistryText")
                .and_then(Value::as_str)
                .unwrap_or("Unit")
                .to_owned();
            let common_type_label = unit_type_label(&common_type_code);
            let local_type = res
                .get("emergencyResourceTypeInternalText")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let primary_status = res
                .get("primaryUnitStatusRegistryText")
                .and_then(Value::as_str)
                .unwrap_or("NotAvailable")
                .to_owned();
            let secondary_statuses: Vec<String> = res
                .get("secondaryUnitStatusRegistryText")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let local_statuses: Vec<String> = res
                .get("unitStatusInternal")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            let is_cleared = secondary_statuses
                .iter()
                .any(|s| matches!(s.as_str(), "Cleared" | "InQuarters" | "OutOfService"))
                || (primary_status == "Available"
                    && secondary_statuses.iter().any(|s| s == "InService"));

            let status_label = secondary_statuses
                .iter()
                .find(|s| s.as_str() != "InService")
                .or_else(|| secondary_statuses.first())
                .map(|s| unit_status_label(s))
                .unwrap_or_else(|| unit_status_label(&primary_status));
            let status_short = unit_status_short(&secondary_statuses, &primary_status).to_owned();

            let agency_id = res
                .get("agentReference")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|r| r.get("$ref"))
                .and_then(Value::as_str)
                .and_then(|agent| agent_to_agency.get(agent).cloned());

            let discipline = agency_id
                .as_deref()
                .and_then(|ag| agency_disciplines.get(ag))
                .and_then(|ds| ds.first().cloned())
                .or_else(|| discipline_from_resource_type(&common_type_code).map(str::to_owned));
            if let Some(d) = &discipline {
                disciplines_set.insert(d.clone());
            }

            units.push(BoardUnit {
                id,
                radio_name,
                agency_id,
                discipline,
                common_type_code,
                common_type_label,
                local_type,
                primary_status,
                secondary_statuses,
                status_label,
                status_short,
                local_statuses,
                is_cleared,
                last_update: unit_ts,
            });
        }
    }

    let active_unit_count = units.iter().filter(|u| !u.is_cleared).count();
    let has_dispatches = obj
        .get("dispatchComponent")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());

    // Queue bucket classification: Closed vs Holding (unassigned, never yet worked) vs Active.
    // An open incident that already has cleared units or dispatch components was previously worked
    // and MUST NOT regress back into Holding (docs/GAPS.md, G-22).
    let is_closed = status_common
        .iter()
        .any(|s| matches!(s.as_str(), "Closed" | "Cancelled"));
    let has_resource_status = status_common.iter().any(|s| {
        matches!(
            s.as_str(),
            "ResourcesAssigned"
                | "ResourcesEnroute"
                | "ResourcesOnscene"
                | "FireUnderControl"
                | "StructureCleared"
        )
    });
    let previously_worked = !units.is_empty() || has_dispatches;
    let bucket = if is_closed {
        QueueBucket::Closed
    } else if active_unit_count == 0 && !has_resource_status && !previously_worked {
        QueueBucket::Holding
    } else {
        QueueBucket::Active
    };

    let mut status_label =
        primary_incident_status_label(&status_common, bucket == QueueBucket::Holding);
    // Only display "Units Cleared" when actual cleared unit records establish clearance.
    if !is_closed && active_unit_count == 0 && !units.is_empty() && status_label == "Active" {
        status_label = "Active (Units Cleared)".to_owned();
    }

    // Infer discipline fallback from incident type when no responding agencies/units are assigned yet (Holding calls!).
    if disciplines_set.is_empty() {
        for d in infer_disciplines_from_incident_type(&type_common_code) {
            disciplines_set.insert((*d).to_owned());
        }
    }

    // Location component (prefer CurrentIncident, else first location).
    let location = extract_primary_location(obj, &mut timestamps);

    // Notes (strip HTML safely -> plain text; detect [INCOMPLETE NARRATIVE] advisories).
    let mut notes = Vec::new();
    let mut narrative_incomplete = false;
    let mut narrative_warnings = Vec::new();

    if let Some(arr) = obj.get("notesComponent").and_then(Value::as_array) {
        for note in arr {
            let note_ts = note
                .get("lastUpdateTimeStamp")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(ts) = note_ts.as_deref().and_then(parse_ts) {
                timestamps.push(ts);
            }
            let id = note
                .get("$id")
                .and_then(Value::as_str)
                .unwrap_or("note")
                .to_owned();
            let raw_html = note
                .get("notesActionComments")
                .and_then(Value::as_str)
                .unwrap_or("");
            let text = strip_html_to_text(raw_html);
            let author = note
                .get("agentReference")
                .and_then(|r| r.get("$ref"))
                .and_then(Value::as_str)
                .or_else(|| {
                    note.get("updatedByAgentReference")
                        .and_then(|r| r.get("$ref"))
                        .and_then(Value::as_str)
                })
                .map(short_agent_name);

            let is_advisory = text.to_ascii_uppercase().contains("[INCOMPLETE NARRATIVE]");
            if is_advisory {
                narrative_incomplete = true;
                narrative_warnings.push(text.clone());
            }

            notes.push(BoardNote {
                id,
                timestamp: note_ts,
                author,
                text,
                is_advisory,
            });
        }
    }
    notes.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));

    let opened_ts = timestamps.iter().min().copied();
    let opened_at = opened_ts.and_then(|t| t.format(&Rfc3339).ok());
    let opened_at_ms = opened_ts.map(to_unix_ms);

    let last_update_ts = root_last_update
        .as_deref()
        .and_then(parse_ts)
        .or_else(|| timestamps.iter().max().copied());
    let last_update =
        root_last_update.or_else(|| last_update_ts.and_then(|t| t.format(&Rfc3339).ok()));
    let last_update_ms = last_update_ts.map(to_unix_ms);

    let status_common_labels: Vec<String> = status_common
        .iter()
        .map(|s| incident_status_label(s))
        .collect();

    Ok(BoardIncident {
        tracking_id,
        incident_number,
        issuing_element,
        owning_agency,
        agencies,
        disciplines: disciplines_set.into_iter().collect(),
        bucket,
        priority_common,
        priority_local,
        beat,
        type_common_code,
        type_common_label,
        type_local_code,
        type_local_text,
        status_common: status_common_labels,
        status_label,
        status_local,
        location,
        units,
        active_unit_count,
        notes,
        narrative_incomplete,
        narrative_warnings,
        dispositions,
        opened_at,
        opened_at_ms,
        last_update,
        last_update_ms,
        check_failures,
        check_warnings,
    })
}

fn extract_primary_location(
    eido_obj: &serde_json::Map<String, Value>,
    timestamps: &mut Vec<OffsetDateTime>,
) -> BoardLocation {
    let locs = eido_obj
        .get("locationComponent")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    for l in locs {
        if let Some(ts) = l
            .get("lastUpdateTimeStamp")
            .and_then(Value::as_str)
            .and_then(parse_ts)
        {
            timestamps.push(ts);
        }
    }

    let chosen = locs
        .iter()
        .find(|l| {
            l.get("locationTypeDescriptionRegistryText")
                .and_then(Value::as_str)
                == Some("CurrentIncident")
        })
        .or_else(|| locs.first());

    let Some(loc) = chosen else {
        return BoardLocation {
            address_line: "Location unknown".to_owned(),
            city: String::new(),
            state: None,
            place_name: None,
            landmark: None,
            detail: None,
            cross_streets: Vec::new(),
            intersecting_streets: Vec::new(),
            latitude: None,
            longitude: None,
            altitude_meters: None,
            location_type: "Unknown".to_owned(),
        };
    };

    let location_type = loc
        .get("locationTypeDescriptionRegistryText")
        .and_then(Value::as_str)
        .unwrap_or("CurrentIncident")
        .to_owned();
    let description = loc
        .get("locationDescriptionText")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let parsed = loc
        .get("locationByValue")
        .and_then(Value::as_str)
        .map(parse_pidf_lo)
        .unwrap_or_default();

    let cross_streets: Vec<String> = loc
        .get("crossStreetByValue")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|xml| parse_pidf_lo(xml).street_only())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let intersecting_streets: Vec<String> = loc
        .get("intersectingStreetByValue")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|xml| parse_pidf_lo(xml).street_only())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut address_line = parsed.format_street_address();
    if !intersecting_streets.is_empty() && !address_line.is_empty() {
        address_line = format!("{address_line} & {}", intersecting_streets.join(" / "));
    } else if address_line.is_empty() {
        if let Some(lmk) = &parsed.lmk {
            address_line = lmk.clone();
        } else if let Some(nam) = &parsed.nam {
            address_line = nam.clone();
        } else if let Some(desc) = &description {
            address_line = desc.clone();
        } else if let (Some(lat), Some(lon)) = (parsed.latitude, parsed.longitude) {
            address_line = format!("{lat:.5}, {lon:.5}");
        } else if let Some(url) = loc.get("locationByReferenceUrl").and_then(Value::as_str) {
            address_line = format!("By reference ({url})");
        } else {
            address_line = "Location unavailable".to_owned();
        }
    }

    let detail = match (parsed.loc, description) {
        (Some(a), Some(b)) if a != b => Some(format!("{a} · {b}")),
        (Some(a), _) => Some(a),
        (None, Some(b)) if b != address_line => Some(b),
        _ => None,
    };

    BoardLocation {
        address_line,
        city: parsed.a3.unwrap_or_default(),
        state: parsed.a1,
        place_name: parsed.nam,
        landmark: parsed.lmk,
        detail,
        cross_streets,
        intersecting_streets,
        latitude: parsed.latitude,
        longitude: parsed.longitude,
        altitude_meters: parsed.altitude_meters,
        location_type,
    }
}

#[derive(Default)]
struct ParsedPidf {
    hno: Option<String>,
    hns: Option<String>,
    prd: Option<String>,
    rd: Option<String>,
    sts: Option<String>,
    pod: Option<String>,
    a3: Option<String>,
    a1: Option<String>,
    nam: Option<String>,
    lmk: Option<String>,
    loc: Option<String>,
    bld: Option<String>,
    flr: Option<String>,
    unit: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    altitude_meters: Option<f64>,
}

impl ParsedPidf {
    fn street_only(&self) -> String {
        let mut parts = Vec::new();
        if let Some(prd) = &self.prd {
            parts.push(abbrev_direction(prd));
        }
        if let Some(rd) = &self.rd {
            parts.push(rd.as_str());
        }
        if let Some(sts) = &self.sts {
            parts.push(abbrev_street_type(sts));
        }
        if let Some(pod) = &self.pod {
            parts.push(abbrev_direction(pod));
        }
        parts.join(" ")
    }

    fn format_street_address(&self) -> String {
        let mut parts = Vec::new();
        if let Some(hno) = &self.hno {
            if let Some(hns) = &self.hns {
                parts.push(format!("{hno} {hns}"));
            } else {
                parts.push(hno.clone());
            }
        }
        let street = self.street_only();
        if !street.is_empty() {
            parts.push(street);
        }
        let mut base = parts.join(" ");
        let mut sub = Vec::new();
        if let Some(bld) = &self.bld {
            sub.push(bld.clone());
        }
        if let Some(flr) = &self.flr {
            sub.push(format!("Fl {flr}"));
        }
        if let Some(unit) = &self.unit {
            sub.push(unit.clone());
        }
        if !sub.is_empty() {
            if !base.is_empty() {
                base.push_str(", ");
            }
            base.push_str(&sub.join(" "));
        }
        base
    }
}

fn parse_pidf_lo(xml: &str) -> ParsedPidf {
    let mut out = ParsedPidf::default();
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return out;
    };
    for node in doc.descendants().filter(|n| n.is_element()) {
        let name = node.tag_name().name();
        let text = node.text().map(str::trim).filter(|s| !s.is_empty());
        match name {
            "HNO" => out.hno = text.map(str::to_owned),
            "HNS" => out.hns = text.map(str::to_owned),
            "PRD" => out.prd = text.map(str::to_owned),
            "RD" => out.rd = text.map(str::to_owned),
            "STS" => out.sts = text.map(str::to_owned),
            "POD" => out.pod = text.map(str::to_owned),
            "A3" => out.a3 = text.map(str::to_owned),
            "A1" => out.a1 = text.map(str::to_owned),
            "NAM" => out.nam = text.map(str::to_owned),
            "LMK" => out.lmk = text.map(str::to_owned),
            "LOC" => out.loc = text.map(str::to_owned),
            "BLD" => out.bld = text.map(str::to_owned),
            "FLR" => out.flr = text.map(str::to_owned),
            "UNIT" => out.unit = text.map(str::to_owned),
            "pos" => {
                if let Some(coords) = text {
                    let nums: Vec<f64> = coords
                        .split_whitespace()
                        .filter_map(|t| t.parse::<f64>().ok())
                        .collect();
                    if nums.len() >= 2 && nums[0].is_finite() && nums[1].is_finite() {
                        out.latitude = Some(nums[0]);
                        out.longitude = Some(nums[1]);
                        if nums.len() >= 3 && nums[2].is_finite() {
                            out.altitude_meters = Some(nums[2]);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn abbrev_direction(dir: &str) -> &str {
    match dir.to_ascii_lowercase().as_str() {
        "north" => "N",
        "south" => "S",
        "east" => "E",
        "west" => "W",
        "northeast" => "NE",
        "northwest" => "NW",
        "southeast" => "SE",
        "southwest" => "SW",
        _ => dir,
    }
}

fn abbrev_street_type(sts: &str) -> &str {
    match sts.to_ascii_lowercase().as_str() {
        "street" => "St",
        "avenue" => "Ave",
        "boulevard" => "Blvd",
        "road" => "Rd",
        "drive" => "Dr",
        "lane" => "Ln",
        "highway" => "Hwy",
        "parkway" => "Pkwy",
        "court" => "Ct",
        "place" => "Pl",
        "circle" => "Cir",
        "terrace" => "Ter",
        "way" => "Way",
        _ => sts,
    }
}

/// Strips HTML tags and decodes HTML entities into safe plain text.
///
/// Drops `<script>` and `<style>` blocks entirely so untrusted CAD note HTML
/// (`docs/GAPS.md`, G-19) can never inject executable markup or CSS.
pub fn strip_html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let bytes = html.as_bytes();
    let mut i = 0;
    let mut skip_depth: usize = 0;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'>' {
                end += 1;
            }
            if end < bytes.len() {
                let tag_raw = &html[start..end];
                let tag_trim = tag_raw.trim();
                let is_closing = tag_trim.starts_with('/');
                let name = tag_trim
                    .trim_start_matches('/')
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();

                if name == "script" || name == "style" {
                    if is_closing {
                        skip_depth = skip_depth.saturating_sub(1);
                    } else {
                        skip_depth += 1;
                    }
                } else if skip_depth == 0
                    && matches!(name.as_str(), "br" | "p" | "div" | "li" | "tr")
                    && !out.is_empty()
                    && !out.ends_with('\n')
                    && (is_closing || name == "br")
                {
                    out.push('\n');
                }
                i = end + 1;
                continue;
            }
        }
        if skip_depth == 0 {
            if let Some(ch) = html[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        } else {
            i += 1;
        }
    }

    let decoded = decode_html_entities(&out);
    decoded
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn decode_html_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        if let Some(semi) = rest.find(';')
            && semi <= 10
        {
            let entity = &rest[1..semi];
            let replacement = match entity {
                "amp" => Some("&".to_owned()),
                "lt" => Some("<".to_owned()),
                "gt" => Some(">".to_owned()),
                "quot" => Some("\"".to_owned()),
                "apos" | "#39" | "#x27" | "#X27" => Some("'".to_owned()),
                "nbsp" => Some(" ".to_owned()),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string())
                }
                _ if entity.starts_with('#') => entity[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32)
                    .map(|c| c.to_string()),
                _ => None,
            };
            if let Some(rep) = replacement {
                out.push_str(&rep);
                rest = &rest[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

fn infer_disciplines_from_incident_type(code: &str) -> &'static [&'static str] {
    if code.starts_with('F')
        || matches!(
            code,
            "ALRF"
                | "ALRBOX"
                | "ALRCO"
                | "ALRGAS"
                | "ALRHEAT"
                | "ALRNGAS"
                | "ALRPULL"
                | "ALRWTR"
                | "GASLEAK"
                | "HAZMAT"
                | "RESCUE"
                | "WATER"
                | "EXPLOSN"
        )
    {
        &["Fire"]
    } else if matches!(code, "MVAINJY" | "MVAFATAL" | "MVAPED") {
        &["EMS", "Police"]
    } else if matches!(code, "MVA" | "MVAHIT" | "MVAPROP" | "MVAUNKN") {
        &["Police"]
    } else if matches!(
        code,
        "ALS"
            | "BLS"
            | "MEDICAL"
            | "CARDIAC"
            | "CHESPAIN"
            | "STROKE"
            | "SEIZURE"
            | "OVERDOSE"
            | "UNCON"
            | "TRAUMA"
            | "BLEEDING"
            | "CHOKE"
            | "DIABETIC"
            | "FALL"
            | "RESPIR"
            | "ALLERGIC"
            | "SICK"
            | "ALRMED"
    ) {
        &["EMS"]
    } else if matches!(
        code,
        "ACTSHOOT"
            | "ASSAULT"
            | "BURGLARY"
            | "ROBBERY"
            | "DISTURB"
            | "DOMESTIC"
            | "SUSP"
            | "THEFT"
            | "LARCENY"
            | "TRAFFIC"
            | "PURSUIT"
            | "SHOOT"
            | "STAB"
            | "WEAPON"
            | "TRESPASS"
            | "ALRBA"
            | "ALRBS"
            | "ALRPANA"
            | "ALRPANS"
            | "ALRROBA"
            | "ALRROBS"
            | "WELFARE"
            | "911H"
            | "911OPN"
    ) {
        &["Police"]
    } else {
        &[]
    }
}

fn short_agent_name(agent_id: &str) -> String {
    agent_id.split('@').next().unwrap_or(agent_id).to_owned()
}

fn fallback_incident_number(urn: &str) -> String {
    let parts: Vec<&str> = urn.split(':').collect();
    if parts.len() >= 5 {
        parts[4].to_owned()
    } else {
        urn.to_owned()
    }
}

fn parse_ts(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339).ok()
}

fn to_unix_ms(dt: OffsetDateTime) -> i64 {
    let nanos = dt.unix_timestamp_nanos();
    i64::try_from(nanos / 1_000_000).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_hostile_html_and_decodes_entities_safely() {
        let raw = "<p>Smoke &amp; flames &lt;side C&gt;</p><script>alert('xss')</script><img src=x onerror=alert(1)><p>Second &quot;line&quot; &#39;ok&#39;</p>";
        let clean = strip_html_to_text(raw);
        assert_eq!(clean, "Smoke & flames <side C>\nSecond \"line\" 'ok'");
        assert!(!clean.contains("alert"));
        assert!(!clean.contains("<script"));
    }

    #[test]
    fn extracts_pidf_civic_and_3d_coordinates() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10" xmlns:ca="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr" xmlns:gml="http://www.opengis.net/gml" entity="pres:m1@harlow.example">
  <tuple id="civic"><status><gp:geopriv><gp:location-info>
    <ca:civicAddress><ca:country>US</ca:country><ca:A1>KS</ca:A1><ca:A3>Riverbend</ca:A3><ca:PRD>North</ca:PRD><ca:RD>Granary</ca:RD><ca:STS>Street</ca:STS><ca:HNO>418</ca:HNO><ca:HNS>B</ca:HNS><ca:NAM>Riverbend Feed &amp; Grain</ca:NAM></ca:civicAddress>
  </gp:location-info></gp:geopriv></status></tuple>
  <tuple id="point"><status><gp:geopriv><gp:location-info>
    <gml:Point srsName="urn:ogc:def:crs:EPSG::4979"><gml:pos>38.5012 -98.2507 392.4</gml:pos></gml:Point>
  </gp:location-info></gp:geopriv></status></tuple>
</presence>"#;
        let p = parse_pidf_lo(xml);
        assert_eq!(p.format_street_address(), "418 B N Granary St");
        assert_eq!(p.a3.as_deref(), Some("Riverbend"));
        assert_eq!(p.nam.as_deref(), Some("Riverbend Feed & Grain"));
        assert_eq!(p.latitude, Some(38.5012));
        assert_eq!(p.longitude, Some(-98.2507));
        assert_eq!(p.altitude_meters, Some(392.4));
    }

    #[test]
    fn cleared_units_on_open_incident_do_not_regress_to_holding() {
        let eido = serde_json::json!({
            "$id": "urn:emergency:uid:incidentid:260005:ticketscad.harlowcounty911.example",
            "eidoVersion": "1.0",
            "lastUpdateTimeStamp": "2026-12-03T17:59:33Z",
            "issuingElementIdentification": "ticketscad.harlowcounty911.example",
            "updatedByAgencyReference": { "$ref": "harlowcounty911.example" },
            "agencyComponent": [{
                "$id": "harlowcounty911.example",
                "lastUpdateTimeStamp": "2026-12-03T17:59:32Z",
                "updatedByAgencyReference": { "$ref": "harlowcounty911.example" },
                "agencyRoleDescriptionRegistryText": ["Dispatched"],
                "agencyType": ["psap", "fire"],
                "incidentOwningAgencyIndicator": true
            }],
            "agentComponent": [{
                "$id": "e41@harlowcounty911.example",
                "lastUpdateTimeStamp": "2026-12-03T17:59:32Z",
                "updatedByAgencyReference": { "$ref": "harlowcounty911.example" },
                "agentRoleRegistryText": ["Responder"],
                "agencyReference": { "$ref": "harlowcounty911.example" }
            }],
            "incidentComponent": {
                "$id": "urn:emergency:uid:eidodatacomponent:260005inc:harlowcounty911.example",
                "lastUpdateTimeStamp": "2026-12-03T17:59:33Z",
                "updatedByAgencyReference": { "$ref": "harlowcounty911.example" },
                "internalIncidentId": "26-0005",
                "incidentTypeCommonRegistryText": "FSTRU",
                "incidentTypeInternalCode": "Structure Fire",
                "incidentStatusCommonRegistryText": ["Active"],
                "incidentStatusInternalText": ["Open"]
            },
            "emergencyResourceComponent": [{
                "$id": "urn:emergency:uid:eidodatacomponent:260005unite41:harlowcounty911.example",
                "lastUpdateTimeStamp": "2026-12-03T17:59:33Z",
                "updatedByAgencyReference": { "$ref": "harlowcounty911.example" },
                "emergencyResourceName": "E41",
                "emergencyResourceTypeCommonRegistryText": "StructureFireEngineType1",
                "primaryUnitStatusRegistryText": "Available",
                "secondaryUnitStatusRegistryText": ["InService", "Cleared"],
                "unitStatusInternal": ["clear"],
                "agentReference": [{ "$ref": "e41@harlowcounty911.example" }]
            }]
        });

        let projected = extract_incident(&eido).expect("extract open incident with cleared units");
        assert_eq!(projected.bucket, QueueBucket::Active);
        assert_eq!(projected.active_unit_count, 0);
        assert_eq!(projected.status_label, "Active (Units Cleared)");
    }
}
