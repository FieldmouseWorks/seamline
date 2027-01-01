//! Independent reverse-subset projector parsing emitted raw EIDO JSON +
//! embedded PIDF-LO XML (`roxmltree`) + HTML-escaped notes to verify lossless
//! preservation of the enumerated `spec/profiles/us-nena.md` intersection.

use std::collections::BTreeMap;

use seamline_six::{
    CivicAddress, CommonMapping, DisclosureDomain, DisclosureLevel, Disposition, GeoPoint,
    Incident, IncidentDetail, IncidentStatus, IncidentType, Priority, TimelineEvent, TimelineKind,
    UnitStatus, VerticalRef, detail_domain_allowed,
};
use serde_json::Value;

/// Projected enumerated intersection extracted directly from emitted raw EIDO JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedSubset {
    pub tracking_id: Option<String>,
    pub number: Option<String>,
    pub incident_type_local: Option<String>,
    pub incident_type_text: Option<String>,
    pub incident_type_common: Option<String>,
    pub status_local: Vec<String>,
    pub status_common: Vec<String>,
    pub priority_local: Option<String>,
    pub priority_common: Option<u8>,
    pub civic: Option<CivicAddress>,
    pub place_name: Option<String>,
    pub point: Option<ProjectedPoint>,
    pub units: Vec<ProjectedUnit>,
    pub remarks: Vec<String>,
    pub dispositions: Vec<ProjectedDisposition>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedPoint {
    pub lat: f64,
    pub lon: f64,
    pub altitude_m: Option<f64>,
    pub method: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProjectedUnit {
    pub callsign: Option<String>,
    pub kind_local: Option<String>,
    pub kind_common: Option<String>,
    pub status_local: Vec<String>,
    pub status_primary: Option<String>,
    pub status_secondary: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProjectedDisposition {
    pub local: Option<String>,
    pub common: Option<String>,
    pub primary: Option<bool>,
}

#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    #[error("malformed EIDO JSON structure: {0}")]
    MalformedJson(String),
    #[error("malformed PIDF-LO XML in locationByValue: {0}")]
    MalformedPidf(String),
}

/// Projects the enumerated `us-nena` intersection directly from raw EIDO JSON
/// (and embedded PIDF-LO XML), independently of `seamline-eido` structs.
///
/// `advisory_note_id`, when `Some`, identifies the compiler's own deterministic
/// compatibility-advisory `notesComponent.$id` so genuine user remarks starting
/// with `[INCOMPLETE NARRATIVE]` are NEVER discarded.
pub fn project_raw_eido(
    eido: &Value,
    issued_tracking_id: bool,
    advisory_note_id: Option<&str>,
) -> Result<ProjectedSubset, ProjectError> {
    let root_id = eido.get("$id").and_then(Value::as_str).map(str::to_owned);
    let tracking_id = if issued_tracking_id { None } else { root_id };

    let inc = eido
        .get("incidentComponent")
        .and_then(Value::as_object)
        .ok_or_else(|| ProjectError::MalformedJson("missing incidentComponent".into()))?;

    let number = inc
        .get("internalIncidentId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let incident_type_local = inc
        .get("incidentTypeInternalCode")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let incident_type_text = inc
        .get("incidentTypeInternalText")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let incident_type_common = inc
        .get("incidentTypeCommonRegistryText")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let status_local = string_array(inc.get("incidentStatusInternalText"));
    let status_common = string_array(inc.get("incidentStatusCommonRegistryText"));

    let priority_local = inc
        .get("incidentPriorityInternalText")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let priority_common = inc
        .get("incidentCommonPriorityNumber")
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok());

    // Parse primary CurrentIncident PIDF-LO location if present.
    let (civic, place_name, point) = if let Some(locs) =
        eido.get("locationComponent").and_then(Value::as_array)
        && let Some(primary) = locs.iter().find(|l| {
            l.get("locationTypeDescriptionRegistryText")
                .and_then(Value::as_str)
                == Some("CurrentIncident")
        })
        && let Some(xml) = primary.get("locationByValue").and_then(Value::as_str)
    {
        parse_pidf_lo(xml)?
    } else {
        (None, None, None)
    };

    // Parse emergencyResourceComponent entries.
    let mut units = Vec::new();
    if let Some(arr) = eido
        .get("emergencyResourceComponent")
        .and_then(Value::as_array)
    {
        for item in arr {
            let callsign = item
                .get("emergencyResourceName")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let kind_local = item
                .get("emergencyResourceTypeInternalText")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let kind_common = item
                .get("emergencyResourceTypeCommonRegistryText")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let status_local = string_array(item.get("unitStatusInternal"));
            let status_primary = item
                .get("primaryUnitStatusRegistryText")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let status_secondary = string_array(item.get("secondaryUnitStatusRegistryText"));
            units.push(ProjectedUnit {
                callsign,
                kind_local,
                kind_common,
                status_local,
                status_primary,
                status_secondary,
            });
        }
    }

    // Parse notesComponent HTML paragraphs back into plain-text remarks.
    let mut remarks = Vec::new();
    if let Some(arr) = eido.get("notesComponent").and_then(Value::as_array) {
        for item in arr {
            if let Some(adv_id) = advisory_note_id
                && item.get("$id").and_then(Value::as_str) == Some(adv_id)
            {
                continue;
            }
            if let Some(html) = item.get("notesActionComments").and_then(Value::as_str) {
                let text = decode_note_html(html);
                remarks.push(text);
            }
        }
    }

    // Parse dispositionComponent entries.
    let mut dispositions = Vec::new();
    if let Some(arr) = inc.get("dispositionComponent").and_then(Value::as_array) {
        for item in arr {
            let local = item
                .get("dispositionDescriptionText")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let common = item
                .get("dispositionCommonRegistryCode")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let primary = item
                .get("dispositionPrimaryIndicator")
                .and_then(Value::as_bool);
            dispositions.push(ProjectedDisposition {
                local,
                common,
                primary,
            });
        }
    }

    Ok(ProjectedSubset {
        tracking_id,
        number,
        incident_type_local,
        incident_type_text,
        incident_type_common,
        status_local,
        status_common,
        priority_local,
        priority_common,
        civic,
        place_name,
        point,
        units,
        remarks,
        dispositions,
    })
}

/// Compares the projected EIDO subset against the authorized input incident &
/// detail, independently deriving expected remarks directly from the authorized
/// source and returning any unexpected mismatches in the enumerated intersection.
pub fn verify_subset_equality(
    incident: &Incident,
    detail: Option<&IncidentDetail>,
    projected: &ProjectedSubset,
    allow_point_altitude_omission: bool,
) -> Vec<String> {
    let mut diffs = Vec::new();

    if incident.tracking_id != projected.tracking_id {
        diffs.push(format!(
            "trackingId mismatch: input={:?} projected={:?}",
            incident.tracking_id, projected.tracking_id
        ));
    }
    if incident.number != projected.number {
        diffs.push(format!(
            "number mismatch: input={:?} projected={:?}",
            incident.number, projected.number
        ));
    }
    verify_incident_type(&incident.incident_type, projected, &mut diffs);
    verify_incident_status(&incident.status, projected, &mut diffs);
    verify_priority(incident.priority.as_ref(), projected, &mut diffs);
    verify_location(
        incident,
        projected,
        allow_point_altitude_omission,
        &mut diffs,
    );
    verify_units(incident, projected, &mut diffs);

    // Independently derive expected authorized plain-text remarks directly from
    // `(incident, detail)` without reusing any list prepared by the forward compiler.
    let expected_remarks = independent_expected_remarks(incident, detail);
    if expected_remarks != projected.remarks {
        diffs.push(format!(
            "remarks mismatch: input={expected_remarks:?} projected={:?}",
            projected.remarks
        ));
    }
    verify_dispositions(&incident.dispositions, &projected.dispositions, &mut diffs);

    diffs
}

fn independent_expected_remarks(
    incident: &Incident,
    detail: Option<&IncidentDetail>,
) -> Vec<String> {
    let notes_permitted = match detail {
        Some(det) => detail_domain_allowed(incident, det, DisclosureDomain::Notes),
        None => {
            incident.quality.notes.as_ref().map(|q| q.disclosure) != Some(DisclosureLevel::Withheld)
        }
    };
    if !notes_permitted {
        return Vec::new();
    }
    let source: &[TimelineEvent] = match detail {
        Some(det) => &det.timeline,
        None => incident.timeline.as_deref().unwrap_or(&[]),
    };
    let mut remarks: Vec<&TimelineEvent> = source
        .iter()
        .filter(|ev| ev.kind == TimelineKind::Remark && ev.text.is_some())
        .collect();
    remarks.sort_by(|a, b| {
        a.at.cmp(&b.at)
            .then_with(|| a.sequence.cmp(&b.sequence))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.text.cmp(&b.text))
    });
    remarks
        .into_iter()
        .filter_map(|ev| ev.text.clone())
        .collect()
}

fn verify_incident_type(ty: &IncidentType, proj: &ProjectedSubset, diffs: &mut Vec<String>) {
    if proj.incident_type_local.as_deref() != Some(ty.local.as_str()) {
        diffs.push(format!(
            "type.local mismatch: input={:?} projected={:?}",
            ty.local, proj.incident_type_local
        ));
    }
    if proj.incident_type_text != ty.text {
        diffs.push(format!(
            "type.text mismatch: input={:?} projected={:?}",
            ty.text, proj.incident_type_text
        ));
    }
    let expected_common = match &ty.common {
        CommonMapping::Mapped(c) => Some(c.as_str()),
        _ => None,
    };
    if proj.incident_type_common.as_deref() != expected_common {
        diffs.push(format!(
            "type.common mismatch: input={expected_common:?} projected={:?}",
            proj.incident_type_common
        ));
    }
}

fn verify_incident_status(st: &IncidentStatus, proj: &ProjectedSubset, diffs: &mut Vec<String>) {
    if proj.status_local != vec![st.local.clone()] {
        diffs.push(format!(
            "status.local mismatch: input={:?} projected={:?}",
            st.local, proj.status_local
        ));
    }
    if proj.status_common != st.common {
        diffs.push(format!(
            "status.common mismatch: input={:?} projected={:?}",
            st.common, proj.status_common
        ));
    }
}

fn verify_priority(prio: Option<&Priority>, proj: &ProjectedSubset, diffs: &mut Vec<String>) {
    let exp_local = prio.and_then(|p| p.local.clone());
    let exp_common = prio.and_then(|p| p.common);
    if proj.priority_local != exp_local {
        diffs.push(format!(
            "priority.local mismatch: input={exp_local:?} projected={:?}",
            proj.priority_local
        ));
    }
    if proj.priority_common != exp_common {
        diffs.push(format!(
            "priority.common mismatch: input={exp_common:?} projected={:?}",
            proj.priority_common
        ));
    }
}

fn verify_location(
    inc: &Incident,
    proj: &ProjectedSubset,
    allow_point_altitude_omission: bool,
    diffs: &mut Vec<String>,
) {
    if inc.location.place_name != proj.place_name {
        diffs.push(format!(
            "location.placeName mismatch: input={:?} projected={:?}",
            inc.location.place_name, proj.place_name
        ));
    }
    if let Some(exp_civic) = &inc.location.civic {
        let norm_exp = normalize_civic(exp_civic);
        if norm_exp != CivicAddress::default() {
            let norm_got = proj.civic.as_ref().map(normalize_civic);
            if norm_got.as_ref() != Some(&norm_exp) {
                diffs.push(format!(
                    "location.civic mismatch: input={norm_exp:?} projected={norm_got:?}"
                ));
            }
        }
    }
    match (&inc.location.point, &proj.point) {
        (Some(exp), Some(got)) => {
            verify_point(exp, got, allow_point_altitude_omission, diffs);
        }
        (Some(_), None) => diffs.push("location.point missing in projected PIDF-LO".into()),
        (None, Some(_)) => diffs.push("unexpected location.point in projected PIDF-LO".into()),
        (None, None) => {}
    }
}

fn verify_point(
    exp: &GeoPoint,
    got: &ProjectedPoint,
    allow_altitude_omission: bool,
    diffs: &mut Vec<String>,
) {
    if exp.lat.to_bits() != got.lat.to_bits() && (exp.lat - got.lat).abs() > 1e-12 {
        diffs.push(format!(
            "point.lat precision mismatch: input={} projected={}",
            exp.lat, got.lat
        ));
    }
    if exp.lon.to_bits() != got.lon.to_bits() && (exp.lon - got.lon).abs() > 1e-12 {
        diffs.push(format!(
            "point.lon precision mismatch: input={} projected={}",
            exp.lon, got.lon
        ));
    }
    let exp_ellipsoidal_alt = match (exp.altitude_m, exp.vertical_ref) {
        (Some(a), Some(VerticalRef::Wgs84Ellipsoidal | VerticalRef::Haae)) => Some(a),
        _ => None,
    };
    if !allow_altitude_omission {
        match (exp_ellipsoidal_alt, got.altitude_m) {
            (Some(a), Some(b)) if a.to_bits() == b.to_bits() || (a - b).abs() <= 1e-12 => {}
            (None, None) => {}
            (a, b) => diffs.push(format!(
                "point.altitude_m mismatch: expected={a:?} projected={b:?}"
            )),
        }
    }
    let exp_method = exp
        .method
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_owned);
    if exp_method != got.method {
        diffs.push(format!(
            "point.method mismatch: input={exp_method:?} projected={:?}",
            got.method
        ));
    }
}

fn verify_units(inc: &Incident, proj: &ProjectedSubset, diffs: &mut Vec<String>) {
    let expected: Vec<ProjectedUnit> = inc
        .units
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|u| ProjectedUnit {
            callsign: Some(u.callsign.clone()),
            kind_local: Some(u.kind.local.clone()),
            kind_common: u.kind.common.as_mapped().map(str::to_owned),
            status_local: vec![u.status.local.clone()],
            status_primary: u.status.primary.as_mapped().map(str::to_owned),
            status_secondary: u.status.secondary.clone(),
        })
        .collect();

    if expected.len() != proj.units.len() {
        diffs.push(format!(
            "units count mismatch: input={} projected={}",
            expected.len(),
            proj.units.len()
        ));
        return;
    }

    // Compare as multisets so ordering by agency/dispatch grouping doesn't false-fail.
    let mut exp_sorted = expected;
    let mut got_sorted = proj.units.clone();
    exp_sorted.sort();
    got_sorted.sort();
    if exp_sorted != got_sorted {
        diffs.push(format!(
            "units mismatch: input={exp_sorted:?} projected={got_sorted:?}"
        ));
    }
    let _ = UnitStatus {
        local: String::new(),
        primary: CommonMapping::Omitted,
        secondary: vec![],
    };
}

fn verify_dispositions(exp: &[Disposition], got: &[ProjectedDisposition], diffs: &mut Vec<String>) {
    let exp_proj: Vec<ProjectedDisposition> = exp
        .iter()
        .map(|d| ProjectedDisposition {
            local: d.local.clone(),
            common: d.common.as_mapped().map(str::to_owned),
            primary: d.primary,
        })
        .collect();
    if exp_proj != got {
        diffs.push(format!(
            "dispositions mismatch: input={exp_proj:?} projected={got:?}"
        ));
    }
}

fn normalize_civic(c: &CivicAddress) -> CivicAddress {
    let clean = |s: &Option<String>| {
        s.as_deref()
            .filter(|v| !v.trim().is_empty())
            .map(str::to_owned)
    };
    CivicAddress {
        country: clean(&c.country),
        state: clean(&c.state),
        county: clean(&c.county),
        city: clean(&c.city),
        postal_code: clean(&c.postal_code),
        house_number: clean(&c.house_number),
        house_number_suffix: clean(&c.house_number_suffix),
        prefix_direction: clean(&c.prefix_direction),
        street: clean(&c.street),
        street_type: clean(&c.street_type),
        post_direction: clean(&c.post_direction),
        building: clean(&c.building),
        floor: clean(&c.floor),
        unit: clean(&c.unit),
    }
}

type ParsedPidfLocation = (Option<CivicAddress>, Option<String>, Option<ProjectedPoint>);

fn parse_pidf_lo(xml: &str) -> Result<ParsedPidfLocation, ProjectError> {
    let doc =
        roxmltree::Document::parse(xml).map_err(|e| ProjectError::MalformedPidf(e.to_string()))?;

    let mut civic_map: BTreeMap<String, String> = BTreeMap::new();
    let mut saw_civic = false;
    let mut point: Option<ProjectedPoint> = None;

    for tuple in doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "tuple")
    {
        let method = tuple
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "method")
            .and_then(|n| n.text())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if let Some(ca_node) = tuple
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "civicAddress")
        {
            saw_civic = true;
            for child in ca_node.children().filter(|c| c.is_element()) {
                if let Some(txt) = child.text() {
                    civic_map.insert(child.tag_name().name().to_owned(), txt.to_owned());
                }
            }
        }

        if let Some(gml_point) = tuple
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Point")
        {
            let srs = gml_point.attribute("srsName").unwrap_or("");
            let pos = gml_point
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "pos")
                .and_then(|n| n.text())
                .ok_or_else(|| ProjectError::MalformedPidf("gml:Point missing gml:pos".into()))?;
            let coords: Vec<f64> = pos
                .split_whitespace()
                .map(|tok| {
                    tok.parse::<f64>().map_err(|e| {
                        ProjectError::MalformedPidf(format!("invalid gml:pos float {tok:?}: {e}"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let (lat, lon, alt) = match coords.as_slice() {
                [lat, lon] if srs.ends_with("EPSG::4326") => (*lat, *lon, None),
                [lat, lon, alt] if srs.ends_with("EPSG::4979") => (*lat, *lon, Some(*alt)),
                _ => {
                    return Err(ProjectError::MalformedPidf(format!(
                        "unexpected gml:pos arity {} for srsName {srs:?}",
                        coords.len()
                    )));
                }
            };
            point = Some(ProjectedPoint {
                lat,
                lon,
                altitude_m: alt,
                method,
            });
        }
    }

    let place_name = civic_map.get("NAM").cloned();
    let civic = if saw_civic {
        let c = CivicAddress {
            country: civic_map.get("country").cloned(),
            state: civic_map.get("A1").cloned(),
            county: civic_map.get("A2").cloned(),
            city: civic_map.get("A3").cloned(),
            postal_code: civic_map.get("PC").cloned(),
            house_number: civic_map.get("HNO").cloned(),
            house_number_suffix: civic_map.get("HNS").cloned(),
            prefix_direction: civic_map.get("PRD").cloned(),
            street: civic_map.get("RD").cloned(),
            street_type: civic_map.get("STS").cloned(),
            post_direction: civic_map.get("POD").cloned(),
            building: civic_map.get("BLD").cloned(),
            floor: civic_map.get("FLR").cloned(),
            unit: civic_map.get("UNIT").cloned(),
        };
        if c == CivicAddress::default() {
            None
        } else {
            Some(c)
        }
    } else {
        None
    };

    Ok((civic, place_name, point))
}

/// Decodes a plain-text `<p>...</p>` EIDO note back to exact plain text,
/// unescaping XML entities with `&amp;` decoded LAST so literal `&lt;` text
/// round-trips without double-unescaping.
pub fn decode_note_html(html: &str) -> String {
    let inner = html
        .strip_prefix("<p>")
        .and_then(|s| s.strip_suffix("</p>"))
        .unwrap_or(html);
    unescape_xml(inner)
}

fn unescape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &s[i..];
            if rest.starts_with("&lt;") {
                out.push('<');
                i += 4;
                continue;
            }
            if rest.starts_with("&gt;") {
                out.push('>');
                i += 4;
                continue;
            }
            if rest.starts_with("&quot;") {
                out.push('"');
                i += 6;
                continue;
            }
            if rest.starts_with("&#39;") {
                out.push('\'');
                i += 5;
                continue;
            }
            if rest.starts_with("&amp;") {
                out.push('&');
                i += 5;
                continue;
            }
        }
        let ch = s[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn string_array(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
