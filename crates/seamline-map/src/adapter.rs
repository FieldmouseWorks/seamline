//! Turns one [`SourceIncident`] into an EIDO, using a [`Mapping`].
//!
//! Three rules hold throughout:
//!
//! - Every local code travels beside its common value; nothing local is lost.
//! - A local code the mapping does not cover stops the conversion, with every
//!   such code listed. The adapter never guesses and never drops data quietly.
//! - Identifiers are derived deterministically from the local incident number,
//!   scoped by agency, and verified unique so the adapter can never emit
//!   duplicate `$id`s.

use std::collections::BTreeSet;

use seamline_eido::ids::{AgencyId, AgentId, IdError, Unique, component_id, incident_tracking_id};
use seamline_eido::model::{
    Agency, Agent, Dispatch, Disposition, Eido, EidoVersion, EmergencyResource, Incident, Location,
    LocationContent, Note, OneOrMore, Prologue, Reference,
};
use seamline_eido::pidf::{self, CivicAddress, GeoPoint, PidfError};
use seamline_eido::registry::{AgencyRole, LocationType, RegistryError};
use time::OffsetDateTime;

use crate::mapping::Mapping;
use crate::source::{SourceAddress, SourceIncident};

#[derive(Debug, thiserror::Error)]
pub enum AdaptError {
    #[error("the mapping file has no entry for: {}", .0.join(", "))]
    Unmapped(Vec<String>),
    #[error(transparent)]
    Id(#[from] IdError),
    #[error(transparent)]
    Location(#[from] PidfError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error("coordinates must include both latitude and longitude")]
    IncompleteCoordinates,
    #[error("two components normalized to the same identifier: {0}")]
    DuplicateId(String),
}

/// Everything in `incident` that `mapping` has no entry for.
fn unmapped(incident: &SourceIncident, mapping: &Mapping) -> Vec<String> {
    let mut missing = BTreeSet::new();
    let mut need = |present: bool, table: &str, code: &str| {
        if !present {
            missing.insert(format!("[{table}] {code}"));
        }
    };
    need(
        mapping.incident_type.contains_key(&incident.nature_code),
        "incident_type",
        &incident.nature_code,
    );
    need(
        mapping.incident_status.contains_key(&incident.status),
        "incident_status",
        &incident.status,
    );
    need(
        mapping.priority.contains_key(&incident.priority),
        "priority",
        &incident.priority,
    );
    for unit in &incident.units {
        need(
            mapping.unit_type.contains_key(&unit.kind),
            "unit_type",
            &unit.kind,
        );
        need(
            mapping.unit_status.contains_key(&unit.status),
            "unit_status",
            &unit.status,
        );
        need(
            mapping.agencies.contains_key(&unit.agency),
            "agencies",
            &unit.agency,
        );
    }
    for code in &incident.dispositions {
        need(mapping.disposition.contains_key(code), "disposition", code);
    }
    missing.into_iter().collect()
}

/// The identity of the agency the CAD calls `code`. Callers have already
/// confirmed the mapping covers every code in the incident.
fn agency_of<'m>(mapping: &'m Mapping, code: &str) -> &'m AgencyId {
    &mapping.agencies[code].agency_id
}

fn lower_alnum(text: &str) -> String {
    text.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn register_id(used: &mut BTreeSet<String>, id: String) -> Result<String, AdaptError> {
    if used.insert(id.clone()) {
        Ok(id)
    } else {
        Err(AdaptError::DuplicateId(id))
    }
}

fn to_civic(country: &str, address: &SourceAddress) -> CivicAddress {
    CivicAddress {
        country: Some(country.to_owned()),
        a1: Some(address.state.clone()),
        a2: address.county.clone(),
        a3: Some(address.city.clone()),
        prd: address.prefix_direction.clone(),
        rd: Some(address.street.clone()),
        sts: address.street_type.clone(),
        pod: address.post_direction.clone(),
        hno: address.number.clone(),
        hns: address.house_number_suffix.clone(),
        lmk: address.landmark.clone(),
        loc: address.location_detail.clone(),
        flr: address.floor.clone(),
        nam: address.place_name.clone(),
        pc: address.postal_code.clone(),
        bld: address.building.clone(),
        unit: address.unit.clone(),
    }
}

/// Converts `incident` to an EIDO describing its state at `incident.updated_at`.
pub fn to_eido(incident: &SourceIncident, mapping: &Mapping) -> Result<Eido, AdaptError> {
    let missing = unmapped(incident, mapping);
    if !missing.is_empty() {
        return Err(AdaptError::Unmapped(missing));
    }

    let source = &mapping.source;
    let source_agency = Reference::to(source.agency_id.as_str());
    let unique = Unique::from_local(&incident.incident_number)?;
    let dispatcher = AgentId::from_local(&incident.updated_by, &source.agency_id)?;
    let dispatcher_ref = Reference::to(dispatcher.to_string());
    let mut used_ids = BTreeSet::new();

    let root_id = register_id(
        &mut used_ids,
        incident_tracking_id(&unique, &source.element_id),
    )?;

    let identity = |id: String, at: OffsetDateTime| Prologue {
        id,
        last_update: at,
        updated_by_agency: source_agency.clone(),
        updated_by_agent: None,
    };

    // Agencies: the dispatch center, then each external agency with a unit assigned.
    let responding: BTreeSet<&str> = incident
        .units
        .iter()
        .map(|unit| unit.agency.as_str())
        .collect();
    let self_dispatched = responding
        .iter()
        .any(|code| mapping.agencies[*code].agency_id == source.agency_id);
    let mut center_roles = vec![AgencyRole::new("CallReceiving")?];
    if !incident.units.is_empty() {
        center_roles.push(AgencyRole::new("Dispatching")?);
    }
    if self_dispatched {
        center_roles.push(AgencyRole::new("Dispatched")?);
    }
    let dispatch_center = Agency {
        prologue: identity(
            register_id(&mut used_ids, source.agency_id.to_string())?,
            incident.created_at,
        ),
        agency_role_description_registry_text: OneOrMore::new(center_roles)
            .unwrap_or_else(|_| unreachable!("center_roles always has CallReceiving")),
        agency_type: source.agency_type.clone(),
        incident_owning_agency_indicator: Some(true),
    };
    let mut responders = Vec::new();
    for code in &responding {
        let mapped = &mapping.agencies[*code];
        if mapped.agency_id == source.agency_id {
            continue;
        }
        let joined = incident
            .units
            .iter()
            .filter(|unit| unit.agency == *code)
            .map(|unit| unit.dispatched_at)
            .min()
            .unwrap_or(incident.created_at);
        responders.push(Agency {
            prologue: identity(
                register_id(&mut used_ids, mapped.agency_id.to_string())?,
                joined,
            ),
            agency_role_description_registry_text: OneOrMore::one(AgencyRole::new("Dispatched")?),
            agency_type: mapped.agency_type.clone(),
            incident_owning_agency_indicator: None,
        });
    }

    // Agents: every dispatcher/call-taker the feed names, then one per unit.
    let mut operator_ids = BTreeSet::new();
    operator_ids.insert(dispatcher.to_string());
    for note in &incident.notes {
        operator_ids.insert(AgentId::from_local(&note.by, &source.agency_id)?.to_string());
    }
    if let Some(loc_by) = &incident.location_updated_by {
        operator_ids.insert(AgentId::from_local(loc_by, &source.agency_id)?.to_string());
    }
    let mut agents = Vec::new();
    for op_id in &operator_ids {
        agents.push(Agent {
            prologue: identity(
                register_id(&mut used_ids, op_id.clone())?,
                incident.created_at,
            ),
            agent_role_registry_text: OneOrMore::one(mapping.agent_roles.dispatcher.clone()),
            agency_reference: source_agency.clone(),
            agent_workstation_position_identification: None,
        });
    }
    let mut unit_agent_ids = Vec::with_capacity(incident.units.len());
    for unit in &incident.units {
        let agency = agency_of(mapping, &unit.agency);
        let mut crew_id = AgentId::from_local(&unit.id, agency)?.to_string();
        if operator_ids.contains(&crew_id) {
            crew_id = AgentId::from_local(&format!("unit-{}", unit.id), agency)?.to_string();
        }
        let crew_id = register_id(&mut used_ids, crew_id)?;
        agents.push(Agent {
            prologue: identity(crew_id.clone(), unit.dispatched_at),
            agent_role_registry_text: OneOrMore::one(mapping.agent_roles.unit.clone()),
            agency_reference: Reference::to(agency.as_str()),
            agent_workstation_position_identification: None,
        });
        unit_agent_ids.push(crew_id);
    }

    // A component made by this CAD, last touched by the specified agent
    // (defaulting to the operator who made the incident's latest change;
    // docs/GAPS.md, G-11).
    let mut part_by =
        |suffix: &str, at: OffsetDateTime, by: Reference| -> Result<Prologue, AdaptError> {
            let id = register_id(
                &mut used_ids,
                component_id(&unique.with_suffix(suffix)?, &source.agency_id),
            )?;
            Ok(Prologue {
                id,
                last_update: at,
                updated_by_agency: source_agency.clone(),
                updated_by_agent: Some(by),
            })
        };

    // Location: one place, as an address, coordinates (2D or 3D), or both.
    let civic = incident
        .address
        .as_ref()
        .map(|address| to_civic(source.country.as_str(), address));
    let point = match (incident.latitude, incident.longitude) {
        (Some(latitude), Some(longitude)) => Some(GeoPoint {
            latitude,
            longitude,
            altitude_meters: incident.altitude_meters,
        }),
        (None, None) => None,
        _ => return Err(AdaptError::IncompleteCoordinates),
    };
    let entity = format!("pres:{}@{}", unique.as_str(), source.agency_id);
    let point_method = incident.coordinates_method.as_deref().unwrap_or("Manual");
    let loc_at = incident.location_updated_at.unwrap_or(incident.created_at);
    let loc_agent = match &incident.location_updated_by {
        Some(by) => Reference::to(AgentId::from_local(by, &source.agency_id)?.to_string()),
        None => dispatcher_ref.clone(),
    };
    let mut cross_streets = Vec::with_capacity(incident.cross_streets.len());
    for cs in &incident.cross_streets {
        let cs_civic = to_civic(source.country.as_str(), cs);
        cross_streets.push(pidf::location(&entity, "Manual", Some(&cs_civic), None)?);
    }
    let mut intersecting_streets = Vec::with_capacity(incident.intersecting_streets.len());
    for is in &incident.intersecting_streets {
        let is_civic = to_civic(source.country.as_str(), is);
        intersecting_streets.push(pidf::location(&entity, "Manual", Some(&is_civic), None)?);
    }
    let location_description = incident.location_description.clone().or_else(|| {
        incident
            .address
            .as_ref()
            .and_then(|address| address.place_name.clone())
    });
    let location = Location {
        prologue: part_by("loc1", loc_at, loc_agent)?,
        location_type_description_registry_text: LocationType::new("CurrentIncident")?,
        content: LocationContent::ByValue(pidf::location_with_methods(
            &entity,
            civic.as_ref(),
            "Manual",
            point,
            point_method,
        )?),
        location_description_text: location_description,
        cross_street_by_value: cross_streets,
        intersecting_street_by_value: intersecting_streets,
    };

    // Notes, in narrative order.
    let mut notes = Vec::new();
    for note in &incident.notes {
        let author = AgentId::from_local(&note.by, &source.agency_id)?.to_string();
        let prologue = part_by(
            &format!("note{}", note.sequence),
            note.at,
            Reference::to(author.clone()),
        )?;
        notes.push(Note {
            prologue,
            notes_action_comments: Note::html_from_text(&note.text),
            agent_reference: Some(Reference::to(author)),
        });
    }

    // Units, and one dispatch component per agency dispatched.
    let mut units = Vec::new();
    for (unit, crew) in incident.units.iter().zip(&unit_agent_ids) {
        let status = &mapping.unit_status[&unit.status];
        let unit_suffix = format!("unit{}{}", lower_alnum(&unit.agency), lower_alnum(&unit.id));
        units.push(EmergencyResource {
            prologue: part_by(&unit_suffix, unit.status_at, dispatcher_ref.clone())?,
            emergency_resource_type_common_registry_text: mapping.unit_type[&unit.kind].clone(),
            emergency_resource_type_internal_text: Some(unit.kind.clone()),
            resource_attribute_registry_text: Vec::new(),
            emergency_resource_name: Some(unit.id.clone()),
            primary_unit_status_registry_text: status.primary.clone(),
            secondary_unit_status_registry_text: status.secondary.clone(),
            unit_status_internal: vec![unit.status.clone()],
            agent_reference: OneOrMore::one(Reference::to(crew.clone())),
            unit_location_reference: None,
            eta: None,
        });
    }
    let mut dispatches = Vec::new();
    for code in &responding {
        let assigned: Vec<(&crate::source::SourceUnit, &EmergencyResource)> = incident
            .units
            .iter()
            .zip(&units)
            .filter(|(unit, _)| unit.agency == *code)
            .collect();
        let latest = assigned
            .iter()
            .map(|(unit, _)| unit.status_at)
            .max()
            .unwrap_or(incident.updated_at);
        dispatches.push(Dispatch {
            prologue: part_by(
                &format!("disp{}", lower_alnum(code)),
                latest,
                dispatcher_ref.clone(),
            )?,
            agency_reference: Some(Reference::to(agency_of(mapping, code).as_str())),
            agent_reference: Some(dispatcher_ref.clone()),
            emergency_resource_reference: assigned
                .iter()
                .map(|(_, r)| Reference::to(r.prologue.id.clone()))
                .collect(),
        });
    }

    // The incident itself.
    // STA-021 §2.14 allows zero, one, or multiple primary dispositions. Only
    // mark primary when a single disposition is present; never fabricate primacy
    // from array order on multi-disposition calls (docs/GAPS.md, G-28).
    let mut dispositions = Vec::new();
    let single_disposition = incident.dispositions.len() == 1;
    for (index, code) in incident.dispositions.iter().enumerate() {
        dispositions.push(Disposition {
            prologue: part_by(
                &format!("dpo{}", index + 1),
                incident.updated_at,
                dispatcher_ref.clone(),
            )?,
            disposition_common_registry_code: mapping.disposition[code].clone(),
            disposition_primary_indicator: single_disposition.then_some(true),
            disposition_description_text: Some(code.clone()),
        });
    }
    let incident_component = Incident {
        prologue: part_by("inc", incident.updated_at, dispatcher_ref.clone())?,
        incident_type_internal_code: Some(incident.nature_code.clone()),
        incident_type_internal_text: Some(incident.nature_text.clone()),
        incident_type_common_registry_text: mapping.incident_type[&incident.nature_code].clone(),
        incident_status_internal_text: vec![incident.status.clone()],
        incident_status_common_registry_text: mapping.incident_status[&incident.status].clone(),
        internal_incident_id: Some(incident.incident_number.clone()),
        agent_reference: vec![dispatcher_ref.clone()],
        location_reference: vec![Reference::to(location.prologue.id.clone())],
        incident_priority_internal_text: Some(incident.priority.clone()),
        incident_common_priority_number: Some(mapping.priority[&incident.priority]),
        beat_or_dispatch_group_text: incident.dispatch_group.clone(),
        disposition_component: dispositions,
        notes_reference: notes
            .iter()
            .map(|note| Reference::to(note.prologue.id.clone()))
            .collect(),
    };

    Ok(Eido {
        prologue: Prologue {
            id: root_id,
            last_update: incident.updated_at,
            updated_by_agency: source_agency,
            updated_by_agent: Some(dispatcher_ref),
        },
        eido_version: EidoVersion::V1_0,
        issuing_element_identification: source.element_id.clone(),
        incident_component: Some(incident_component),
        dispatch_component: dispatches,
        agency_component: OneOrMore::starting_with(dispatch_center, responders),
        agent_component: agents,
        notes_component: notes,
        location_component: vec![location],
        emergency_resource_component: units,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{SourceNote, SourceUnit};
    use time::macros::datetime;

    const MAPPING: &str = include_str!("../../../fixtures/mappings/harlow-county-911.toml");

    fn mapping() -> Mapping {
        Mapping::from_toml(MAPPING).unwrap_or_else(|error| panic!("{error}"))
    }

    fn sample_incident() -> SourceIncident {
        let t0 = datetime!(2026-03-14 02:38:12 -5);
        let t1 = datetime!(2026-03-14 02:39:17 -5);
        SourceIncident {
            incident_number: "F2026-004417".to_owned(),
            nature_code: "STRF".to_owned(),
            nature_text: "STRUCTURE FIRE".to_owned(),
            priority: "P1".to_owned(),
            status: "ONS".to_owned(),
            dispatch_group: Some("FD-NORTH".to_owned()),
            address: Some(SourceAddress {
                number: Some("418".to_owned()),
                house_number_suffix: Some("B".to_owned()),
                prefix_direction: Some("North".to_owned()),
                street: "Granary".to_owned(),
                street_type: Some("Street".to_owned()),
                city: "Riverbend".to_owned(),
                county: Some("Harlow".to_owned()),
                state: "KS".to_owned(),
                postal_code: Some("67401".to_owned()),
                place_name: Some("Riverbend Feed & Grain".to_owned()),
                ..SourceAddress::default()
            }),
            location_description: None,
            cross_streets: Vec::new(),
            intersecting_streets: Vec::new(),
            latitude: Some(38.5012),
            longitude: Some(-98.2507),
            altitude_meters: None,
            coordinates_method: Some("Manual".to_owned()),
            location_updated_at: Some(t0),
            location_updated_by: Some("CT2".to_owned()),
            units: vec![SourceUnit {
                id: "E41".to_owned(),
                kind: "ENG".to_owned(),
                status: "ONS".to_owned(),
                agency: "RFD".to_owned(),
                dispatched_at: t1,
                status_at: t1,
            }],
            notes: vec![SourceNote {
                sequence: 1,
                at: t0,
                by: "CT2".to_owned(),
                text: "Smoke showing".to_owned(),
            }],
            dispositions: Vec::new(),
            created_at: t0,
            updated_at: t1,
            updated_by: "D07".to_owned(),
        }
    }

    #[test]
    fn local_codes_travel_beside_the_common_ones() -> Result<(), Box<dyn std::error::Error>> {
        let eido = serde_json::to_value(to_eido(&sample_incident(), &mapping())?)?;
        let incident = &eido["incidentComponent"];
        assert_eq!(incident["incidentTypeInternalCode"], "STRF");
        assert_eq!(incident["incidentTypeCommonRegistryText"], "FSTRU");
        assert_eq!(incident["incidentPriorityInternalText"], "P1");
        assert_eq!(incident["incidentCommonPriorityNumber"], 9);
        let engine = &eido["emergencyResourceComponent"][0];
        assert_eq!(engine["emergencyResourceName"], "E41");
        assert_eq!(engine["unitStatusInternal"][0], "ONS");
        assert_eq!(engine["primaryUnitStatusRegistryText"], "NotAvailable");
        assert_eq!(engine["secondaryUnitStatusRegistryText"][0], "OnScene");
        Ok(())
    }

    #[test]
    fn an_unmapped_code_stops_the_conversion_and_is_named() {
        let mut stage = sample_incident();
        stage.nature_code = "ZZZ".to_owned();
        stage.units[0].status = "QRT".to_owned();
        let message = to_eido(&stage, &mapping())
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(message.contains("[incident_type] ZZZ"), "{message}");
        assert!(message.contains("[unit_status] QRT"), "{message}");
    }

    #[test]
    fn two_agencies_with_the_same_unit_name_do_not_collide()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut stage = sample_incident();
        let mut duplicate_name = stage.units[0].clone();
        duplicate_name.agency = "HEMS".to_owned();
        duplicate_name.kind = "MED".to_owned();
        stage.units.push(duplicate_name);
        let eido = serde_json::to_value(to_eido(&stage, &mapping())?)?;
        let failed: Vec<String> = seamline_check::rules::check(&eido)
            .into_iter()
            .filter(|rule| rule.status == seamline_check::Status::Fail)
            .map(|rule| format!("{} {}", rule.id, rule.detail))
            .collect();
        assert!(failed.is_empty(), "{failed:?}");
        Ok(())
    }

    #[test]
    fn real_world_unit_and_operator_names_sanitize_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut stage = sample_incident();
        stage.units[0].id = "Engine 41".to_owned();
        stage.updated_by = "DOMAIN\\jdoe".to_owned();
        let eido = serde_json::to_value(to_eido(&stage, &mapping())?)?;
        let failed: Vec<String> = seamline_check::rules::check(&eido)
            .into_iter()
            .filter(|rule| rule.status == seamline_check::Status::Fail)
            .map(|rule| format!("{} {}", rule.id, rule.detail))
            .collect();
        assert!(failed.is_empty(), "{failed:?}");
        assert_eq!(
            eido["emergencyResourceComponent"][0]["emergencyResourceName"],
            "Engine 41"
        );
        Ok(())
    }

    #[test]
    fn single_agency_psap_self_dispatch_adds_dispatched_role()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut map = mapping();
        map.agencies.insert(
            "SELF".to_owned(),
            crate::mapping::MappedAgency {
                name: "Harlow County 911".to_owned(),
                agency_id: map.source.agency_id.clone(),
                agency_type: map.source.agency_type.clone(),
            },
        );
        let mut stage = sample_incident();
        stage.units[0].agency = "SELF".to_owned();
        stage.units[0].id = stage.updated_by.clone();
        let eido = to_eido(&stage, &map)?;
        let roles: Vec<&str> = eido.agency_component.as_slice()[0]
            .agency_role_description_registry_text
            .as_slice()
            .iter()
            .map(|r| r.as_str())
            .collect();
        assert!(roles.contains(&"Dispatching"), "{roles:?}");
        assert!(roles.contains(&"Dispatched"), "{roles:?}");
        let json = serde_json::to_value(&eido)?;
        let failed: Vec<String> = seamline_check::rules::check(&json)
            .into_iter()
            .filter(|rule| rule.status == seamline_check::Status::Fail)
            .map(|rule| format!("{} {}", rule.id, rule.detail))
            .collect();
        assert!(failed.is_empty(), "{failed:?}");
        Ok(())
    }

    #[test]
    fn coordinates_only_and_half_coordinates_are_handled_strictly()
    -> Result<(), Box<dyn std::error::Error>> {
        let map = mapping();
        let mut coords_only = sample_incident();
        coords_only.address = None;
        coords_only.altitude_meters = Some(412.5);
        coords_only.coordinates_method = Some("GPS".to_owned());
        let eido = serde_json::to_value(to_eido(&coords_only, &map)?)?;
        let loc_xml = eido["locationComponent"][0]["locationByValue"]
            .as_str()
            .unwrap_or_default();
        assert!(loc_xml.contains("EPSG::4979"));
        let failed: Vec<String> = seamline_check::rules::check(&eido)
            .into_iter()
            .filter(|rule| rule.status == seamline_check::Status::Fail)
            .map(|rule| format!("{} {}", rule.id, rule.detail))
            .collect();
        assert!(failed.is_empty(), "{failed:?}");

        let mut half = sample_incident();
        half.longitude = None;
        assert!(matches!(
            to_eido(&half, &map),
            Err(AdaptError::IncompleteCoordinates)
        ));
        Ok(())
    }

    #[test]
    fn duplicate_normalized_units_in_same_agency_fail_explicitly() {
        let mut stage = sample_incident();
        let mut dup = stage.units[0].clone();
        dup.id = "E-41".to_owned();
        stage.units.push(dup);
        assert!(matches!(
            to_eido(&stage, &mapping()),
            Err(AdaptError::DuplicateId(_))
        ));
    }
}
