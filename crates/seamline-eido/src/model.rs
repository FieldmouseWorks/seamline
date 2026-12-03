//! The data components of the profile, named as the EIDO JSON names them.
//!
//! An EIDO is a snapshot: it carries the state of one incident as its sender
//! knows it at the moment of sending, never the history (section 2).
//! Components refer to each other by `$id`, and every component a reference
//! names travels in the same EIDO.

use serde::{Deserialize, Deserializer, Serialize};
use time::OffsetDateTime;

use crate::ids::ElementId;
use crate::registry::{
    AgencyRole, CommonPriority, DispositionCode, IncidentStatusCommon, IncidentTypeCommon,
    LocationType, PrimaryUnitStatus, ResourceAttribute, ResourceTypeCommon, SecondaryUnitStatus,
};

/// A pointer to another component of the same EIDO, by its `$id`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Reference {
    #[serde(rename = "$ref")]
    pub target: String,
}

impl Reference {
    pub fn to(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
        }
    }
}

/// The members every component starts with (section 2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prologue {
    #[serde(rename = "$id")]
    pub id: String,
    #[serde(rename = "lastUpdateTimeStamp", with = "time::serde::rfc3339")]
    pub last_update: OffsetDateTime,
    #[serde(rename = "updatedByAgencyReference")]
    pub updated_by_agency: Reference,
    /// Present when a person or automaton made the last change.
    #[serde(
        rename = "updatedByAgentReference",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub updated_by_agent: Option<Reference>,
}

/// A list the standard requires at least one entry in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct OneOrMore<T>(Vec<T>);

/// An empty list where the standard requires at least one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("at least one entry is required")]
pub struct EmptyList;

impl<T> OneOrMore<T> {
    pub fn new(items: Vec<T>) -> Result<Self, EmptyList> {
        if items.is_empty() {
            Err(EmptyList)
        } else {
            Ok(Self(items))
        }
    }

    pub fn one(item: T) -> Self {
        Self(vec![item])
    }

    /// `first`, then `rest`.
    pub fn starting_with(first: T, rest: Vec<T>) -> Self {
        let mut items = vec![first];
        items.extend(rest);
        Self(items)
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for OneOrMore<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(Vec::<T>::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// The only structure version this standard revision defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EidoVersion {
    #[serde(rename = "1.0")]
    V1_0,
}

/// The EIDO itself (section 2.4). Its `$id` is the Incident Tracking
/// Identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Eido {
    #[serde(flatten)]
    pub prologue: Prologue,
    pub eido_version: EidoVersion,
    /// The system that created this EIDO.
    pub issuing_element_identification: ElementId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_component: Option<Incident>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dispatch_component: Vec<Dispatch>,
    /// Every agency involved, starting with the one that created the EIDO.
    pub agency_component: OneOrMore<Agency>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_component: Vec<Agent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes_component: Vec<Note>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub location_component: Vec<Location>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emergency_resource_component: Vec<EmergencyResource>,
}

/// An organisation involved in the incident (section 2.6). Its `$id` is the
/// agency identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Agency {
    #[serde(flatten)]
    pub prologue: Prologue,
    pub agency_role_description_registry_text: OneOrMore<AgencyRole>,
    /// Labels from the `urn:emergency:service:responder` registry, without
    /// that prefix: `psap`, `fire`, `police.federal.fbi`. Not checked here,
    /// because that registry is published outside the EIDO standard.
    pub agency_type: OneOrMore<String>,
    /// True for the one agency that owns the incident.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_owning_agency_indicator: Option<bool>,
}

/// A person or automaton acting in the incident (section 2.5). Its `$id` is
/// the agent identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Agent {
    #[serde(flatten)]
    pub prologue: Prologue,
    /// Values of the "Agent Roles" registry of NENA-STA-010. Not checked
    /// here, for the same reason as `Agency::agency_type`.
    pub agent_role_registry_text: OneOrMore<String>,
    /// The agency this agent works for.
    pub agency_reference: Reference,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_workstation_position_identification: Option<String>,
}

/// General information about the incident (section 2.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Incident {
    #[serde(flatten)]
    pub prologue: Prologue,
    /// The sending agency's own type code and text, kept beside the common one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_type_internal_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_type_internal_text: Option<String>,
    pub incident_type_common_registry_text: IncidentTypeCommon,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incident_status_internal_text: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incident_status_common_registry_text: Vec<IncidentStatusCommon>,
    /// The sending agency's own incident number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_incident_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_reference: Vec<Reference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub location_reference: Vec<Reference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_priority_internal_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_common_priority_number: Option<CommonPriority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beat_or_dispatch_group_text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disposition_component: Vec<Disposition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes_reference: Vec<Reference>,
}

/// How an incident ended, for one agency (section 2.14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Disposition {
    #[serde(flatten)]
    pub prologue: Prologue,
    pub disposition_common_registry_code: DispositionCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition_primary_indicator: Option<bool>,
    /// The sending agency's own disposition text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition_description_text: Option<String>,
}

/// One agency's dispatch to the incident (section 2.13). Several agencies
/// dispatched means several of these.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Dispatch {
    #[serde(flatten)]
    pub prologue: Prologue,
    /// The agency that was dispatched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agency_reference: Option<Reference>,
    /// The agent who dispatched it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_reference: Option<Reference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emergency_resource_reference: Vec<Reference>,
}

/// A note on the incident (section 2.15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Note {
    #[serde(flatten)]
    pub prologue: Prologue,
    /// An HTML fragment. Build it with [`Note::html_from_text`] so that text
    /// from a CAD can never be read as markup by a receiver.
    pub notes_action_comments: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_reference: Option<Reference>,
}

impl Note {
    /// Plain text as an HTML fragment: one paragraph, everything escaped.
    pub fn html_from_text(text: &str) -> String {
        format!("<p>{}</p>", crate::pidf::escape(text))
    }
}

/// Where a location's content is: in the EIDO, or behind a URL.
/// Exactly one of the two, as section 2.18 requires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocationContent {
    /// A PIDF-LO document, as XML text.
    #[serde(rename = "locationByValue")]
    ByValue(String),
    #[serde(rename = "locationByReferenceUrl")]
    ByReference(String),
}

/// A location (section 2.18).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    #[serde(flatten)]
    pub prologue: Prologue,
    pub location_type_description_registry_text: LocationType,
    #[serde(flatten)]
    pub content: LocationContent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_description_text: Option<String>,
    /// Nearest cross streets, each as a PIDF-LO document.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cross_street_by_value: Vec<String>,
    /// Additional street(s) forming an intersection with the location, as PIDF-LO.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intersecting_street_by_value: Vec<String>,
}

/// A unit: an engine, a patrol car, a strike team (section 2.20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyResource {
    #[serde(flatten)]
    pub prologue: Prologue,
    pub emergency_resource_type_common_registry_text: ResourceTypeCommon,
    /// The sending agency's own unit type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_resource_type_internal_text: Option<String>,
    /// Required to be present, allowed to be empty.
    pub resource_attribute_registry_text: Vec<ResourceAttribute>,
    /// What the unit is called on the radio: `E41`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_resource_name: Option<String>,
    pub primary_unit_status_registry_text: PrimaryUnitStatus,
    pub secondary_unit_status_registry_text: OneOrMore<SecondaryUnitStatus>,
    /// The sending agency's own status code.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unit_status_internal: Vec<String>,
    /// Who staffs the unit. The standard reaches a unit's agency only through
    /// its agents, so at least one is required; docs/GAPS.md, G-08.
    pub agent_reference: OneOrMore<Reference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_location_reference: Option<Reference>,
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub eta: Option<OffsetDateTime>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn prologue(id: &str) -> Prologue {
        Prologue {
            id: id.to_owned(),
            last_update: datetime!(2026-03-14 02:41:07 -5),
            updated_by_agency: Reference::to("harlowcounty911.example"),
            updated_by_agent: None,
        }
    }

    #[test]
    fn a_location_is_by_value_or_by_reference_never_both() -> Result<(), Box<dyn std::error::Error>>
    {
        let location = Location {
            prologue: prologue("urn:emergency:uid:eidodatacomponent:x1:harlowcounty911.example"),
            location_type_description_registry_text: LocationType::new("CurrentIncident")?,
            content: LocationContent::ByReference("https://lis.example/abc".to_owned()),
            location_description_text: None,
            cross_street_by_value: Vec::new(),
            intersecting_street_by_value: Vec::new(),
        };
        let json = serde_json::to_value(&location)?;
        assert_eq!(json["locationByReferenceUrl"], "https://lis.example/abc");
        assert!(json.get("locationByValue").is_none());
        assert_eq!(json["lastUpdateTimeStamp"], "2026-03-14T02:41:07-05:00");
        assert_eq!(serde_json::from_value::<Location>(json)?, location);
        Ok(())
    }

    #[test]
    fn a_unit_without_a_secondary_status_does_not_parse() {
        let json = serde_json::json!({
            "$id": "urn:emergency:uid:eidodatacomponent:u1:riverbendfire.example",
            "lastUpdateTimeStamp": "2026-03-14T02:41:07-05:00",
            "updatedByAgencyReference": {"$ref": "harlowcounty911.example"},
            "emergencyResourceTypeCommonRegistryText": "StructureFireEngineType1",
            "resourceAttributeRegistryText": [],
            "primaryUnitStatusRegistryText": "NotAvailable",
            "secondaryUnitStatusRegistryText": [],
            "agentReference": [{"$ref": "e41@riverbendfire.example"}]
        });
        assert!(serde_json::from_value::<EmergencyResource>(json).is_err());
    }

    #[test]
    fn note_text_cannot_become_markup() {
        assert_eq!(
            Note::html_from_text("smoke <heavy> & flames"),
            "<p>smoke &lt;heavy&gt; &amp; flames</p>"
        );
    }
}
