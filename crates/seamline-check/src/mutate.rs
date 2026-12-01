//! The checker's own test: take an EIDO that passes, break it one way at a
//! time, and see that every break is reported.

use serde::Serialize;
use serde_json::{Value, json};

use crate::{Schema, Status, check};

/// One deliberate defect.
pub struct Mutation {
    pub name: &'static str,
    /// What is expected to report it: `schema`, or a rule identifier.
    pub expected: &'static str,
    apply: fn(&mut Value) -> Option<()>,
}

/// What happened when one defect was planted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub name: &'static str,
    pub expected: &'static str,
    /// False when the EIDO has nothing this mutation could break.
    pub applied: bool,
    /// `schema` and/or rule identifiers that reported the defect.
    pub reported_by: Vec<String>,
}

impl Outcome {
    pub fn detected(&self) -> bool {
        !self.reported_by.is_empty()
    }

    /// Detected by the mechanism that was expected to detect it.
    pub fn as_expected(&self) -> bool {
        self.reported_by.iter().any(|by| by == self.expected)
    }
}

fn first<'a>(eido: &'a mut Value, list: &str) -> Option<&'a mut Value> {
    eido.get_mut(list)?.as_array_mut()?.first_mut()
}

fn incident(eido: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
    eido.get_mut("incidentComponent")?.as_object_mut()
}

fn unit(eido: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
    first(eido, "emergencyResourceComponent")?.as_object_mut()
}

fn first_agency_id(eido: &Value) -> Option<String> {
    eido.get("agencyComponent")?
        .as_array()?
        .first()?
        .get("$id")?
        .as_str()
        .map(str::to_owned)
}

fn timestamp_of(eido: &Value) -> Option<String> {
    eido.get("lastUpdateTimeStamp")?.as_str().map(str::to_owned)
}

/// Every defect this module knows how to plant.
pub const MUTATIONS: &[Mutation] = &[
    Mutation {
        name: "remove the required issuingElementIdentification",
        expected: "schema",
        apply: |eido| {
            eido.as_object_mut()?
                .remove("issuingElementIdentification")
                .map(|_| ())
        },
    },
    Mutation {
        name: "set eidoVersion to 2.0",
        expected: "schema",
        apply: |eido| {
            eido.as_object_mut()?
                .insert("eidoVersion".into(), json!("2.0"))
                .map(|_| ())
        },
    },
    Mutation {
        name: "remove an agency's required agencyType",
        expected: "schema",
        apply: |eido| {
            first(eido, "agencyComponent")?
                .as_object_mut()?
                .remove("agencyType")
                .map(|_| ())
        },
    },
    Mutation {
        name: "remove the incident's required common type",
        expected: "schema",
        apply: |eido| {
            incident(eido)?
                .remove("incidentTypeCommonRegistryText")
                .map(|_| ())
        },
    },
    Mutation {
        name: "give the EIDO a malformed timestamp",
        expected: "R4",
        apply: |eido| {
            eido.as_object_mut()?
                .insert("lastUpdateTimeStamp".into(), json!("03/14/2026 02:41"))
                .map(|_| ())
        },
    },
    Mutation {
        name: "give an agency a role outside the registry",
        expected: "R5",
        apply: |eido| {
            first(eido, "agencyComponent")?
                .as_object_mut()?
                .insert(
                    "agencyRoleDescriptionRegistryText".into(),
                    json!(["Transferring"]),
                )
                .map(|_| ())
        },
    },
    Mutation {
        name: "point a reference at nothing",
        expected: "R2",
        apply: |eido| {
            eido.as_object_mut()?.insert(
                "updatedByAgentReference".into(),
                json!({"$ref": "nobody@nowhere.example"}),
            );
            Some(())
        },
    },
    Mutation {
        name: "use one $id for two components",
        expected: "R1",
        apply: |eido| {
            let agencies = eido.get_mut("agencyComponent")?.as_array_mut()?;
            // Duplicate a non-owning agency when possible so only R1 fires.
            let copy = agencies
                .iter()
                .rev()
                .find(|a| a.get("incidentOwningAgencyIndicator") != Some(&json!(true)))
                .or_else(|| agencies.first())?
                .clone();
            agencies.push(copy);
            Some(())
        },
    },
    Mutation {
        name: "mark two agencies as owning the incident",
        expected: "R10",
        apply: |eido| {
            let agencies = eido.get_mut("agencyComponent")?.as_array_mut()?;
            if agencies.len() < 2 {
                return None;
            }
            for agency in agencies.iter_mut().take(2) {
                agency
                    .as_object_mut()?
                    .insert("incidentOwningAgencyIndicator".into(), json!(true));
            }
            Some(())
        },
    },
    Mutation {
        name: "give a location both a value and a URL",
        expected: "R8",
        apply: |eido| {
            first(eido, "locationComponent")?.as_object_mut()?.insert(
                "locationByReferenceUrl".into(),
                json!("https://lis.example/abc"),
            );
            Some(())
        },
    },
    Mutation {
        name: "break the XML of a location",
        expected: "R3",
        apply: |eido| {
            let location = first(eido, "locationComponent")?.as_object_mut()?;
            let xml = location
                .get("locationByValue")?
                .as_str()?
                .replace("</presence>", "");
            location.insert("locationByValue".into(), json!(xml));
            Some(())
        },
    },
    Mutation {
        name: "empty a location of its address and coordinates",
        expected: "S12",
        apply: |eido| {
            let location = first(eido, "locationComponent")?.as_object_mut()?;
            location.get("locationByValue")?;
            let empty =
                r#"<presence xmlns="urn:ietf:params:xml:ns:pidf" entity="pres:x@y.example"/>"#;
            location.insert("locationByValue".into(), json!(empty));
            Some(())
        },
    },
    Mutation {
        name: "give a location a type outside the registry",
        expected: "R6",
        apply: |eido| {
            first(eido, "locationComponent")?
                .as_object_mut()?
                .insert(
                    "locationTypeDescriptionRegistryText".into(),
                    json!("Incident"),
                )
                .map(|_| ())
        },
    },
    Mutation {
        name: "give the incident a type outside the registry",
        expected: "R11",
        apply: |eido| {
            incident(eido)?
                .insert(
                    "incidentTypeCommonRegistryText".into(),
                    json!("STRUCTURE FIRE"),
                )
                .map(|_| ())
        },
    },
    Mutation {
        name: "give the incident a status outside the registry",
        expected: "R7",
        apply: |eido| {
            // The unit registry's spelling, which the incident registry does not share.
            incident(eido)?.insert(
                "incidentStatusCommonRegistryText".into(),
                json!(["ResourcesEnRoute"]),
            );
            Some(())
        },
    },
    Mutation {
        name: "set the common priority to 11",
        expected: "S7",
        apply: |eido| {
            incident(eido)?
                .insert("incidentCommonPriorityNumber".into(), json!(11))
                .map(|_| ())
        },
    },
    Mutation {
        name: "misspell a member name",
        expected: "S8",
        apply: |eido| {
            let incident = incident(eido)?;
            let value = incident.remove("incidentPriorityInternalText")?;
            incident.insert("incidentPriortyInternalText".into(), value);
            Some(())
        },
    },
    Mutation {
        name: "use a reserved disposition code",
        expected: "S6",
        apply: |eido| {
            incident(eido)?
                .get_mut("dispositionComponent")?
                .as_array_mut()?
                .first_mut()?
                .as_object_mut()?
                .insert("dispositionCommonRegistryCode".into(), json!("46"))
                .map(|_| ())
        },
    },
    Mutation {
        name: "give a unit a primary status outside the registry",
        expected: "S1",
        apply: |eido| {
            unit(eido)?
                .insert("primaryUnitStatusRegistryText".into(), json!("Busy"))
                .map(|_| ())
        },
    },
    Mutation {
        name: "give a unit a secondary status outside the registry",
        expected: "S2",
        apply: |eido| {
            unit(eido)?
                .insert("secondaryUnitStatusRegistryText".into(), json!(["Enroute"]))
                .map(|_| ())
        },
    },
    Mutation {
        name: "give a unit a type outside the registry",
        expected: "S3",
        apply: |eido| {
            unit(eido)?
                .insert(
                    "emergencyResourceTypeCommonRegistryText".into(),
                    json!("Engine"),
                )
                .map(|_| ())
        },
    },
    Mutation {
        name: "give a unit an attribute outside the registry",
        expected: "S4",
        apply: |eido| {
            unit(eido)?
                .insert("resourceAttributeRegistryText".into(), json!(["Hose"]))
                .map(|_| ())
        },
    },
    Mutation {
        name: "leave a unit with no secondary status",
        expected: "S5",
        apply: |eido| {
            unit(eido)?
                .insert("secondaryUnitStatusRegistryText".into(), json!([]))
                .map(|_| ())
        },
    },
    Mutation {
        name: "leave a unit with no agent",
        expected: "S5",
        apply: |eido| {
            unit(eido)?
                .insert("agentReference".into(), json!([]))
                .map(|_| ())
        },
    },
    Mutation {
        name: "point a unit's agent reference at a location",
        expected: "S11",
        apply: |eido| {
            let location = first(eido, "locationComponent")?.get("$id")?.clone();
            unit(eido)?
                .insert("agentReference".into(), json!([{ "$ref": location }]))
                .map(|_| ())
        },
    },
    Mutation {
        name: "replace the incident identifier with a bare number",
        expected: "S10",
        apply: |eido| {
            eido.as_object_mut()?
                .insert("$id".into(), json!("2026-004417"))
                .map(|_| ())
        },
    },
    Mutation {
        name: "give additional data both a value and a URL",
        expected: "R9",
        apply: |eido| {
            let agency = first_agency_id(eido)?;
            let ts = timestamp_of(eido)?;
            let item = json!({
                "$id": format!("urn:emergency:uid:eidodatacomponent:mutadd1:{agency}"),
                "lastUpdateTimeStamp": ts,
                "updatedByAgencyReference": { "$ref": agency },
                "additionalDataByValue": "<?xml version=\"1.0\" encoding=\"UTF-8\"?><note>extra</note>",
                "additionalDataByReferenceUrl": "https://data.example/extra"
            });
            eido.as_object_mut()?
                .entry("additionalDataComponent")
                .or_insert_with(|| json!([]))
                .as_array_mut()?
                .push(item);
            Some(())
        },
    },
    Mutation {
        name: "inflate the EIDO past the 10 MiB limit",
        expected: "R12",
        apply: |eido| {
            let agency = first_agency_id(eido)?;
            let ts = timestamp_of(eido)?;
            let huge = format!("<p>{}</p>", "a".repeat(10 * 1024 * 1024 + 1024));
            let item = json!({
                "$id": format!("urn:emergency:uid:eidodatacomponent:mutbig1:{agency}"),
                "lastUpdateTimeStamp": ts,
                "updatedByAgencyReference": { "$ref": agency },
                "notesActionComments": huge
            });
            eido.as_object_mut()?
                .entry("notesComponent")
                .or_insert_with(|| json!([]))
                .as_array_mut()?
                .push(item);
            Some(())
        },
    },
    Mutation {
        name: "leave the EIDO with no agencies",
        expected: "S5",
        apply: |eido| {
            eido.as_object_mut()?
                .insert("agencyComponent".into(), json!([]))
                .map(|_| ())
        },
    },
    Mutation {
        name: "identify the incident component with a bare UUID",
        expected: "S9",
        apply: |eido| {
            incident(eido)?
                .insert("$id".into(), json!("123e4567-dead-12d3-a456-426614174000"))
                .map(|_| ())
        },
    },
    Mutation {
        name: "point a unit's agent reference at the incident",
        expected: "S11",
        apply: |eido| {
            let incident_id = eido.get("incidentComponent")?.get("$id")?.clone();
            unit(eido)?
                .insert("agentReference".into(), json!([{ "$ref": incident_id }]))
                .map(|_| ())
        },
    },
    Mutation {
        name: "give a person a role outside EIDO-PersonRole",
        expected: "S13",
        apply: |eido| {
            let agency = first_agency_id(eido)?;
            let ts = timestamp_of(eido)?;
            let item = json!({
                "$id": format!("urn:emergency:uid:eidodatacomponent:mutper1:{agency}"),
                "lastUpdateTimeStamp": ts,
                "updatedByAgencyReference": { "$ref": agency },
                "personIncidentRoleRegistryText": ["Bystander"]
            });
            eido.as_object_mut()?
                .entry("personComponent")
                .or_insert_with(|| json!([]))
                .as_array_mut()?
                .push(item);
            Some(())
        },
    },
    Mutation {
        name: "give a vehicle a relationship outside the registry",
        expected: "S14",
        apply: |eido| {
            let agency = first_agency_id(eido)?;
            let ts = timestamp_of(eido)?;
            let item = json!({
                "$id": format!("urn:emergency:uid:eidodatacomponent:mutveh1:{agency}"),
                "lastUpdateTimeStamp": ts,
                "updatedByAgencyReference": { "$ref": agency },
                "vehicleRelationshipType": ["GetawayCar"],
                "vehicleRelationshipTimeStamp": ts
            });
            eido.as_object_mut()?
                .entry("vehicleComponent")
                .or_insert_with(|| json!([]))
                .as_array_mut()?
                .push(item);
            Some(())
        },
    },
    Mutation {
        name: "give the incident a report number type outside the registry",
        expected: "S15",
        apply: |eido| {
            incident(eido)?.insert("reportNumberType".into(), json!("Draft"));
            Some(())
        },
    },
    Mutation {
        name: "give issuingElementIdentification a non-domain value",
        expected: "S16",
        apply: |eido| {
            eido.as_object_mut()?
                .insert("issuingElementIdentification".into(), json!("not a domain"))
                .map(|_| ())
        },
    },
];

/// Plants each defect in a copy of `eido` and records what reported it.
pub fn run(eido: &Value, schema: Option<&Schema>) -> Vec<Outcome> {
    MUTATIONS
        .iter()
        .map(|mutation| {
            let mut broken = eido.clone();
            let applied = (mutation.apply)(&mut broken).is_some();
            let mut reported_by = Vec::new();
            if applied {
                let report = check(&broken, schema);
                if report
                    .schema_errors
                    .as_ref()
                    .is_some_and(|errors| !errors.is_empty())
                {
                    reported_by.push("schema".to_owned());
                }
                reported_by.extend(
                    report
                        .rules
                        .iter()
                        .filter(|rule| matches!(rule.status, Status::Fail | Status::Warn))
                        .map(|rule| rule.id.to_owned()),
                );
            }
            Outcome {
                name: mutation.name,
                expected: mutation.expected,
                applied,
                reported_by,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules;

    #[test]
    fn every_rule_has_a_planted_defect() {
        for rule in rules::ALL {
            assert!(
                MUTATIONS.iter().any(|m| m.expected == rule.id),
                "rule {} ({}) has no planted defect in mutate::MUTATIONS",
                rule.id,
                rule.title
            );
        }
    }
}
