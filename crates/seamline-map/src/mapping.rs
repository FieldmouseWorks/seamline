//! The versioned mapping file (`mapping_version = 1`): one agency's local
//! codes, each paired with the common value it means. The standard asks every
//! agency to keep such a mapping and leaves its form open; here it is a plain
//! TOML file a person can read and edit.
//!
//! Loading checks the schema version and every common value against its
//! registry, so a typing mistake in the file is reported when the file is
//! read, naming the registry, and never reaches an EIDO.

use std::collections::BTreeMap;

use seamline_eido::ids::{AgencyId, CountryCode, ElementId};
use seamline_eido::model::OneOrMore;
use seamline_eido::registry::{
    CommonPriority, DispositionCode, IncidentStatusCommon, IncidentTypeCommon, PrimaryUnitStatus,
    ResourceTypeCommon, SecondaryUnitStatus,
};
use serde::{Deserialize, Deserializer};

/// Schema version of the TOML mapping file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingVersion {
    V1,
}

impl<'de> Deserialize<'de> for MappingVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let version = u32::deserialize(deserializer)?;
        match version {
            1 => Ok(Self::V1),
            other => Err(serde::de::Error::custom(format!(
                "unsupported mapping_version {other}; expected 1"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub mapping_version: MappingVersion,
    pub source: Source,
    pub agent_roles: AgentRoles,
    /// The CAD's agency codes, each with that agency's identity.
    pub agencies: BTreeMap<String, MappedAgency>,
    pub incident_type: BTreeMap<String, IncidentTypeCommon>,
    /// A local status can mean several common ones at once.
    pub incident_status: BTreeMap<String, Vec<IncidentStatusCommon>>,
    pub priority: BTreeMap<String, CommonPriority>,
    pub unit_type: BTreeMap<String, ResourceTypeCommon>,
    pub unit_status: BTreeMap<String, UnitStatus>,
    pub disposition: BTreeMap<String, DispositionCode>,
}

/// The agency whose CAD the incidents come from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub name: String,
    pub agency_id: AgencyId,
    /// The CAD itself, as a system.
    pub element_id: ElementId,
    pub agency_type: OneOrMore<String>,
    /// Two-letter uppercase ISO 3166-1 alpha-2 country code for addresses,
    /// which the CAD does not carry.
    pub country: CountryCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappedAgency {
    /// Human-readable agency name, used for CLI output and future boards.
    pub name: String,
    pub agency_id: AgencyId,
    pub agency_type: OneOrMore<String>,
}

/// Role names for the agents the adapter creates. They belong to the "Agent
/// Roles" registry of NENA-STA-010, which this project cannot check against;
/// docs/GAPS.md, G-07.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRoles {
    pub dispatcher: String,
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitStatus {
    pub primary: PrimaryUnitStatus,
    pub secondary: OneOrMore<SecondaryUnitStatus>,
}

#[derive(Debug, thiserror::Error)]
#[error("mapping file: {0}")]
pub struct MappingError(String);

impl Mapping {
    pub fn from_toml(text: &str) -> Result<Self, MappingError> {
        toml::from_str(text).map_err(|error| MappingError(error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HARLOW: &str = include_str!("../../../fixtures/mappings/harlow-county-911.toml");
    const PINECREST: &str = include_str!("../../../fixtures/mappings/pinecrest-metro-911.toml");

    #[test]
    fn both_example_mappings_load() -> Result<(), MappingError> {
        let harlow = Mapping::from_toml(HARLOW)?;
        assert_eq!(harlow.mapping_version, MappingVersion::V1);
        assert_eq!(harlow.source.agency_id.as_str(), "harlowcounty911.example");
        assert_eq!(harlow.incident_type["STRF"].as_str(), "FSTRU");
        assert_eq!(
            harlow.unit_status["ENR"].secondary.as_slice()[0].as_str(),
            "EnRoute"
        );

        let pinecrest = Mapping::from_toml(PINECREST)?;
        assert_eq!(pinecrest.mapping_version, MappingVersion::V1);
        assert_eq!(
            pinecrest.incident_type["10-50I"].as_str(),
            harlow.incident_type["MVAI"].as_str()
        );
        Ok(())
    }

    #[test]
    fn a_common_value_outside_its_registry_is_refused_by_name() {
        let bad = HARLOW.replace("STRF = \"FSTRU\"", "STRF = \"STRUCTURE\"");
        let error = Mapping::from_toml(&bad)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(error.contains("EIDO-IncidentType-Common"), "{error}");
    }

    #[test]
    fn an_unknown_section_is_refused() {
        let bad = format!("{HARLOW}\n[incident_typ]\nX = \"FSTRU\"\n");
        assert!(Mapping::from_toml(&bad).is_err());
    }

    #[test]
    fn an_invalid_country_code_is_refused() {
        let bad = HARLOW.replace("country = \"US\"", "country = \"USA\"");
        assert!(Mapping::from_toml(&bad).is_err());
    }

    #[test]
    fn an_unsupported_mapping_version_is_refused() {
        let bad = HARLOW.replace("mapping_version = 1", "mapping_version = 2");
        let error = Mapping::from_toml(&bad)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(error.contains("unsupported mapping_version 2"), "{error}");
    }
}
