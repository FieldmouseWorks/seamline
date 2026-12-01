//! The EIDO code lists ("registries") and types whose values are checked
//! against them.
//!
//! The standard pairs most local codes with a common one: an agency keeps its
//! own nature codes, unit statuses and priorities, and maps each to a value
//! every other agency understands. These types are the common side.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

pub use crate::registry_data::*;

/// A value that is not in the registry it was offered to.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{value:?} is not a value of the {registry} registry")]
pub struct RegistryError {
    pub registry: &'static str,
    pub value: String,
}

/// Whether `value` is in `list`. Every list in this module is sorted.
pub fn contains(list: &[&str], value: &str) -> bool {
    list.binary_search(&value).is_ok()
}

macro_rules! registry_code {
    ($(#[$doc:meta])* $name:ident, $list:expr, $label:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Accepts `value` only if the registry lists it.
            pub fn new(value: impl Into<String>) -> Result<Self, RegistryError> {
                let value = value.into();
                if contains($list, &value) {
                    Ok(Self(value))
                } else {
                    Err(RegistryError { registry: $label, value })
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = String::deserialize(deserializer)?;
                Self::new(value).map_err(serde::de::Error::custom)
            }
        }
    };
}

registry_code!(
    /// Common incident type (section 3.2), based on APCO ANS 2.103.2-2019.
    IncidentTypeCommon,
    INCIDENT_TYPE_COMMON,
    "EIDO-IncidentType-Common"
);
registry_code!(
    /// Common incident status (section 3.3).
    IncidentStatusCommon,
    INCIDENT_STATUS_COMMON,
    "EIDO-IncidentStatus-Common"
);
registry_code!(
    /// Common disposition code (section 3.5), from APCO ANS 1.111.2-2018.
    /// Codes 46 to 100 are reserved there and are not accepted.
    DispositionCode,
    DISPOSITION_CODE,
    "EIDO-CommonDispositionCode"
);
registry_code!(
    /// The role an agency plays in an incident (section 3.1).
    AgencyRole,
    AGENCY_ROLE,
    "EIDO-AgencyRole"
);
registry_code!(
    /// What a location describes (section 3.8).
    LocationType,
    LOCATION_TYPE,
    "EIDO-LocationType"
);
registry_code!(
    /// Whether a unit can be assigned (section 3.9): three values.
    PrimaryUnitStatus,
    PRIMARY_UNIT_STATUS,
    "EIDO-PrimaryUnitStatus-Common"
);
registry_code!(
    /// What a unit is doing (section 3.10); qualifies the primary status.
    SecondaryUnitStatus,
    SECONDARY_UNIT_STATUS,
    "EIDO-SecondaryUnitStatus-Common"
);
registry_code!(
    /// Common unit type (section 3.11).
    ResourceTypeCommon,
    RESOURCE_TYPE_COMMON,
    "EIDO-EmergencyResourceType-Common"
);
registry_code!(
    /// A skill or piece of equipment a unit has (section 3.12).
    ResourceAttribute,
    RESOURCE_ATTRIBUTE,
    "EIDO-ResourceAttribute"
);

/// Common incident priority: 0 is lowest, 10 is highest (section 2.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct CommonPriority(u8);

/// A common priority outside 0 to 10.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("common priority must be 0 to 10, found {0}")]
pub struct PriorityError(pub i64);

impl CommonPriority {
    pub fn new(value: i64) -> Result<Self, PriorityError> {
        u8::try_from(value)
            .ok()
            .filter(|v| *v <= 10)
            .map(Self)
            .ok_or(PriorityError(value))
    }

    pub fn get(self) -> u8 {
        self.0
    }
}

impl<'de> Deserialize<'de> for CommonPriority {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = i64::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Metadata for one published Chapter 3 code list, used by CLI lookup tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryInfo {
    pub slug: &'static str,
    pub name: &'static str,
    pub section: &'static str,
    pub values: &'static [&'static str],
}

/// Every Chapter 3 EIDO registry embedded in this crate.
pub const REGISTRIES: &[RegistryInfo] = &[
    RegistryInfo {
        slug: "agency-role",
        name: "EIDO-AgencyRole",
        section: "3.1",
        values: AGENCY_ROLE,
    },
    RegistryInfo {
        slug: "incident-type",
        name: "EIDO-IncidentType-Common",
        section: "3.2",
        values: INCIDENT_TYPE_COMMON,
    },
    RegistryInfo {
        slug: "incident-status",
        name: "EIDO-IncidentStatus-Common",
        section: "3.3",
        values: INCIDENT_STATUS_COMMON,
    },
    RegistryInfo {
        slug: "report-number-type",
        name: "EIDO-ReportNumberType",
        section: "3.4",
        values: REPORT_NUMBER_TYPE,
    },
    RegistryInfo {
        slug: "disposition",
        name: "EIDO-CommonDispositionCode",
        section: "3.5",
        values: DISPOSITION_CODE,
    },
    RegistryInfo {
        slug: "person-role",
        name: "EIDO-PersonRole",
        section: "3.6",
        values: PERSON_ROLE,
    },
    RegistryInfo {
        slug: "vehicle-relationship",
        name: "EIDO-VehicleRelationshipType",
        section: "3.7",
        values: VEHICLE_RELATIONSHIP_TYPE,
    },
    RegistryInfo {
        slug: "location-type",
        name: "EIDO-LocationType",
        section: "3.8",
        values: LOCATION_TYPE,
    },
    RegistryInfo {
        slug: "primary-unit-status",
        name: "EIDO-PrimaryUnitStatus-Common",
        section: "3.9",
        values: PRIMARY_UNIT_STATUS,
    },
    RegistryInfo {
        slug: "secondary-unit-status",
        name: "EIDO-SecondaryUnitStatus-Common",
        section: "3.10",
        values: SECONDARY_UNIT_STATUS,
    },
    RegistryInfo {
        slug: "unit-type",
        name: "EIDO-EmergencyResourceType-Common",
        section: "3.11",
        values: RESOURCE_TYPE_COMMON,
    },
    RegistryInfo {
        slug: "resource-attribute",
        name: "EIDO-ResourceAttribute",
        section: "3.12",
        values: RESOURCE_ATTRIBUTE,
    },
];

/// Looks up a registry by CLI slug or official NENA name (case-insensitive).
pub fn find_registry(query: &str) -> Option<&'static RegistryInfo> {
    REGISTRIES
        .iter()
        .find(|r| r.slug.eq_ignore_ascii_case(query) || r.name.eq_ignore_ascii_case(query))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[(&str, &[&str])] = &[
        ("AGENCY_ROLE", AGENCY_ROLE),
        ("INCIDENT_TYPE_COMMON", INCIDENT_TYPE_COMMON),
        ("INCIDENT_STATUS_COMMON", INCIDENT_STATUS_COMMON),
        ("REPORT_NUMBER_TYPE", REPORT_NUMBER_TYPE),
        ("DISPOSITION_CODE", DISPOSITION_CODE),
        ("PERSON_ROLE", PERSON_ROLE),
        ("VEHICLE_RELATIONSHIP_TYPE", VEHICLE_RELATIONSHIP_TYPE),
        ("LOCATION_TYPE", LOCATION_TYPE),
        ("PRIMARY_UNIT_STATUS", PRIMARY_UNIT_STATUS),
        ("SECONDARY_UNIT_STATUS", SECONDARY_UNIT_STATUS),
        ("RESOURCE_TYPE_COMMON", RESOURCE_TYPE_COMMON),
        ("RESOURCE_ATTRIBUTE", RESOURCE_ATTRIBUTE),
    ];

    #[test]
    fn every_list_is_sorted_and_free_of_duplicates() {
        for (name, list) in ALL {
            assert!(
                list.windows(2).all(|pair| pair[0] < pair[1]),
                "{name} is not strictly sorted"
            );
        }
    }

    #[test]
    fn list_sizes_match_the_standard() {
        let sizes: Vec<(&str, usize)> =
            ALL.iter().map(|(name, list)| (*name, list.len())).collect();
        assert_eq!(
            sizes,
            vec![
                ("AGENCY_ROLE", 6),
                ("INCIDENT_TYPE_COMMON", 245),
                ("INCIDENT_STATUS_COMMON", 10),
                ("REPORT_NUMBER_TYPE", 3),
                ("DISPOSITION_CODE", 45),
                ("PERSON_ROLE", 12),
                ("VEHICLE_RELATIONSHIP_TYPE", 6),
                ("LOCATION_TYPE", 9),
                ("PRIMARY_UNIT_STATUS", 3),
                ("SECONDARY_UNIT_STATUS", 41),
                ("RESOURCE_TYPE_COMMON", 102),
                ("RESOURCE_ATTRIBUTE", 535),
            ]
        );
    }

    #[test]
    fn codes_are_checked_on_construction_and_on_parse() {
        assert!(IncidentTypeCommon::new("FSTRU").is_ok());
        assert!(IncidentTypeCommon::new("STRUCTURE FIRE").is_err());
        assert!(serde_json::from_str::<SecondaryUnitStatus>("\"EnRoute\"").is_ok());
        // The unit registry spells it "EnRoute"; the incident registry "ResourcesEnroute".
        assert!(serde_json::from_str::<SecondaryUnitStatus>("\"Enroute\"").is_err());
        assert!(DispositionCode::new("23").is_ok());
        assert!(
            DispositionCode::new("46").is_err(),
            "46 to 100 are reserved"
        );
    }

    #[test]
    fn priority_is_zero_to_ten() {
        assert_eq!(CommonPriority::new(10).map(CommonPriority::get), Ok(10));
        assert!(CommonPriority::new(11).is_err());
        assert!(CommonPriority::new(-1).is_err());
        assert!(serde_json::from_str::<CommonPriority>("11").is_err());
    }
}
