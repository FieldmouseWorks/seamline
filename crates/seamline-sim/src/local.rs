//! An incident as a made-up CAD reports it: flat, in the agency's own codes,
//! with one "last updated" time. This stands in for whatever a real CAD's
//! export or interface provides; a real adapter replaces this module and
//! keeps the rest.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalIncident {
    /// The agency's own incident number: `F2026-004417`.
    pub incident_number: String,
    /// The agency's own nature code and its text: `STRF`, `STRUCTURE FIRE`.
    pub nature_code: String,
    pub nature_text: String,
    pub priority: String,
    pub status: String,
    #[serde(default)]
    pub dispatch_group: Option<String>,
    /// Civic address when known; may be absent for coordinate-only incidents.
    #[serde(default)]
    pub address: Option<LocalAddress>,
    /// Nearest cross streets, when the CAD carries them.
    #[serde(default)]
    pub cross_streets: Vec<LocalAddress>,
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
    /// IANA PIDF-LO method token for coordinates (`Manual`, `GPS`, ...).
    #[serde(default)]
    pub coordinates_method: Option<String>,
    /// When the incident location was last updated; defaults to `created_at`.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub location_updated_at: Option<OffsetDateTime>,
    /// CAD login of who last updated the location; defaults to `updated_by`.
    #[serde(default)]
    pub location_updated_by: Option<String>,
    #[serde(default)]
    pub units: Vec<LocalUnit>,
    #[serde(default)]
    pub notes: Vec<LocalNote>,
    /// The agency's own disposition codes, once the incident is closed.
    #[serde(default)]
    pub dispositions: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// The dispatcher who made the last change, by their CAD login.
    pub updated_by: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalAddress {
    /// House number; absent for intersections, parks or highway mileposts.
    #[serde(default)]
    pub number: Option<String>,
    #[serde(default)]
    pub prefix_direction: Option<String>,
    pub street: String,
    #[serde(default)]
    pub street_type: Option<String>,
    #[serde(default)]
    pub post_direction: Option<String>,
    pub city: String,
    #[serde(default)]
    pub county: Option<String>,
    pub state: String,
    #[serde(default)]
    pub postal_code: Option<String>,
    #[serde(default)]
    pub building: Option<String>,
    #[serde(default)]
    pub floor: Option<String>,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub location_detail: Option<String>,
    #[serde(default)]
    pub place_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalUnit {
    /// The unit's radio name: `E41`.
    pub id: String,
    /// The agency's own unit type code: `ENG`.
    pub kind: String,
    /// The agency's own unit status code: `ENR`.
    pub status: String,
    /// The CAD's code for the agency the unit belongs to: `RFD`.
    pub agency: String,
    /// When the unit was assigned to this incident.
    #[serde(with = "time::serde::rfc3339")]
    pub dispatched_at: OffsetDateTime,
    /// When the unit took its current status.
    #[serde(with = "time::serde::rfc3339")]
    pub status_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalNote {
    /// The note's position in the incident's narrative, starting at 1.
    pub sequence: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// The CAD login of whoever entered it.
    pub by: String,
    pub text: String,
}
