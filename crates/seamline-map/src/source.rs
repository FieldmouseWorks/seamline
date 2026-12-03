//! Source-agnostic incident snapshot in a sending agency's own local codes.
//!
//! Any CAD integration (a real external CAD adapter or the synthetic
//! simulator) converts its native export/webhook/API payload into these
//! structs, and [`crate::adapter::to_eido`] applies the agency's mapping file.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceIncident {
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
    pub address: Option<SourceAddress>,
    /// Free-text location description (e.g. freeway deck/milepost/ramp note).
    /// Falls back to `address.place_name` when omitted.
    #[serde(default)]
    pub location_description: Option<String>,
    /// Nearest cross streets, when the CAD carries them.
    #[serde(default)]
    pub cross_streets: Vec<SourceAddress>,
    /// Additional street(s) forming an intersection with `address`.
    #[serde(default)]
    pub intersecting_streets: Vec<SourceAddress>,
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
    /// Optional WGS 84 altitude in meters (emits 3D `EPSG::4979` when set).
    #[serde(default)]
    pub altitude_meters: Option<f64>,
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
    pub units: Vec<SourceUnit>,
    #[serde(default)]
    pub notes: Vec<SourceNote>,
    /// The agency's own disposition codes, once the incident is closed.
    #[serde(default)]
    pub dispositions: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// The operator who made the last change, by their CAD login.
    pub updated_by: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceAddress {
    /// House number; absent for intersections, parks or highway mileposts.
    #[serde(default)]
    pub number: Option<String>,
    /// House number suffix (`1/2`, `B`), mapped to `<ca:HNS>`.
    #[serde(default)]
    pub house_number_suffix: Option<String>,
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
    pub landmark: Option<String>,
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
pub struct SourceUnit {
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
pub struct SourceNote {
    /// The note's position in the incident's narrative, starting at 1.
    pub sequence: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// The CAD login of whoever entered it.
    pub by: String,
    pub text: String,
}
