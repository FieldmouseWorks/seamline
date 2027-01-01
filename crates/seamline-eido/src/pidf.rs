//! Writing a location as PIDF-LO, the XML format NG9-1-1 uses for locations
//! and the one EIDO carries inside `locationByValue`.
//!
//! PIDF-LO was designed to say where a person or device is. An incident is
//! neither, so two things here are choices rather than rules; docs/GAPS.md,
//! G-09, G-10, and G-47:
//!
//! - the mandatory `entity` attribute names the incident, as
//!   `pres:<incident>@<agency>`;
//! - an address and its coordinates describe the same place two ways, so each
//!   goes in its own `<tuple>` (RFC 5491, rules 2 and 3).

use std::fmt::Write as _;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A civic address, in the element names of RFC 5139 (and NENA's CLDXF).
///
/// Per RFC 5139 §3.6, `country` is optional (e.g. a countryless `<ca:NAM>` or
/// `<ca:LOC>` address), but when present it MUST be a two-letter uppercase
/// ISO 3166-1 alpha-2 code (`"US"`), and a supplied `CivicAddress` MUST carry
/// at least one meaningful non-whitespace civic element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CivicAddress {
    /// Optional two-letter uppercase ISO 3166-1 alpha-2 country code: `US`.
    pub country: Option<String>,
    /// State or province: `KS`.
    pub a1: Option<String>,
    /// County.
    pub a2: Option<String>,
    /// City or town.
    pub a3: Option<String>,
    /// Leading street direction (CLDXF spells out: `North`).
    pub prd: Option<String>,
    /// Street name, without type or direction: `Granary`.
    pub rd: Option<String>,
    /// Street type: `Street`.
    pub sts: Option<String>,
    /// Trailing street direction (CLDXF spells out: `South`).
    pub pod: Option<String>,
    /// House number: `418`.
    pub hno: Option<String>,
    /// House number suffix: `1/2`, `B`.
    pub hns: Option<String>,
    /// Landmark or vanity address: `Riverbend Overpass`.
    pub lmk: Option<String>,
    /// Additional location detail: `SB lanes, upper deck, MP 152`.
    pub loc: Option<String>,
    /// Floor: `2`.
    pub flr: Option<String>,
    /// Name of the place: `Riverbend Feed & Grain`.
    pub nam: Option<String>,
    /// Postal code: `67401`.
    pub pc: Option<String>,
    /// Building: `Building B`.
    pub bld: Option<String>,
    /// Unit, apartment or suite: `Suite 200`.
    pub unit: Option<String>,
}

impl CivicAddress {
    /// Returns true if at least one civic element contains non-whitespace text.
    pub fn has_meaningful_content(&self) -> bool {
        let fields = [
            self.country.as_deref(),
            self.a1.as_deref(),
            self.a2.as_deref(),
            self.a3.as_deref(),
            self.prd.as_deref(),
            self.rd.as_deref(),
            self.sts.as_deref(),
            self.pod.as_deref(),
            self.hno.as_deref(),
            self.hns.as_deref(),
            self.lmk.as_deref(),
            self.loc.as_deref(),
            self.flr.as_deref(),
            self.nam.as_deref(),
            self.pc.as_deref(),
            self.bld.as_deref(),
            self.unit.as_deref(),
        ];
        fields
            .into_iter()
            .any(|opt| opt.is_some_and(|v| !v.trim().is_empty()))
    }
}

/// A point on the map, in WGS 84 degrees (2D `EPSG::4326`, or 3D `EPSG::4979`
/// when WGS 84 ellipsoidal `altitude_meters` is provided per RFC 5491 §5.2.1).
///
/// Never populate `altitude_meters` from non-ellipsoidal vertical references
/// (AGL or MSL); `EPSG::4979` is strictly ellipsoidal height.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeoPoint {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude_meters: Option<f64>,
}

impl GeoPoint {
    pub fn new_2d(latitude: f64, longitude: f64) -> Self {
        Self {
            latitude,
            longitude,
            altitude_meters: None,
        }
    }

    pub fn new_3d(latitude: f64, longitude: f64, altitude_meters: f64) -> Self {
        Self {
            latitude,
            longitude,
            altitude_meters: Some(altitude_meters),
        }
    }
}

/// Validated RFC 4119 `<gp:usage-rules>` policy embedded in PIDF-LO tuples.
///
/// Per RFC 4119 §2.2.2, an empty `<gp:usage-rules/>` preserves restrictive
/// defaults (`retransmission-allowed = false`, 24-hour retention). Setting
/// explicit values writes `<gp:retransmission-allowed>` and/or
/// `<gp:retention-expiry>` in schema order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageRules {
    pub retransmission_allowed: Option<bool>,
    pub retention_expires: Option<OffsetDateTime>,
}

/// Optional method tokens and RFC 4119 usage rules for [`location_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PidfOptions<'a> {
    /// Optional IANA PIDF-LO method token for the civic tuple (`None` omits `<gp:method>`).
    pub civic_method: Option<&'a str>,
    /// Optional IANA PIDF-LO method token for the point tuple (`None` omits `<gp:method>`).
    pub point_method: Option<&'a str>,
    /// RFC 4119 `<gp:usage-rules>` policy.
    pub usage_rules: UsageRules,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum PidfError {
    #[error("a location needs an address, coordinates, or both")]
    Empty,
    #[error("supplied civic address contains no meaningful non-whitespace civic elements")]
    EmptyCivic,
    #[error("country {0:?} must be a two-letter uppercase ISO 3166-1 alpha-2 code (e.g. \"US\")")]
    InvalidCountry(String),
    #[error("latitude {0} and longitude {1} are not a point on the globe")]
    OffTheGlobe(f64, f64),
    #[error("altitude {0} is not a finite number of meters")]
    InvalidAltitude(f64),
    #[error("invalid PIDF-LO usage rules: {0}")]
    InvalidUsageRules(String),
}

/// Escapes text for use in XML or HTML content and attribute values.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn element(out: &mut String, name: &str, value: Option<&str>) {
    if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
        // Writing to a String cannot fail.
        let _ = write!(out, "<ca:{name}>{}</ca:{name}>", escape(value));
    }
}

fn write_usage_rules(out: &mut String, rules: &UsageRules) -> Result<(), PidfError> {
    if rules.retransmission_allowed.is_none() && rules.retention_expires.is_none() {
        out.push_str("<gp:usage-rules/>");
        return Ok(());
    }
    out.push_str("<gp:usage-rules>");
    if let Some(allowed) = rules.retransmission_allowed {
        let _ = write!(
            out,
            "<gp:retransmission-allowed>{}</gp:retransmission-allowed>",
            if allowed { "true" } else { "false" }
        );
    }
    if let Some(expires) = rules.retention_expires {
        let formatted = expires
            .format(&Rfc3339)
            .map_err(|e| PidfError::InvalidUsageRules(e.to_string()))?;
        let _ = write!(
            out,
            "<gp:retention-expiry>{}</gp:retention-expiry>",
            escape(&formatted)
        );
    }
    out.push_str("</gp:usage-rules>");
    Ok(())
}

fn write_optional_method(out: &mut String, method: Option<&str>) {
    if let Some(m) = method.map(str::trim).filter(|m| !m.is_empty()) {
        let _ = write!(out, "<gp:method>{}</gp:method>", escape(m));
    }
}

/// Formats a finite `f64` using Rust's exact shortest round-trippable decimal
/// representation (`xsd:double`-compatible), normalizing `-0.0` to `"0"`.
fn format_finite_f64(value: f64) -> String {
    if value == 0.0 {
        "0".to_owned()
    } else {
        value.to_string()
    }
}

/// A PIDF-LO document for one place using one method token for both tuples.
///
/// `entity` is the `pres:` URI the document is about and `method` is an IANA
/// PIDF-LO method token (`Manual`, `GPS`, `Derived`, ...).
pub fn location(
    entity: &str,
    method: &str,
    civic: Option<&CivicAddress>,
    point: Option<GeoPoint>,
) -> Result<String, PidfError> {
    location_with_methods(entity, civic, method, point, method)
}

/// A PIDF-LO document for one place, allowing separate IANA method tokens for
/// the civic address tuple (e.g. `Manual`) and the coordinate tuple (e.g. `GPS`).
pub fn location_with_methods(
    entity: &str,
    civic: Option<&CivicAddress>,
    civic_method: &str,
    point: Option<GeoPoint>,
    point_method: &str,
) -> Result<String, PidfError> {
    location_with_options(
        entity,
        civic,
        point,
        &PidfOptions {
            civic_method: Some(civic_method),
            point_method: Some(point_method),
            usage_rules: UsageRules::default(),
        },
    )
}

/// A PIDF-LO document for one place with optional country, round-trippable
/// finite coordinate precision, optional `<gp:method>` elements, and explicit
/// RFC 4119 `<gp:usage-rules>` support.
pub fn location_with_options(
    entity: &str,
    civic: Option<&CivicAddress>,
    point: Option<GeoPoint>,
    options: &PidfOptions<'_>,
) -> Result<String, PidfError> {
    if civic.is_none() && point.is_none() {
        return Err(PidfError::Empty);
    }
    let mut out = String::from(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = write!(
        out,
        concat!(
            r#"<presence xmlns="urn:ietf:params:xml:ns:pidf""#,
            r#" xmlns:gp="urn:ietf:params:xml:ns:pidf:geopriv10""#,
            r#" xmlns:ca="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr""#,
            r#" xmlns:gml="http://www.opengis.net/gml""#,
            r#" entity="{}">"#
        ),
        escape(entity)
    );

    if let Some(civic) = civic {
        if let Some(country) = &civic.country {
            let valid_country =
                country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase());
            if !valid_country {
                return Err(PidfError::InvalidCountry(country.clone()));
            }
        }
        if !civic.has_meaningful_content() {
            return Err(PidfError::EmptyCivic);
        }
        out.push_str(
            r#"<tuple id="civic"><status><gp:geopriv><gp:location-info><ca:civicAddress>"#,
        );
        // The order the RFC 5139 schema fixes: country, A1-A6, PRM, PRD, RD, STS,
        // POD, ..., HNO, HNS, LMK, LOC, FLR, NAM, PC, BLD, UNIT.
        element(&mut out, "country", civic.country.as_deref());
        element(&mut out, "A1", civic.a1.as_deref());
        element(&mut out, "A2", civic.a2.as_deref());
        element(&mut out, "A3", civic.a3.as_deref());
        element(&mut out, "PRD", civic.prd.as_deref());
        element(&mut out, "RD", civic.rd.as_deref());
        element(&mut out, "STS", civic.sts.as_deref());
        element(&mut out, "POD", civic.pod.as_deref());
        element(&mut out, "HNO", civic.hno.as_deref());
        element(&mut out, "HNS", civic.hns.as_deref());
        element(&mut out, "LMK", civic.lmk.as_deref());
        element(&mut out, "LOC", civic.loc.as_deref());
        element(&mut out, "FLR", civic.flr.as_deref());
        element(&mut out, "NAM", civic.nam.as_deref());
        element(&mut out, "PC", civic.pc.as_deref());
        element(&mut out, "BLD", civic.bld.as_deref());
        element(&mut out, "UNIT", civic.unit.as_deref());
        out.push_str("</ca:civicAddress></gp:location-info>");
        write_usage_rules(&mut out, &options.usage_rules)?;
        write_optional_method(&mut out, options.civic_method);
        out.push_str("</gp:geopriv></status></tuple>");
    }

    if let Some(point) = point {
        let on_globe = point.latitude.is_finite()
            && point.longitude.is_finite()
            && (-90.0..=90.0).contains(&point.latitude)
            && (-180.0..=180.0).contains(&point.longitude);
        if !on_globe {
            return Err(PidfError::OffTheGlobe(point.latitude, point.longitude));
        }
        let lat_s = format_finite_f64(point.latitude);
        let lon_s = format_finite_f64(point.longitude);
        match point.altitude_meters {
            Some(alt) => {
                if !alt.is_finite() {
                    return Err(PidfError::InvalidAltitude(alt));
                }
                let alt_s = format_finite_f64(alt);
                let _ = write!(
                    out,
                    concat!(
                        r#"<tuple id="point"><status><gp:geopriv><gp:location-info>"#,
                        r#"<gml:Point srsName="urn:ogc:def:crs:EPSG::4979"><gml:pos>{} {} {}</gml:pos></gml:Point>"#,
                        r#"</gp:location-info>"#
                    ),
                    lat_s, lon_s, alt_s
                );
            }
            None => {
                let _ = write!(
                    out,
                    concat!(
                        r#"<tuple id="point"><status><gp:geopriv><gp:location-info>"#,
                        r#"<gml:Point srsName="urn:ogc:def:crs:EPSG::4326"><gml:pos>{} {}</gml:pos></gml:Point>"#,
                        r#"</gp:location-info>"#
                    ),
                    lat_s, lon_s
                );
            }
        }
        write_usage_rules(&mut out, &options.usage_rules)?;
        write_optional_method(&mut out, options.point_method);
        out.push_str("</gp:geopriv></status></tuple>");
    }

    out.push_str("</presence>");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn address() -> CivicAddress {
        CivicAddress {
            country: Some("US".to_owned()),
            a1: Some("KS".to_owned()),
            a3: Some("Riverbend".to_owned()),
            rd: Some("Granary".to_owned()),
            sts: Some("Street".to_owned()),
            hno: Some("418".to_owned()),
            nam: Some("Riverbend Feed & Grain".to_owned()),
            ..CivicAddress::default()
        }
    }

    #[test]
    fn an_address_and_a_point_go_in_separate_tuples() -> Result<(), PidfError> {
        let xml = location(
            "pres:f2026004417@harlowcounty911.example",
            "Manual",
            Some(&address()),
            Some(GeoPoint::new_2d(38.5, -98.25)),
        )?;
        assert_eq!(xml.matches("<tuple ").count(), 2);
        assert!(xml.contains("<ca:HNO>418</ca:HNO>"));
        assert!(xml.contains("<gml:pos>38.5 -98.25</gml:pos>"));
        assert!(xml.contains("Feed &amp; Grain"), "text is escaped");
        let rd = xml.find("<ca:RD>").ok_or(PidfError::Empty)?;
        let hno = xml.find("<ca:HNO>").ok_or(PidfError::Empty)?;
        assert!(rd < hno, "RFC 5139 puts the street before the house number");
        Ok(())
    }

    #[test]
    fn countryless_civic_high_precision_optional_method_and_usage_rules() -> Result<(), PidfError> {
        let countryless = CivicAddress {
            nam: Some("Riverbend Mill".to_owned()),
            loc: Some("North loading dock".to_owned()),
            ..CivicAddress::default()
        };
        let lat = 38.12345678901234_f64;
        let lon = -98.98765432109876_f64;
        let alt = 412.34567_f64;
        let xml = location_with_options(
            "pres:x@y.example",
            Some(&countryless),
            Some(GeoPoint::new_3d(lat, lon, alt)),
            &PidfOptions {
                civic_method: None,
                point_method: None,
                usage_rules: UsageRules {
                    retransmission_allowed: Some(false),
                    retention_expires: Some(datetime!(2026-12-04 18:00:00 UTC)),
                },
            },
        )?;
        assert!(!xml.contains("<ca:country>"));
        assert!(xml.contains("<ca:NAM>Riverbend Mill</ca:NAM>"));
        assert!(xml.contains("<ca:LOC>North loading dock</ca:LOC>"));
        assert!(!xml.contains("<gp:method>"));
        assert!(xml.contains("<gp:retransmission-allowed>false</gp:retransmission-allowed>"));
        assert!(xml.contains("<gp:retention-expiry>2026-12-04T18:00:00Z</gp:retention-expiry>"));
        // Verify exact f64 round-trip precision in <gml:pos>.
        let pos_start = xml.find("<gml:pos>").expect("pos") + "<gml:pos>".len();
        let pos_end = xml.find("</gml:pos>").expect("pos end");
        let nums: Vec<f64> = xml[pos_start..pos_end]
            .split_whitespace()
            .map(|s| s.parse::<f64>().expect("f64"))
            .collect();
        assert_eq!(nums, vec![lat, lon, alt]);
        Ok(())
    }

    #[test]
    fn nothing_to_say_empty_civic_and_bad_country_are_errors() {
        assert_eq!(
            location("pres:x@y.example", "Manual", None, None),
            Err(PidfError::Empty)
        );
        let off = GeoPoint::new_2d(138.5, -98.25);
        assert!(location("pres:x@y.example", "Manual", None, Some(off)).is_err());
        let bad_alt = GeoPoint::new_3d(38.5, -98.25, f64::NAN);
        assert!(location("pres:x@y.example", "Manual", None, Some(bad_alt)).is_err());
        let bad_country = CivicAddress {
            country: Some("USA".to_owned()),
            ..CivicAddress::default()
        };
        assert!(location("pres:x@y.example", "Manual", Some(&bad_country), None).is_err());
        let empty_country = CivicAddress {
            country: Some(String::new()),
            nam: Some("Mill".to_owned()),
            ..CivicAddress::default()
        };
        assert!(location("pres:x@y.example", "Manual", Some(&empty_country), None).is_err());
        // Empty civic address MUST fail even when a valid point is also provided.
        let empty_civic = CivicAddress {
            nam: Some("   ".to_owned()),
            ..CivicAddress::default()
        };
        assert_eq!(
            location(
                "pres:x@y.example",
                "Manual",
                Some(&empty_civic),
                Some(GeoPoint::new_2d(38.5, -98.25))
            ),
            Err(PidfError::EmptyCivic)
        );
    }

    #[test]
    fn hns_lmk_floor_postal_building_unit_and_3d_follow_rfcs() -> Result<(), PidfError> {
        let mut addr = address();
        addr.hns = Some("B".to_owned());
        addr.lmk = Some("Overpass Deck".to_owned());
        addr.loc = Some("SB lanes MP 152".to_owned());
        addr.flr = Some("2".to_owned());
        addr.pc = Some("67401".to_owned());
        addr.bld = Some("B".to_owned());
        addr.unit = Some("204".to_owned());
        let xml = location_with_methods(
            "pres:x@y.example",
            Some(&addr),
            "Manual",
            Some(GeoPoint::new_3d(38.5, -98.25, 412.5)),
            "GPS",
        )?;
        let hno = xml.find("<ca:HNO>").ok_or(PidfError::Empty)?;
        let hns = xml.find("<ca:HNS>").ok_or(PidfError::Empty)?;
        let lmk = xml.find("<ca:LMK>").ok_or(PidfError::Empty)?;
        let loc = xml.find("<ca:LOC>").ok_or(PidfError::Empty)?;
        let flr = xml.find("<ca:FLR>").ok_or(PidfError::Empty)?;
        let pc = xml.find("<ca:PC>").ok_or(PidfError::Empty)?;
        let bld = xml.find("<ca:BLD>").ok_or(PidfError::Empty)?;
        let unit = xml.find("<ca:UNIT>").ok_or(PidfError::Empty)?;
        assert!(
            hno < hns && hns < lmk && lmk < loc && loc < flr && flr < pc && pc < bld && bld < unit
        );
        assert!(xml.contains("EPSG::4979"));
        assert!(xml.contains("<gml:pos>38.5 -98.25 412.5</gml:pos>"));
        assert!(xml.contains("<gp:method>Manual</gp:method>"));
        assert!(xml.contains("<gp:method>GPS</gp:method>"));
        Ok(())
    }
}
