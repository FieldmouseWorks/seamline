//! Normalization from unmodified TicketsCAD v4 wire records into
//! [`seamline_map::SourceIncident`].
//!
//! Real-world TicketsCAD mismatches handled explicitly here (see `docs/GAPS.md`,
//! G-29 through G-35):
//! - TicketsCAD stores naive wall-clock datetimes (`YYYY-MM-DD HH:MM:SS`) in the
//!   install's `settings.timezone` with no UTC offset, and may use
//!   `0000-00-00 00:00:00` as an empty sentinel.
//! - TicketsCAD stores civic street addresses as a single unparsed `street`
//!   string rather than RFC 5139 / CLDXF elements (`HNO`, `PRD`, `RD`, `STS`).
//! - TicketsCAD has only 3 ticket statuses (`1` Closed, `2` Open, `3` Scheduled)
//!   and numeric severities (`0`, `1`, `2`).
//! - `GET /api/external/v1/incidents/<id>` omits responder assignments, incident
//!   action notes, operator usernames (`_by` is a numeric user ID), and the
//!   disposition slug (`disposition_id` is numeric).

use seamline_map::{Mapping, SourceAddress, SourceIncident, SourceNote, SourceUnit};
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

use crate::model::Ticket;
use crate::state::IncidentState;

const MYSQL_DATETIME: &[time::format_description::FormatItem<'static>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");

/// Settings governing how ambiguous TicketsCAD fields are interpreted.
#[derive(Debug, Clone)]
pub struct NormalizeConfig {
    /// Fixed UTC offset applied to TicketsCAD's timezone-less MySQL
    /// `YYYY-MM-DD HH:MM:SS` datetimes (e.g. `-05:00` for `America/New_York`
    /// standard time, or `+00:00` for UTC installs).
    pub source_offset: UtcOffset,
    /// Fallback agency code in `[agencies.<CODE>]` when a responder's `org_id`
    /// has no dedicated `ORG-<id>` entry in the mapping file.
    pub default_agency: String,
}

impl Default for NormalizeConfig {
    fn default() -> Self {
        Self {
            source_offset: UtcOffset::UTC,
            default_agency: "DEFAULT".to_owned(),
        }
    }
}

/// Output of [`normalize_incident`], carrying both the source snapshot and any
/// non-fatal fidelity warnings caused by upstream TicketsCAD limits.
#[derive(Debug, Clone)]
pub struct NormalizeResult {
    pub incident: SourceIncident,
    pub warnings: Vec<String>,
}

/// Parses a TicketsCAD datetime string:
/// - rejects empty strings and MySQL zero-date sentinels (`0000-00-00...`);
/// - accepts RFC 3339 timestamps directly;
/// - interprets naive `YYYY-MM-DD HH:MM:SS` values using `source_offset`.
pub fn parse_ticketscad_datetime(
    raw: Option<&str>,
    source_offset: UtcOffset,
) -> Option<OffsetDateTime> {
    let text = raw?.trim();
    if text.is_empty() || text.starts_with("0000-00-00") {
        return None;
    }
    if let Ok(dt) = OffsetDateTime::parse(text, &Rfc3339) {
        return Some(dt);
    }
    PrimitiveDateTime::parse(text, MYSQL_DATETIME)
        .ok()
        .map(|naive| naive.assume_offset(source_offset))
}

fn expand_direction(token: &str) -> Option<&'static str> {
    match token.trim_end_matches('.').to_ascii_uppercase().as_str() {
        "N" | "NORTH" => Some("North"),
        "S" | "SOUTH" => Some("South"),
        "E" | "EAST" => Some("East"),
        "W" | "WEST" => Some("West"),
        "NE" | "NORTHEAST" => Some("Northeast"),
        "NW" | "NORTHWEST" => Some("Northwest"),
        "SE" | "SOUTHEAST" => Some("Southeast"),
        "SW" | "SOUTHWEST" => Some("Southwest"),
        _ => None,
    }
}

fn expand_street_type(token: &str) -> Option<&'static str> {
    match token.trim_end_matches('.').to_ascii_uppercase().as_str() {
        "ST" | "STR" | "STREET" => Some("Street"),
        "AVE" | "AV" | "AVENUE" => Some("Avenue"),
        "RD" | "ROAD" => Some("Road"),
        "BLVD" | "BOULEVARD" => Some("Boulevard"),
        "DR" | "DRIVE" => Some("Drive"),
        "LN" | "LANE" => Some("Lane"),
        "CT" | "COURT" => Some("Court"),
        "WAY" => Some("Way"),
        "PKWY" | "PARKWAY" => Some("Parkway"),
        "PL" | "PLACE" => Some("Place"),
        "CIR" | "CIRCLE" => Some("Circle"),
        "HWY" | "HIGHWAY" => Some("Highway"),
        "TER" | "TERR" | "TERRACE" => Some("Terrace"),
        "TRL" | "TRAIL" => Some("Trail"),
        "LOOP" => Some("Loop"),
        _ => None,
    }
}

/// Splits a house number token such as `"418"` or `"418B"` into `(HNO, HNS)`.
fn split_house_number(token: &str) -> Option<(String, Option<String>)> {
    let bytes = token.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let digit_end = bytes
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(bytes.len());
    let number = &token[..digit_end];
    let rest = &token[digit_end..];
    if rest.is_empty() {
        return Some((number.to_owned(), None));
    }
    // Reject ordinals like "1st", "2nd", "3rd", "4th" — those are street names, not house numbers.
    let lower = rest.to_ascii_lowercase();
    if matches!(lower.as_str(), "st" | "nd" | "rd" | "th") {
        return None;
    }
    // Accept hyphenated numbers ("12-34") as HNO; single/short alphabetic suffix ("418B") as HNS.
    if rest.starts_with('-') && rest[1..].bytes().all(|b| b.is_ascii_digit()) && rest.len() > 1 {
        return Some((token.to_owned(), None));
    }
    if rest.bytes().all(|b| b.is_ascii_alphabetic()) && rest.len() <= 2 {
        return Some((number.to_owned(), Some(rest.to_owned())));
    }
    None
}

/// Conservatively parses TicketsCAD's single-string `street` plus `city`,
/// `state`, and `address_about` into a [`SourceAddress`].
///
/// Returns `None` when all four fields are blank (so coordinate-only incidents
/// emit a pure point PIDF-LO without inventing civic fields).
pub fn parse_street_address(
    street: Option<&str>,
    city: Option<&str>,
    state: Option<&str>,
    address_about: Option<&str>,
) -> Option<SourceAddress> {
    let street_str = street.map(str::trim).unwrap_or("");
    let city_str = city.map(str::trim).unwrap_or("");
    let state_str = state.map(str::trim).unwrap_or("");
    let detail_str = address_about.map(str::trim).unwrap_or("");

    if street_str.is_empty() && city_str.is_empty() && state_str.is_empty() && detail_str.is_empty()
    {
        return None;
    }

    let mut addr = SourceAddress {
        city: city_str.to_owned(),
        state: state_str.to_owned(),
        location_detail: (!detail_str.is_empty()).then(|| detail_str.to_owned()),
        ..SourceAddress::default()
    };

    if street_str.is_empty() {
        return Some(addr);
    }

    let mut tokens: Vec<&str> = street_str.split_whitespace().collect();

    // 1. Optional leading house number (+ suffix like "418B" or "418 1/2").
    if tokens.len() >= 2
        && let Some((hno, hns)) = split_house_number(tokens[0])
    {
        addr.number = Some(hno);
        addr.house_number_suffix = hns;
        tokens.remove(0);
        if addr.house_number_suffix.is_none() && tokens.len() >= 2 && tokens[0] == "1/2" {
            addr.house_number_suffix = Some("1/2".to_owned());
            tokens.remove(0);
        }
    }

    // 2. Optional trailing post-direction (only when at least 2 tokens precede it,
    //    or 1 street-name token + street-type).
    if tokens.len() >= 3
        && let Some(pod) = expand_direction(tokens[tokens.len() - 1])
    {
        addr.post_direction = Some(pod.to_owned());
        tokens.pop();
    }

    // 3. Optional trailing USPS street suffix -> CLDXF full word (only when a street name precedes it).
    if tokens.len() >= 2
        && let Some(sts) = expand_street_type(tokens[tokens.len() - 1])
    {
        addr.street_type = Some(sts.to_owned());
        tokens.pop();
    }

    // 4. Optional leading pre-direction (only when at least one street-name token remains).
    if tokens.len() >= 2
        && let Some(prd) = expand_direction(tokens[0])
    {
        addr.prefix_direction = Some(prd.to_owned());
        tokens.remove(0);
    }

    addr.street = tokens.join(" ");
    Some(addr)
}

/// Maps TicketsCAD's numeric `ticket.status` (`1` Closed, `2` Open, `3` Scheduled)
/// into its readable local status key.
pub fn ticket_status_key(status: i64) -> String {
    match status {
        1 => "Closed".to_owned(),
        2 => "Open".to_owned(),
        3 => "Scheduled".to_owned(),
        other => format!("status-{other}"),
    }
}

fn resolve_agency_code(org_id: Option<i64>, mapping: &Mapping, default_agency: &str) -> String {
    if let Some(id) = org_id {
        let org_key = format!("ORG-{id}");
        if mapping.agencies.contains_key(&org_key) {
            return org_key;
        }
    }
    default_agency.to_owned()
}

fn resolve_unit_status(raw: &str, mapping: &Mapping) -> String {
    let trimmed = raw.trim();
    if mapping.unit_status.contains_key(trimmed) {
        return trimmed.to_owned();
    }
    let lower = trimmed.to_ascii_lowercase();
    if mapping.unit_status.contains_key(&lower) {
        return lower;
    }
    let snake = lower.replace(' ', "_");
    if mapping.unit_status.contains_key(&snake) {
        return snake;
    }
    trimmed.to_owned()
}

/// Converts a TicketsCAD [`Ticket`] plus any webhook-accumulated [`IncidentState`]
/// into a [`seamline_map::SourceIncident`] ready for [`seamline_map::to_eido`].
pub fn normalize_incident(
    ticket: &Ticket,
    state: Option<&IncidentState>,
    mapping: &Mapping,
    config: &NormalizeConfig,
) -> NormalizeResult {
    let mut warnings = Vec::new();

    let incident_number = ticket
        .incident_number
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("TCAD-{}", ticket.id));

    let nature_code = ticket
        .in_type_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| match ticket.in_types_id {
            Some(id) => format!("in_type-{id}"),
            None => "unknown".to_owned(),
        });
    let nature_text = ticket
        .in_type_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&nature_code)
        .to_owned();

    let event_time = state
        .and_then(|s| s.last_event_time)
        .map(|dt| dt.to_offset(config.source_offset));
    let created_at =
        parse_ticketscad_datetime(ticket.problemstart.as_deref(), config.source_offset)
            .or_else(|| parse_ticketscad_datetime(ticket.date.as_deref(), config.source_offset))
            .or(event_time)
            .unwrap_or_else(|| OffsetDateTime::now_utc().to_offset(config.source_offset))
            .to_offset(config.source_offset);

    let mut updated_at = parse_ticketscad_datetime(ticket.updated.as_deref(), config.source_offset)
        .unwrap_or(created_at)
        .to_offset(config.source_offset);
    if let Some(ev) = event_time
        && ev > updated_at
    {
        updated_at = ev;
    }
    if let Some(end) = parse_ticketscad_datetime(ticket.problemend.as_deref(), config.source_offset)
        && end > updated_at
    {
        updated_at = end.to_offset(config.source_offset);
    }
    if updated_at < created_at {
        updated_at = created_at;
    }

    let resolve_user = |user_id: Option<i64>, fallback: &str| -> String {
        if let Some(id) = user_id {
            if let Some(name) = state.and_then(|s| s.known_users.get(&id)) {
                return name.clone();
            }
            return format!("user-{id}");
        }
        fallback.to_owned()
    };

    let updated_by = state
        .and_then(|s| s.last_actor.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| resolve_user(ticket.by_user_id, "ticketscad"));

    // Coordinates: treat (0.0, 0.0) as TicketsCAD's unset sentinel.
    let (latitude, longitude) = match (ticket.lat, ticket.lng) {
        (Some(lat), Some(lng)) if lat == 0.0 && lng == 0.0 => {
            warnings.push(
                "TicketsCAD coordinates were (0.0, 0.0); treated as absent (unset sentinel)"
                    .to_owned(),
            );
            (None, None)
        }
        other => other,
    };

    let address = parse_street_address(
        ticket.street.as_deref(),
        ticket.city.as_deref(),
        ticket.state.as_deref(),
        ticket.address_about.as_deref(),
    );

    let location_description = ticket
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    // Notes: start with ticket.description (and ticket.comments if distinct),
    // then append every accumulated incident.note_added action note.
    let mut notes = Vec::new();
    let mut next_seq = 1u32;
    let initial_author = resolve_user(ticket.by_user_id, &updated_by);

    if let Some(desc) = ticket
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        notes.push(SourceNote {
            sequence: next_seq,
            at: created_at,
            by: initial_author.clone(),
            text: desc.to_owned(),
        });
        next_seq += 1;
    }
    if let Some(comments) = ticket
        .comments
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let already = notes.first().is_some_and(|n| n.text == comments);
        if !already {
            notes.push(SourceNote {
                sequence: next_seq,
                at: created_at,
                by: initial_author,
                text: comments.to_owned(),
            });
            next_seq += 1;
        }
    }
    if let Some(st) = state {
        let mut truncated_count = 0usize;
        for note in st.notes.values() {
            if note.likely_truncated {
                truncated_count += 1;
                warnings.push(format!(
                    "note action #{} came from TicketsCAD webhook `note_preview` at 120 bytes \
                     and may be truncated; External API v1 provides no GET endpoint for notes",
                    note.action_id
                ));
            }
            let note_at = note.at.to_offset(config.source_offset);
            let at = if note_at < created_at {
                created_at
            } else {
                note_at
            };
            notes.push(SourceNote {
                sequence: next_seq,
                at,
                by: note.by.clone(),
                text: note.text.clone(),
            });
            next_seq += 1;
        }
        if st.missing_text_note_count > 0 {
            warnings.push(format!(
                "{} Web UI note event(s) arrived without note text (TicketsCAD UI audit omits \
                 note body and External API v1 has no GET /incident-actions endpoint)",
                st.missing_text_note_count
            ));
        }
        if truncated_count > 0 || st.missing_text_note_count > 0 {
            // NENA STA-021 NotesType has no structured truncation/completeness flag (G-43).
            // Append an explicit, schema-valid advisory note without altering dispatcher text
            // so downstream STA-024 consumers and boards can surface the warning.
            let mut reasons = Vec::new();
            if truncated_count > 0 {
                reasons.push(format!(
                    "{truncated_count} note(s) reached the source CAD API's 120-byte preview limit"
                ));
            }
            if st.missing_text_note_count > 0 {
                reasons.push(format!(
                    "{} Web UI note event(s) arrived without note text",
                    st.missing_text_note_count
                ));
            }
            notes.push(SourceNote {
                sequence: next_seq,
                at: updated_at,
                by: "seamline-adapter".to_owned(),
                text: format!(
                    "[INCOMPLETE NARRATIVE] Source CAD narrative may be incomplete: {}. \
                     Verify full incident log in the originating CAD.",
                    reasons.join("; ")
                ),
            });
        }
    }

    // Units from accumulated assignments.
    let mut units = Vec::new();
    if let Some(st) = state {
        for assign in st.assignments.values() {
            let (unit_id, unit_kind, org_id) = match &assign.responder {
                Some(resp) => (resp.radio_id(), resp.type_key(), resp.org_id),
                None => (
                    format!("R{}", assign.responder_id),
                    "unknown".to_owned(),
                    ticket.org_id,
                ),
            };
            let agency =
                resolve_agency_code(org_id.or(ticket.org_id), mapping, &config.default_agency);
            let status = resolve_unit_status(&assign.status, mapping);
            let assign_disp = assign.dispatched_at.to_offset(config.source_offset);
            let assign_stat = assign.status_at.to_offset(config.source_offset);
            let dispatched_at = if assign_disp < created_at {
                created_at
            } else {
                assign_disp
            };
            let status_at = if assign_stat < dispatched_at {
                dispatched_at
            } else {
                assign_stat
            };
            units.push(SourceUnit {
                id: unit_id,
                kind: unit_kind,
                status,
                agency,
                dispatched_at,
                status_at,
            });
        }
    }

    // Dispositions: prefer webhook slug (`resolved`) if mapped, else numeric `disposition_id`.
    let mut dispositions = Vec::new();
    if let Some(code) = state
        .and_then(|s| s.disposition_code.as_deref())
        .filter(|c| mapping.disposition.contains_key(*c))
    {
        dispositions.push(code.to_owned());
    } else if let Some(disp_id) = ticket.disposition_id.filter(|&id| id > 0) {
        dispositions.push(disp_id.to_string());
    }

    let incident = SourceIncident {
        incident_number,
        nature_code,
        nature_text,
        priority: ticket.severity.to_string(),
        status: ticket_status_key(ticket.status),
        dispatch_group: None,
        address,
        location_description,
        cross_streets: Vec::new(),
        intersecting_streets: Vec::new(),
        latitude,
        longitude,
        altitude_meters: None,
        coordinates_method: latitude.map(|_| "Manual".to_owned()),
        location_updated_at: Some(created_at),
        location_updated_by: Some(updated_by.clone()),
        units,
        notes,
        dispositions,
        created_at,
        updated_at,
        updated_by,
    };

    NormalizeResult { incident, warnings }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::offset;

    #[test]
    fn parses_common_us_street_addresses_conservatively() {
        let parsed = parse_street_address(
            Some("418 N Granary St"),
            Some("Riverbend"),
            Some("KS"),
            Some("North elevator loading dock"),
        );
        let addr = parsed.unwrap_or_else(|| panic!("expected Some"));
        assert_eq!(addr.number.as_deref(), Some("418"));
        assert_eq!(addr.house_number_suffix, None);
        assert_eq!(addr.prefix_direction.as_deref(), Some("North"));
        assert_eq!(addr.street, "Granary");
        assert_eq!(addr.street_type.as_deref(), Some("Street"));
        assert_eq!(addr.city, "Riverbend");
        assert_eq!(addr.state, "KS");
        assert_eq!(
            addr.location_detail.as_deref(),
            Some("North elevator loading dock")
        );

        let suffix = parse_street_address(
            Some("418B Oak Ridge Rd NW"),
            Some("Riverbend"),
            Some("KS"),
            None,
        )
        .unwrap_or_else(|| panic!("expected Some"));
        assert_eq!(suffix.number.as_deref(), Some("418"));
        assert_eq!(suffix.house_number_suffix.as_deref(), Some("B"));
        assert_eq!(suffix.street, "Oak Ridge");
        assert_eq!(suffix.street_type.as_deref(), Some("Road"));
        assert_eq!(suffix.post_direction.as_deref(), Some("Northwest"));

        // "North St" keeps "North" as street name instead of turning it into PRD.
        let north_st =
            parse_street_address(Some("100 North St"), Some("Riverbend"), Some("KS"), None)
                .unwrap_or_else(|| panic!("expected Some"));
        assert_eq!(north_st.prefix_direction, None);
        assert_eq!(north_st.street, "North");
        assert_eq!(north_st.street_type.as_deref(), Some("Street"));

        // Ordinal street name without house number is not mistaken for HNO.
        let ordinal = parse_street_address(Some("4th Ave"), Some("Riverbend"), Some("KS"), None)
            .unwrap_or_else(|| panic!("expected Some"));
        assert_eq!(ordinal.number, None);
        assert_eq!(ordinal.street, "4th");
        assert_eq!(ordinal.street_type.as_deref(), Some("Avenue"));

        // Completely empty address returns None.
        assert_eq!(
            parse_street_address(Some(""), Some(""), Some(""), None),
            None
        );
    }

    #[test]
    fn parses_mysql_datetimes_and_ignores_zero_dates() {
        let dt = parse_ticketscad_datetime(Some("2026-12-03 12:44:48"), offset!(-05:00))
            .unwrap_or_else(|| panic!("expected valid datetime"));
        assert_eq!(dt.offset(), offset!(-05:00));
        assert_eq!(dt.to_offset(UtcOffset::UTC).hour(), 17);

        assert_eq!(
            parse_ticketscad_datetime(Some("0000-00-00 00:00:00"), UtcOffset::UTC),
            None
        );
        assert_eq!(parse_ticketscad_datetime(Some(""), UtcOffset::UTC), None);
    }
}
