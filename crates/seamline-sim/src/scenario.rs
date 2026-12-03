//! Invented incidents, as a made-up CAD would report them over time.
//!
//! A scenario is a list of snapshots of one incident, earliest first: the
//! same shape an EIDO has, since an EIDO carries current state and never
//! history. The same seed and start time always give the same snapshots.

use seamline_map::{SourceAddress, SourceIncident, SourceNote, SourceUnit};
use time::{Duration, OffsetDateTime};

/// A small repeatable number generator (SplitMix64), so a scenario depends
/// only on its seed.
struct Sequence(u64);

impl Sequence {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A whole number from `low` to `high`, both included.
    fn between(&mut self, low: i64, high: i64) -> i64 {
        let span = u64::try_from(high - low + 1).unwrap_or(1);
        low + i64::try_from(self.next() % span).unwrap_or(0)
    }
}

/// A working structure fire in the fictional town of Riverbend, dispatched by
/// the fictional Harlow County 911: received, dispatched, en route, on scene,
/// under control, closed. Six snapshots.
pub fn structure_fire(seed: u64, received: OffsetDateTime) -> Vec<SourceIncident> {
    let mut sequence = Sequence(seed);
    let number = format!("F{}-{:06}", received.year(), 4416 + seed);
    let call_taker = "CT2";
    let dispatcher = "D07";
    let after = |sequence: &mut Sequence, from: OffsetDateTime, low: i64, high: i64| {
        from + Duration::seconds(sequence.between(low, high))
    };

    let dispatched = after(&mut sequence, received, 45, 75);
    let en_route = after(&mut sequence, dispatched, 70, 110);
    let on_scene = after(&mut sequence, en_route, 330, 420);
    let under_control = after(&mut sequence, on_scene, 1400, 1700);
    let closed = after(&mut sequence, under_control, 2900, 3400);

    let roster = [
        ("E41", "ENG", "RFD"),
        ("T41", "TRK", "RFD"),
        ("BC4", "BC", "RFD"),
        ("M12", "MED", "HEMS"),
    ];
    let units = |status: &str, at: OffsetDateTime| -> Vec<SourceUnit> {
        roster
            .iter()
            .map(|(id, kind, agency)| SourceUnit {
                id: (*id).to_owned(),
                kind: (*kind).to_owned(),
                status: status.to_owned(),
                agency: (*agency).to_owned(),
                dispatched_at: dispatched,
                status_at: at,
            })
            .collect()
    };
    let narrative = [
        (
            received,
            call_taker,
            "Caller reports smoke and flames from the office at the grain elevator. Nobody believed inside.",
        ),
        (
            dispatched,
            call_taker,
            "Second caller across the street confirms flames through the roof <side C>.",
        ),
        (
            on_scene,
            dispatcher,
            "E41 on scene, working fire, heavy smoke from a one-story commercial building. BC4 has command.",
        ),
        (
            under_control,
            dispatcher,
            "BC4 reports fire under control. Primary and secondary searches clear.",
        ),
        (
            closed,
            dispatcher,
            "All units clear. Scene turned over to the owner.",
        ),
    ];
    let notes = |until: OffsetDateTime| -> Vec<SourceNote> {
        narrative
            .iter()
            .filter(|(at, _, _)| *at <= until)
            .zip(1u32..)
            .map(|((at, by, text), sequence)| SourceNote {
                sequence,
                at: *at,
                by: (*by).to_owned(),
                text: (*text).to_owned(),
            })
            .collect()
    };

    let snapshot = |status: &str,
                    at: OffsetDateTime,
                    by: &str,
                    units: Vec<SourceUnit>,
                    dispositions: &[&str]| SourceIncident {
        incident_number: number.clone(),
        nature_code: "STRF".to_owned(),
        nature_text: "STRUCTURE FIRE".to_owned(),
        priority: "P1".to_owned(),
        status: status.to_owned(),
        dispatch_group: Some("FD-NORTH".to_owned()),
        address: Some(SourceAddress {
            number: Some("418".to_owned()),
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
        cross_streets: vec![SourceAddress {
            prefix_direction: Some("West".to_owned()),
            street: "Mill".to_owned(),
            street_type: Some("Street".to_owned()),
            city: "Riverbend".to_owned(),
            county: Some("Harlow".to_owned()),
            state: "KS".to_owned(),
            ..SourceAddress::default()
        }],
        intersecting_streets: Vec::new(),
        latitude: Some(38.5012),
        longitude: Some(-98.2507),
        altitude_meters: None,
        coordinates_method: Some("Manual".to_owned()),
        location_updated_at: Some(received),
        location_updated_by: Some(call_taker.to_owned()),
        units,
        notes: notes(at),
        dispositions: dispositions.iter().map(|code| (*code).to_owned()).collect(),
        created_at: received,
        updated_at: at,
        updated_by: by.to_owned(),
    };

    // Not every unit arrives at the same moment: the truck and the medic are
    // still en route in the on-scene snapshot.
    let mut arriving = units("ONS", on_scene);
    for unit in arriving
        .iter_mut()
        .filter(|unit| unit.id == "T41" || unit.id == "M12")
    {
        unit.status = "ENR".to_owned();
        unit.status_at = en_route;
    }

    vec![
        snapshot("PND", received, call_taker, Vec::new(), &[]),
        snapshot("DSP", dispatched, dispatcher, units("DSP", dispatched), &[]),
        snapshot("ENR", en_route, dispatcher, units("ENR", en_route), &[]),
        snapshot("ONS", on_scene, dispatcher, arriving, &[]),
        snapshot(
            "UC",
            under_control,
            dispatcher,
            units("ONS", on_scene + Duration::seconds(95)),
            &[],
        ),
        snapshot(
            "CLO",
            closed,
            dispatcher,
            units("CLR", closed),
            &["FIRE-OUT"],
        ),
    ]
}

/// A multi-discipline consolidated-center scenario: a serious injury crash on
/// a grade-separated freeway overpass straddling a municipal boundary.
///
/// Exercises real consolidated-center friction documented in `docs/GAPS.md`:
/// - G-25: 2D GPS plots ambiguously at the overpass, then updates mid-call to
///   3D (`EPSG::4979`) with landmark, travel direction, milepost and
///   intersecting surface street below.
/// - G-26 / G-27: four agencies across three disciplines on one incident
///   (Kestrel State Patrol on the freeway deck, Riverbend PD holding traffic
///   on the city street underneath, Riverbend Fire, and Harlow County EMS),
///   plus three distinct operators (call-taker, fire dispatcher, police
///   dispatcher).
/// - G-28: Fire and EMS clear / transport well before Police finish the
///   crash investigation and close the incident with multi-discipline
///   dispositions.
pub fn freeway_overpass_crash(seed: u64, received: OffsetDateTime) -> Vec<SourceIncident> {
    let mut sequence = Sequence(seed ^ 0x51A7_E001);
    let number = format!("M{}-{:06}", received.year(), 8800 + seed);
    let call_taker = "CT2";
    let fire_disp = "D07";
    let police_disp = "P03";
    let after = |sequence: &mut Sequence, from: OffsetDateTime, low: i64, high: i64| {
        from + Duration::seconds(sequence.between(low, high))
    };

    let dispatched = after(&mut sequence, received, 35, 65);
    let clarified = after(&mut sequence, dispatched, 50, 90);
    let on_scene = after(&mut sequence, clarified, 240, 340);
    let fire_cleared = after(&mut sequence, on_scene, 1100, 1500);
    let closed = after(&mut sequence, fire_cleared, 1800, 2400);

    let initial_address = SourceAddress {
        prefix_direction: Some("West".to_owned()),
        street: "Mill".to_owned(),
        street_type: Some("Street".to_owned()),
        city: "Riverbend".to_owned(),
        county: Some("Harlow".to_owned()),
        state: "KS".to_owned(),
        postal_code: Some("67401".to_owned()),
        location_detail: Some("Near Interstate 70 overpass".to_owned()),
        ..SourceAddress::default()
    };
    let deck_address = SourceAddress {
        street: "Interstate 70".to_owned(),
        city: "Riverbend".to_owned(),
        county: Some("Harlow".to_owned()),
        state: "KS".to_owned(),
        postal_code: Some("67401".to_owned()),
        landmark: Some("Interstate 70 Overpass Deck".to_owned()),
        location_detail: Some("Southbound lanes, milepost 152, upper deck".to_owned()),
        ..SourceAddress::default()
    };
    let underpass_street = SourceAddress {
        prefix_direction: Some("West".to_owned()),
        street: "Mill".to_owned(),
        street_type: Some("Street".to_owned()),
        city: "Riverbend".to_owned(),
        county: Some("Harlow".to_owned()),
        state: "KS".to_owned(),
        ..SourceAddress::default()
    };

    let narrative = [
        (
            received,
            call_taker,
            "Wireless 911 caller reports two-car rollover with entrapment near W Mill St and I-70.",
        ),
        (
            dispatched,
            fire_disp,
            "Dispatched RFD E41, T41, BC4 and HEMS M12 on FD-TAC2; RPD P214 assigned on PD-SOUTH.",
        ),
        (
            clarified,
            call_taker,
            "Caller confirms vehicles are UP on southbound I-70 deck at MP 152 above W Mill St; debris falling onto W Mill St below.",
        ),
        (
            clarified,
            police_disp,
            "KSP T18 added for freeway deck jurisdiction; RPD P214 holding traffic under overpass on W Mill St.",
        ),
        (
            on_scene,
            fire_disp,
            "E41 and P214 on scene. One patient extricated, M12 has patient contact. T18 en route from MP 157.",
        ),
        (
            fire_cleared,
            fire_disp,
            "M12 transporting priority patient to Riverbend Regional. RFD units clear; scene left with KSP T18 and RPD P214.",
        ),
        (
            closed,
            police_disp,
            "Freeway lanes reopened, debris cleared from W Mill St underpass. KSP report taken.",
        ),
    ];
    let notes = |until: OffsetDateTime| -> Vec<SourceNote> {
        narrative
            .iter()
            .filter(|(at, _, _)| *at <= until)
            .zip(1u32..)
            .map(|((at, by, text), sequence)| SourceNote {
                sequence,
                at: *at,
                by: (*by).to_owned(),
                text: (*text).to_owned(),
            })
            .collect()
    };

    let unit = |id: &str,
                kind: &str,
                agency: &str,
                status: &str,
                disp_at: OffsetDateTime,
                stat_at: OffsetDateTime| SourceUnit {
        id: id.to_owned(),
        kind: kind.to_owned(),
        status: status.to_owned(),
        agency: agency.to_owned(),
        dispatched_at: disp_at,
        status_at: stat_at,
    };

    let make = |status: &str,
                at: OffsetDateTime,
                by: &str,
                clarified_loc: bool,
                units: Vec<SourceUnit>,
                dispositions: &[&str]| SourceIncident {
        incident_number: number.clone(),
        nature_code: "MVAI".to_owned(),
        nature_text: "MOTOR VEHICLE CRASH WITH INJURIES".to_owned(),
        priority: "P1".to_owned(),
        status: status.to_owned(),
        // G-27: EIDO carries one scalar beatOrDispatchGroupText even though
        // Fire (FD-TAC2) and Police (PD-SOUTH / KSP-DIST4) use separate channels.
        dispatch_group: Some("FD-TAC2 / PD-SOUTH".to_owned()),
        address: Some(if clarified_loc {
            deck_address.clone()
        } else {
            initial_address.clone()
        }),
        location_description: Some(if clarified_loc {
            "SB Interstate 70 MP 152 upper deck over W Mill St".to_owned()
        } else {
            "W Mill St near Interstate 70 overpass (unconfirmed deck)".to_owned()
        }),
        cross_streets: if clarified_loc {
            vec![underpass_street.clone()]
        } else {
            Vec::new()
        },
        intersecting_streets: if clarified_loc {
            Vec::new()
        } else {
            vec![SourceAddress {
                street: "Interstate 70".to_owned(),
                city: "Riverbend".to_owned(),
                county: Some("Harlow".to_owned()),
                state: "KS".to_owned(),
                ..SourceAddress::default()
            }]
        },
        latitude: Some(38.4984),
        longitude: Some(-98.2541),
        altitude_meters: clarified_loc.then_some(412.5),
        coordinates_method: Some("GPS".to_owned()),
        location_updated_at: Some(if clarified_loc { clarified } else { received }),
        location_updated_by: Some(call_taker.to_owned()),
        units,
        notes: notes(at),
        dispositions: dispositions.iter().map(|code| (*code).to_owned()).collect(),
        created_at: received,
        updated_at: at,
        updated_by: by.to_owned(),
    };

    vec![
        // 1. Call received with 2D GPS only, ambiguous overpass/underpass.
        make("PND", received, call_taker, false, Vec::new(), &[]),
        // 2. Initial multi-discipline dispatch (Fire + EMS + City PD).
        make(
            "DSP",
            dispatched,
            fire_disp,
            false,
            vec![
                unit("E41", "ENG", "RFD", "DSP", dispatched, dispatched),
                unit("T41", "TRK", "RFD", "DSP", dispatched, dispatched),
                unit("BC4", "BC", "RFD", "DSP", dispatched, dispatched),
                unit("M12", "MED", "HEMS", "DSP", dispatched, dispatched),
                unit("P214", "PAT", "RPD", "DSP", dispatched, dispatched),
            ],
            &[],
        ),
        // 3. Mid-call location update to upper deck (3D EPSG::4979) + State Patrol joins.
        make(
            "ENR",
            clarified,
            police_disp,
            true,
            vec![
                unit("E41", "ENG", "RFD", "ENR", dispatched, clarified),
                unit("T41", "TRK", "RFD", "ENR", dispatched, clarified),
                unit("BC4", "BC", "RFD", "ENR", dispatched, clarified),
                unit("M12", "MED", "HEMS", "ENR", dispatched, clarified),
                unit("P214", "PAT", "RPD", "ENR", dispatched, clarified),
                unit("T18", "TRP", "KSP", "DSP", clarified, clarified),
            ],
            &[],
        ),
        // 4. Fire, EMS (patient contact), and City PD on scene; State Patrol en route.
        make(
            "ONS",
            on_scene,
            fire_disp,
            true,
            vec![
                unit("E41", "ENG", "RFD", "ONS", dispatched, on_scene),
                unit("T41", "TRK", "RFD", "ONS", dispatched, on_scene),
                unit("BC4", "BC", "RFD", "ONS", dispatched, on_scene),
                unit("M12", "MED", "HEMS", "PAT", dispatched, on_scene),
                unit("P214", "PAT", "RPD", "ONS", dispatched, on_scene),
                unit(
                    "T18",
                    "TRP",
                    "KSP",
                    "ENR",
                    clarified,
                    clarified + Duration::seconds(45),
                ),
            ],
            &[],
        ),
        // 5. Partial-discipline clear: Fire clears, EMS transports, Police stay on scene.
        make(
            "ONS",
            fire_cleared,
            fire_disp,
            true,
            vec![
                unit("E41", "ENG", "RFD", "CLR", dispatched, fire_cleared),
                unit("T41", "TRK", "RFD", "CLR", dispatched, fire_cleared),
                unit("BC4", "BC", "RFD", "CLR", dispatched, fire_cleared),
                unit("M12", "MED", "HEMS", "TXP", dispatched, fire_cleared),
                unit("P214", "PAT", "RPD", "ONS", dispatched, on_scene),
                unit(
                    "T18",
                    "TRP",
                    "KSP",
                    "ONS",
                    clarified,
                    on_scene + Duration::seconds(180),
                ),
            ],
            &[],
        ),
        // 6. Closed with both law-enforcement and EMS dispositions.
        make(
            "CLO",
            closed,
            police_disp,
            true,
            vec![
                unit("E41", "ENG", "RFD", "CLR", dispatched, fire_cleared),
                unit("T41", "TRK", "RFD", "CLR", dispatched, fire_cleared),
                unit("BC4", "BC", "RFD", "CLR", dispatched, fire_cleared),
                unit(
                    "M12",
                    "MED",
                    "HEMS",
                    "CLR",
                    dispatched,
                    fire_cleared + Duration::seconds(900),
                ),
                unit("P214", "PAT", "RPD", "CLR", dispatched, closed),
                unit("T18", "TRP", "KSP", "CLR", clarified, closed),
            ],
            &["ACC-RPT", "EMS-TXP"],
        ),
    ]
}

/// The same kind of injury crash written in Pinecrest Metro 911's completely
/// different local codes (`10-50I`, `1A`, `10-97`, `10-8`, `RPT`, `TXP-EMS`),
/// proving two centers with unrelated CAD codebooks emit identical common
/// EIDO values.
pub fn pinecrest_crash_snapshot(received: OffsetDateTime) -> SourceIncident {
    let dispatched = received + Duration::seconds(40);
    let on_scene = dispatched + Duration::seconds(300);
    SourceIncident {
        incident_number: "PC-2026-10912".to_owned(),
        nature_code: "10-50I".to_owned(),
        nature_text: "INJURY ACCIDENT".to_owned(),
        priority: "1A".to_owned(),
        status: "ARR".to_owned(),
        dispatch_group: Some("CH-2".to_owned()),
        address: Some(SourceAddress {
            street: "Interstate 70".to_owned(),
            city: "Pinecrest".to_owned(),
            state: "KS".to_owned(),
            landmark: Some("Exit 160 Ramp".to_owned()),
            location_detail: Some("Eastbound lanes".to_owned()),
            ..SourceAddress::default()
        }),
        location_description: Some("EB Interstate 70 at Exit 160 Ramp".to_owned()),
        cross_streets: Vec::new(),
        intersecting_streets: Vec::new(),
        latitude: Some(38.5410),
        longitude: Some(-98.1822),
        altitude_meters: Some(398.0),
        coordinates_method: Some("GPS".to_owned()),
        location_updated_at: Some(received),
        location_updated_by: Some("OP14".to_owned()),
        units: vec![
            SourceUnit {
                id: "Engine 9".to_owned(),
                kind: "ENG1".to_owned(),
                status: "10-97".to_owned(),
                agency: "PF".to_owned(),
                dispatched_at: dispatched,
                status_at: on_scene,
            },
            SourceUnit {
                id: "Trooper 22".to_owned(),
                kind: "TROOP".to_owned(),
                status: "10-76".to_owned(),
                agency: "KSP".to_owned(),
                dispatched_at: dispatched,
                status_at: dispatched + Duration::seconds(30),
            },
        ],
        notes: vec![SourceNote {
            sequence: 1,
            at: received,
            by: "OP14".to_owned(),
            text: "Two-vehicle crash blocking right lane.".to_owned(),
        }],
        dispositions: Vec::new(),
        created_at: received,
        updated_at: on_scene,
        updated_by: "OP14".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn a_scenario_is_repeatable_and_moves_forward_in_time() {
        let start = datetime!(2026-03-14 02:38:12 -5);
        let first = structure_fire(1, start);
        assert_eq!(first, structure_fire(1, start));
        assert_ne!(first, structure_fire(2, start));
        assert_eq!(first.len(), 6);
        assert!(
            first
                .windows(2)
                .all(|pair| pair[0].updated_at < pair[1].updated_at)
        );
        assert_eq!(first[0].incident_number, "F2026-004417");
        assert_eq!(first[5].dispositions, vec!["FIRE-OUT".to_owned()]);
        assert_eq!(first[3].notes.len(), 3);
    }

    #[test]
    fn overpass_crash_exercises_3d_rebid_four_agencies_and_partial_clear() {
        let start = datetime!(2026-03-14 14:12:00 -5);
        let stages = freeway_overpass_crash(1, start);
        assert_eq!(stages.len(), 6);
        assert!(
            stages
                .windows(2)
                .all(|pair| pair[0].updated_at < pair[1].updated_at)
        );
        assert!(stages[0].altitude_meters.is_none());
        assert_eq!(stages[2].altitude_meters, Some(412.5));
        // Stage 5: Fire cleared, EMS transporting, Police still on scene.
        let stage5 = &stages[4];
        assert!(
            stage5
                .units
                .iter()
                .any(|u| u.agency == "RFD" && u.status == "CLR")
        );
        assert!(
            stage5
                .units
                .iter()
                .any(|u| u.agency == "HEMS" && u.status == "TXP")
        );
        assert!(
            stage5
                .units
                .iter()
                .any(|u| u.agency == "KSP" && u.status == "ONS")
        );
        assert!(
            stage5
                .units
                .iter()
                .any(|u| u.agency == "RPD" && u.status == "ONS")
        );
        assert_eq!(
            stages[5].dispositions,
            vec!["ACC-RPT".to_owned(), "EMS-TXP".to_owned()]
        );
    }
}
