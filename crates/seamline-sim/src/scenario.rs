//! Invented incidents, as a made-up CAD would report them over time.
//!
//! A scenario is a list of snapshots of one incident, earliest first: the
//! same shape an EIDO has, since an EIDO carries current state and never
//! history. The same seed and start time always give the same snapshots.

use time::{Duration, OffsetDateTime};

use crate::local::{LocalAddress, LocalIncident, LocalNote, LocalUnit};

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
pub fn structure_fire(seed: u64, received: OffsetDateTime) -> Vec<LocalIncident> {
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
    let units = |status: &str, at: OffsetDateTime| -> Vec<LocalUnit> {
        roster
            .iter()
            .map(|(id, kind, agency)| LocalUnit {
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
    let notes = |until: OffsetDateTime| -> Vec<LocalNote> {
        narrative
            .iter()
            .filter(|(at, _, _)| *at <= until)
            .zip(1u32..)
            .map(|((at, by, text), sequence)| LocalNote {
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
                    units: Vec<LocalUnit>,
                    dispositions: &[&str]| LocalIncident {
        incident_number: number.clone(),
        nature_code: "STRF".to_owned(),
        nature_text: "STRUCTURE FIRE".to_owned(),
        priority: "P1".to_owned(),
        status: status.to_owned(),
        dispatch_group: Some("FD-NORTH".to_owned()),
        address: Some(LocalAddress {
            number: Some("418".to_owned()),
            prefix_direction: Some("North".to_owned()),
            street: "Granary".to_owned(),
            street_type: Some("Street".to_owned()),
            city: "Riverbend".to_owned(),
            county: Some("Harlow".to_owned()),
            state: "KS".to_owned(),
            postal_code: Some("67401".to_owned()),
            place_name: Some("Riverbend Feed & Grain".to_owned()),
            ..LocalAddress::default()
        }),
        cross_streets: vec![LocalAddress {
            prefix_direction: Some("West".to_owned()),
            street: "Mill".to_owned(),
            street_type: Some("Street".to_owned()),
            city: "Riverbend".to_owned(),
            county: Some("Harlow".to_owned()),
            state: "KS".to_owned(),
            ..LocalAddress::default()
        }],
        latitude: Some(38.5012),
        longitude: Some(-98.2507),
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
}
