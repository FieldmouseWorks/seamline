//! Publisher-side per-recipient disclosure policy (`DisclosurePolicy`).
//!
//! Enforced BEFORE serializing or serving any `SIX` v0.1 document so
//! unauthorized remarks, unit histories, safety reports, radio channels,
//! or restricted incident types never leave the publisher on an unauthorized
//! feed.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{
    CaptureLevel, Discipline, DisclosureLevel, Incident, IncidentDetail, IncidentFeed, QualityAxis,
    TimelineKind,
};

/// Per-domain release switch in [`DisclosurePolicy`].
///
/// Defaults conservatively to [`Release::Withheld`]. `filtered` is an observed
/// projection outcome rather than a separate configuration toggle until a
/// per-item filter exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Release {
    #[default]
    Withheld,
    Full,
}

impl Release {
    pub const fn max_disclosure(self) -> DisclosureLevel {
        match self {
            Self::Withheld => DisclosureLevel::Withheld,
            Self::Full => DisclosureLevel::Full,
        }
    }
}

/// Configurable per-recipient feed disclosure policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisclosurePolicy {
    #[serde(default)]
    pub notes: Release,
    #[serde(default)]
    pub unit_history: Release,
    #[serde(default)]
    pub safety: Release,
    #[serde(default)]
    pub units: Release,
    #[serde(default)]
    pub radio_channel: bool,
    #[serde(default)]
    pub allowed_disciplines: Option<BTreeSet<Discipline>>,
    #[serde(default)]
    pub exclude_local_types: BTreeSet<String>,
}

/// Violations detected when verifying a feed or detail document against a
/// configured [`DisclosurePolicy`].
#[derive(Debug, Error)]
#[error("document violates configured disclosure policy: {}", violations.join("; "))]
pub struct PolicyViolation {
    pub violations: Vec<String>,
}

impl DisclosurePolicy {
    /// Returns true if an incident with the given local type and disciplines is
    /// eligible under `exclude_local_types` and `allowed_disciplines`.
    ///
    /// Order:
    /// 1. `exclude_local_types` ALWAYS wins (rejected unconditionally).
    /// 2. When `allowed_disciplines` is set, missing, `unknown`, or mixed
    ///    unauthorized disciplines fail closed.
    pub fn is_eligibility_allowed(
        &self,
        local_type: &str,
        disciplines: Option<&[Discipline]>,
    ) -> bool {
        if self.exclude_local_types.contains(local_type) {
            return false;
        }
        if let Some(allowed) = &self.allowed_disciplines {
            let Some(disciplines) = disciplines else {
                return false;
            };
            if disciplines.is_empty() {
                return false;
            }
            if disciplines
                .iter()
                .any(|d| *d == Discipline::Unknown || !allowed.contains(d))
            {
                return false;
            }
        }
        true
    }

    /// Returns true if an incident is eligible to appear on a feed governed by
    /// this policy.
    pub fn is_incident_eligible(&self, inc: &Incident) -> bool {
        self.is_eligibility_allowed(&inc.incident_type.local, inc.disciplines.as_deref())
    }

    /// Projects a canonical incident and optional detail according to this
    /// policy, returning `None` if the incident is ineligible.
    ///
    /// Strips unauthorized fields across roster, inline timeline, nested
    /// `servingAgencies`, and detail; preserves `capture` independently; never
    /// upgrades upstream `unknown`/`filtered`/`withheld` disclosure.
    pub fn project_incident(
        &self,
        inc: &Incident,
        detail: Option<&IncidentDetail>,
    ) -> Option<(Incident, Option<IncidentDetail>)> {
        if !self.is_incident_eligible(inc) {
            return None;
        }

        let mut out_inc = inc.clone();
        let mut out_det = detail.cloned();

        // 1. Radio channel gating (top-level AND per-agency overrides).
        if !self.radio_channel {
            out_inc.radio_channel = None;
            for sa in &mut out_inc.serving_agencies {
                sa.radio_channel = None;
            }
        }

        // 2. Units gating (policy OR upstream incident/detail withheld; also
        //    blocks unit_history so unit identities never leak).
        let units_withheld_inc = self.units == Release::Withheld
            || out_inc
                .quality
                .units
                .as_ref()
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        let units_withheld_det = units_withheld_inc
            || out_det
                .as_ref()
                .and_then(|d| d.quality.units.as_ref())
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        let effective_unit_history_inc = if units_withheld_inc {
            Release::Withheld
        } else {
            self.unit_history
        };
        let effective_unit_history_det = if units_withheld_det {
            Release::Withheld
        } else {
            self.unit_history
        };

        if units_withheld_inc {
            out_inc.units = None;
            out_inc.quality.units = Some(withhold_axis(out_inc.quality.units.as_ref()));
        } else if let Some(ax) = out_inc.quality.units.as_mut() {
            clamp_axis_release(ax, self.units);
        }
        if let Some(det) = out_det.as_mut() {
            if units_withheld_det {
                det.quality.units = Some(withhold_axis(det.quality.units.as_ref()));
            } else if let Some(ax) = det.quality.units.as_mut() {
                clamp_axis_release(ax, self.units);
            }
        }

        // 3. Notes gating (inline timeline + detail timeline, plus narrative fields
        //    on surviving non-remark events; enforces both policy AND upstream withheld).
        let notes_withheld_inc = self.notes == Release::Withheld
            || out_inc
                .quality
                .notes
                .as_ref()
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        let notes_withheld_det = notes_withheld_inc
            || out_det
                .as_ref()
                .and_then(|d| d.quality.notes.as_ref())
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);

        if notes_withheld_inc {
            strip_timeline_kinds(
                out_inc.timeline.as_mut(),
                &[TimelineKind::Remark, TimelineKind::IncidentStatus],
            );
            scrub_timeline_note_fields(out_inc.timeline.as_mut());
            out_inc.quality.notes = Some(withhold_axis(out_inc.quality.notes.as_ref()));
        } else if let Some(ax) = out_inc.quality.notes.as_mut() {
            clamp_axis_release(ax, self.notes);
        }
        if let Some(det) = out_det.as_mut() {
            if notes_withheld_det {
                strip_vec_kinds(
                    &mut det.timeline,
                    &[TimelineKind::Remark, TimelineKind::IncidentStatus],
                );
                scrub_vec_note_fields(&mut det.timeline);
                det.quality.notes = Some(withhold_axis(det.quality.notes.as_ref()));
            } else if let Some(ax) = det.quality.notes.as_mut() {
                clamp_axis_release(ax, self.notes);
            }
        }

        // 4. Unit history & unit identity gating across ALL timeline event kinds so
        //    withheld unit identities or status fields never leak via remark or
        //    incident_status events.
        let uh_withheld_inc = effective_unit_history_inc == Release::Withheld
            || out_inc
                .quality
                .unit_history
                .as_ref()
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        let uh_withheld_det = effective_unit_history_det == Release::Withheld
            || uh_withheld_inc
            || out_det
                .as_ref()
                .and_then(|d| d.quality.unit_history.as_ref())
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);

        if units_withheld_inc {
            scrub_timeline_unit_identity_fields(out_inc.timeline.as_mut());
        }
        if units_withheld_det && let Some(det) = out_det.as_mut() {
            scrub_vec_unit_identity_fields(&mut det.timeline);
        }
        if uh_withheld_inc {
            strip_timeline_kinds(out_inc.timeline.as_mut(), &[TimelineKind::UnitStatus]);
            scrub_timeline_unit_status_fields(out_inc.timeline.as_mut());
            out_inc.quality.unit_history =
                Some(withhold_axis(out_inc.quality.unit_history.as_ref()));
        } else if let Some(ax) = out_inc.quality.unit_history.as_mut() {
            clamp_axis_release(ax, effective_unit_history_inc);
        }
        if let Some(det) = out_det.as_mut() {
            if uh_withheld_det {
                strip_vec_kinds(&mut det.timeline, &[TimelineKind::UnitStatus]);
                scrub_vec_unit_status_fields(&mut det.timeline);
                det.quality.unit_history = Some(withhold_axis(det.quality.unit_history.as_ref()));
            } else if let Some(ax) = det.quality.unit_history.as_mut() {
                clamp_axis_release(ax, effective_unit_history_det);
            }
        }

        // 5. Safety gating (clear safetyReportAvailable and safety.reports).
        let safety_withheld_inc = self.safety == Release::Withheld
            || out_inc
                .quality
                .safety
                .as_ref()
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        let safety_withheld_det = safety_withheld_inc
            || out_det
                .as_ref()
                .and_then(|d| d.quality.safety.as_ref())
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);

        if safety_withheld_inc {
            out_inc.safety_report_available = None;
            out_inc.quality.safety = Some(withhold_axis(out_inc.quality.safety.as_ref()));
        } else if let Some(ax) = out_inc.quality.safety.as_mut() {
            clamp_axis_release(ax, self.safety);
        }
        if let Some(det) = out_det.as_mut() {
            if safety_withheld_det {
                det.safety = None;
                det.quality.safety = Some(withhold_axis(det.quality.safety.as_ref()));
            } else if let Some(ax) = det.quality.safety.as_mut() {
                clamp_axis_release(ax, self.safety);
            }
        }

        // Remove empty inline timeline if everything inside was stripped.
        if out_inc.timeline.as_ref().is_some_and(Vec::is_empty) {
            out_inc.timeline = None;
        }

        Some((out_inc, out_det))
    }

    /// Projects a complete feed (filtering incidents and pruning orphaned
    /// `agencies[]` directory entries so excluded calls never leak agency IDs).
    pub fn project_feed(&self, feed: &IncidentFeed) -> IncidentFeed {
        let mut out = feed.clone();
        out.incidents = feed
            .incidents
            .iter()
            .filter_map(|inc| self.project_incident(inc, None).map(|(p, _)| p))
            .collect();
        prune_orphaned_agencies(&mut out);
        out
    }

    /// Verifies that an already-serialized [`IncidentFeed`] complies with this
    /// policy AND with any upstream `withheld` quality declarations on the
    /// document itself (matching [`Self::project_incident`] so Direct serving
    /// can never release withheld content under a permissive local policy).
    pub fn verify_feed(&self, feed: &IncidentFeed) -> Result<(), PolicyViolation> {
        let mut violations = Vec::new();

        for inc in &feed.incidents {
            if !self.is_incident_eligible(inc) {
                violations.push(format!(
                    "incident {:?} (type {:?}) is excluded by disclosure policy",
                    inc.id, inc.incident_type.local
                ));
            }
            if !self.radio_channel {
                if inc.radio_channel.is_some() {
                    violations.push(format!(
                        "incident {:?} exposes radioChannel while radio_channel=false",
                        inc.id
                    ));
                }
                if inc
                    .serving_agencies
                    .iter()
                    .any(|sa| sa.radio_channel.is_some())
                {
                    violations.push(format!(
                        "incident {:?} exposes servingAgencies[].radioChannel while radio_channel=false",
                        inc.id
                    ));
                }
            }

            let units_withheld = self.units == Release::Withheld
                || inc
                    .quality
                    .units
                    .as_ref()
                    .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
            let notes_withheld = self.notes == Release::Withheld
                || inc
                    .quality
                    .notes
                    .as_ref()
                    .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
            let unit_history_withheld = units_withheld
                || self.unit_history == Release::Withheld
                || inc
                    .quality
                    .unit_history
                    .as_ref()
                    .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
            let safety_withheld = self.safety == Release::Withheld
                || inc
                    .quality
                    .safety
                    .as_ref()
                    .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);

            if units_withheld {
                if inc.units.is_some() {
                    violations.push(format!(
                        "incident {:?} exposes units while units=withheld",
                        inc.id
                    ));
                }
                if inc.timeline.as_deref().unwrap_or(&[]).iter().any(|ev| {
                    ev.assignment_id.is_some()
                        || ev.unit_id.is_some()
                        || ev.callsign.is_some()
                        || ev.status.is_some()
                }) {
                    violations.push(format!(
                        "incident {:?} exposes unit identity/status fields on inline timeline while units=withheld",
                        inc.id
                    ));
                }
                if self.units == Release::Withheld
                    && inc.quality.units.as_ref().map(|q| q.disclosure)
                        != Some(DisclosureLevel::Withheld)
                {
                    violations.push(format!(
                        "incident {:?} must declare quality.units.disclosure=\"withheld\"",
                        inc.id
                    ));
                }
            }
            if notes_withheld {
                if inc.timeline.as_deref().unwrap_or(&[]).iter().any(|ev| {
                    matches!(ev.kind, TimelineKind::Remark | TimelineKind::IncidentStatus)
                        || ev.text.is_some()
                        || ev.author.is_some()
                        || ev.completeness.is_some()
                        || ev.incident_status.is_some()
                }) {
                    violations.push(format!(
                        "incident {:?} exposes inline remarks/text/author while notes=withheld",
                        inc.id
                    ));
                }
                if self.notes == Release::Withheld
                    && inc.quality.notes.as_ref().map(|q| q.disclosure)
                        != Some(DisclosureLevel::Withheld)
                {
                    violations.push(format!(
                        "incident {:?} must declare quality.notes.disclosure=\"withheld\"",
                        inc.id
                    ));
                }
            }
            if unit_history_withheld {
                if inc.timeline.as_deref().unwrap_or(&[]).iter().any(|ev| {
                    ev.kind == TimelineKind::UnitStatus
                        || ev.assignment_id.is_some()
                        || ev.unit_id.is_some()
                        || ev.callsign.is_some()
                        || ev.status.is_some()
                }) {
                    violations.push(format!(
                        "incident {:?} exposes inline unit_status/unit fields while unit_history=withheld",
                        inc.id
                    ));
                }
                if (self.units == Release::Withheld || self.unit_history == Release::Withheld)
                    && inc.quality.unit_history.as_ref().map(|q| q.disclosure)
                        != Some(DisclosureLevel::Withheld)
                {
                    violations.push(format!(
                        "incident {:?} must declare quality.unitHistory.disclosure=\"withheld\"",
                        inc.id
                    ));
                }
            }
            if safety_withheld {
                if inc.safety_report_available.is_some() {
                    violations.push(format!(
                        "incident {:?} exposes safetyReportAvailable while safety=withheld",
                        inc.id
                    ));
                }
                if self.safety == Release::Withheld
                    && inc.quality.safety.as_ref().map(|q| q.disclosure)
                        != Some(DisclosureLevel::Withheld)
                {
                    violations.push(format!(
                        "incident {:?} must declare quality.safety.disclosure=\"withheld\"",
                        inc.id
                    ));
                }
            }
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(PolicyViolation { violations })
        }
    }

    /// Verifies that an [`IncidentDetail`] complies with this policy AND with
    /// any upstream `withheld` quality declarations on the detail itself.
    pub fn verify_detail(&self, det: &IncidentDetail) -> Result<(), PolicyViolation> {
        let mut violations = Vec::new();
        let units_withheld = self.units == Release::Withheld
            || det
                .quality
                .units
                .as_ref()
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        let notes_withheld = self.notes == Release::Withheld
            || det
                .quality
                .notes
                .as_ref()
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        let unit_history_withheld = units_withheld
            || self.unit_history == Release::Withheld
            || det
                .quality
                .unit_history
                .as_ref()
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);
        let safety_withheld = self.safety == Release::Withheld
            || det
                .quality
                .safety
                .as_ref()
                .is_some_and(|q| q.disclosure == DisclosureLevel::Withheld);

        if units_withheld
            && det.timeline.iter().any(|ev| {
                ev.assignment_id.is_some()
                    || ev.unit_id.is_some()
                    || ev.callsign.is_some()
                    || ev.status.is_some()
            })
        {
            violations.push(format!(
                "detail {:?} exposes unit identity/status fields on timeline while units=withheld",
                det.id
            ));
        }
        if notes_withheld {
            if det.timeline.iter().any(|ev| {
                matches!(ev.kind, TimelineKind::Remark | TimelineKind::IncidentStatus)
                    || ev.text.is_some()
                    || ev.author.is_some()
                    || ev.completeness.is_some()
                    || ev.incident_status.is_some()
            }) {
                violations.push(format!(
                    "detail {:?} exposes remark/incident_status/text/author fields while notes=withheld",
                    det.id
                ));
            }
            if self.notes == Release::Withheld
                && det.quality.notes.as_ref().map(|q| q.disclosure)
                    != Some(DisclosureLevel::Withheld)
            {
                violations.push(format!(
                    "detail {:?} must declare quality.notes.disclosure=\"withheld\"",
                    det.id
                ));
            }
        }
        if unit_history_withheld {
            if det.timeline.iter().any(|ev| {
                ev.kind == TimelineKind::UnitStatus
                    || ev.assignment_id.is_some()
                    || ev.unit_id.is_some()
                    || ev.callsign.is_some()
                    || ev.status.is_some()
            }) {
                violations.push(format!(
                    "detail {:?} exposes unit_status/unit fields while unit_history=withheld",
                    det.id
                ));
            }
            if (self.units == Release::Withheld || self.unit_history == Release::Withheld)
                && det.quality.unit_history.as_ref().map(|q| q.disclosure)
                    != Some(DisclosureLevel::Withheld)
            {
                violations.push(format!(
                    "detail {:?} must declare quality.unitHistory.disclosure=\"withheld\"",
                    det.id
                ));
            }
        }
        if safety_withheld {
            if det
                .safety
                .as_ref()
                .is_some_and(|s| !s.reports.is_empty() || self.safety == Release::Withheld)
            {
                violations.push(format!(
                    "detail {:?} exposes safety reports while safety=withheld",
                    det.id
                ));
            }
            if self.safety == Release::Withheld
                && det.quality.safety.as_ref().map(|q| q.disclosure)
                    != Some(DisclosureLevel::Withheld)
            {
                violations.push(format!(
                    "detail {:?} must declare quality.safety.disclosure=\"withheld\"",
                    det.id
                ));
            }
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(PolicyViolation { violations })
        }
    }
}

/// Removes agency directory entries not referenced by any surviving incident
/// or the feed's own `agency`.
pub fn prune_orphaned_agencies(feed: &mut IncidentFeed) {
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    referenced.insert(feed.agency.clone());
    for inc in &feed.incidents {
        for sa in &inc.serving_agencies {
            referenced.insert(sa.agency.clone());
        }
        if let Some(units) = &inc.units {
            for u in units {
                referenced.insert(u.agency.clone());
            }
        }
        for d in &inc.dispositions {
            if let Some(ag) = &d.agency {
                referenced.insert(ag.clone());
            }
        }
        if let Some(tl) = &inc.timeline {
            for ev in tl {
                if let Some(ag) = &ev.agency {
                    referenced.insert(ag.clone());
                }
            }
        }
    }
    feed.agencies.retain(|entry| referenced.contains(&entry.id));
}

fn withhold_axis(upstream: Option<&QualityAxis>) -> QualityAxis {
    QualityAxis {
        capture: upstream.map_or(CaptureLevel::Unknown, |a| a.capture),
        disclosure: DisclosureLevel::Withheld,
        reasons: vec!["policy_redacted".to_owned()],
    }
}

fn clamp_axis_release(ax: &mut QualityAxis, release: Release) {
    let max_disc = release.max_disclosure();
    if ax.disclosure.rank() > max_disc.rank() {
        ax.disclosure = max_disc;
    }
}

fn strip_timeline_kinds(tl: Option<&mut Vec<crate::model::TimelineEvent>>, kinds: &[TimelineKind]) {
    if let Some(vec) = tl {
        strip_vec_kinds(vec, kinds);
    }
}

fn strip_vec_kinds(vec: &mut Vec<crate::model::TimelineEvent>, kinds: &[TimelineKind]) {
    vec.retain(|ev| !kinds.contains(&ev.kind));
}

fn scrub_timeline_unit_identity_fields(tl: Option<&mut Vec<crate::model::TimelineEvent>>) {
    if let Some(vec) = tl {
        scrub_vec_unit_identity_fields(vec);
    }
}

fn scrub_vec_unit_identity_fields(vec: &mut [crate::model::TimelineEvent]) {
    for ev in vec {
        ev.assignment_id = None;
        ev.unit_id = None;
        ev.callsign = None;
        ev.status = None;
    }
}

fn scrub_timeline_unit_status_fields(tl: Option<&mut Vec<crate::model::TimelineEvent>>) {
    if let Some(vec) = tl {
        scrub_vec_unit_status_fields(vec);
    }
}

fn scrub_vec_unit_status_fields(vec: &mut [crate::model::TimelineEvent]) {
    for ev in vec {
        ev.assignment_id = None;
        ev.unit_id = None;
        ev.callsign = None;
        ev.status = None;
    }
}

fn scrub_timeline_note_fields(tl: Option<&mut Vec<crate::model::TimelineEvent>>) {
    if let Some(vec) = tl {
        scrub_vec_note_fields(vec);
    }
}

fn scrub_vec_note_fields(vec: &mut [crate::model::TimelineEvent]) {
    for ev in vec {
        ev.text = None;
        ev.author = None;
        ev.completeness = None;
        ev.incident_status = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AgencyEntry, CommonMapping, IncidentStatus, IncidentType, Location, QualityMap, QueueState,
        ServingAgency, SourceInfo, SourceMode, TimelineEvent, UnitAssignment, UnitKind, UnitStatus,
    };
    use time::OffsetDateTime;

    fn sample_feed() -> IncidentFeed {
        let now = OffsetDateTime::UNIX_EPOCH;
        IncidentFeed {
            version: "0.1".into(),
            kind: crate::model::FeedKind::Incidents,
            publisher: "cad.harlow.example".into(),
            agency: "harlow.example".into(),
            agencies: vec![
                AgencyEntry {
                    id: "riverbendfire.example".into(),
                    name: "Riverbend Fire".into(),
                    external_ids: vec![],
                },
                AgencyEntry {
                    id: "harlowpd.example".into(),
                    name: "Harlow PD".into(),
                    external_ids: vec![],
                },
            ],
            feed: "test-feed".into(),
            generation: "g1".into(),
            sequence: 1,
            published_at: now,
            registries: Default::default(),
            mapping_revision: None,
            source: SourceInfo {
                mode: SourceMode::Roster,
                closures: Some(crate::model::ClosureCapability::Explicit),
                coverage: crate::model::Coverage::Complete,
                verified_at: Some(now),
                last_observation_at: None,
            },
            critical_extensions: vec![],
            incidents: vec![
                Incident {
                    id: "fire-1".into(),
                    number: Some("F-1".into()),
                    tracking_id: None,
                    revision: 1,
                    detail_revision: Some(1),
                    opened_at: Some(now),
                    updated_at: Some(now),
                    incident_type: IncidentType {
                        local: "STRF".into(),
                        text: Some("STRUCTURE FIRE".into()),
                        common: CommonMapping::Mapped("FSTRU".into()),
                    },
                    status: IncidentStatus {
                        local: "ONS".into(),
                        common: vec!["Active".into()],
                        queue: QueueState::Working,
                        unmapped: None,
                    },
                    priority: None,
                    disciplines: Some(vec![Discipline::Fire]),
                    serving_agencies: vec![ServingAgency {
                        agency: "riverbendfire.example".into(),
                        discipline: Some(Discipline::Fire),
                        beat: None,
                        dispatch_group: None,
                        radio_channel: Some("TAC-3".into()),
                    }],
                    radio_channel: Some("TAC-3".into()),
                    location: Location {
                        text: Some("418 N Granary St".into()),
                        ..Default::default()
                    },
                    units: Some(vec![UnitAssignment {
                        assignment_id: "a1".into(),
                        agency: "riverbendfire.example".into(),
                        id: "e41".into(),
                        callsign: "E41".into(),
                        kind: UnitKind {
                            local: "ENG".into(),
                            common: CommonMapping::Omitted,
                        },
                        status: UnitStatus {
                            local: "ONS".into(),
                            primary: CommonMapping::Mapped("Active".into()),
                            secondary: vec!["OnScene".into()],
                        },
                        active: true,
                        dispatched_at: Some(now),
                        status_at: Some(now),
                    }]),
                    dispositions: vec![],
                    timeline: Some(vec![
                        TimelineEvent {
                            id: "n1".into(),
                            kind: TimelineKind::Remark,
                            at: Some(now),
                            sequence: Some(1),
                            agency: None,
                            author: None,
                            assignment_id: None,
                            unit_id: None,
                            callsign: None,
                            status: None,
                            incident_status: None,
                            text: Some("Sensitive remark".into()),
                            completeness: None,
                            system: None,
                            provenance: None,
                        },
                        TimelineEvent {
                            id: "u1".into(),
                            kind: TimelineKind::UnitStatus,
                            at: Some(now),
                            sequence: Some(2),
                            agency: None,
                            author: None,
                            assignment_id: Some("a1".into()),
                            unit_id: Some("e41".into()),
                            callsign: Some("E41".into()),
                            status: Some(UnitStatus {
                                local: "ONS".into(),
                                primary: CommonMapping::Mapped("Active".into()),
                                secondary: vec!["OnScene".into()],
                            }),
                            incident_status: None,
                            text: None,
                            completeness: None,
                            system: None,
                            provenance: None,
                        },
                    ]),
                    safety_report_available: Some(true),
                    quality: QualityMap {
                        units: Some(QualityAxis {
                            capture: CaptureLevel::Complete,
                            disclosure: DisclosureLevel::Full,
                            reasons: vec![],
                        }),
                        notes: Some(QualityAxis {
                            capture: CaptureLevel::Complete,
                            disclosure: DisclosureLevel::Full,
                            reasons: vec![],
                        }),
                        unit_history: Some(QualityAxis {
                            capture: CaptureLevel::Complete,
                            disclosure: DisclosureLevel::Full,
                            reasons: vec![],
                        }),
                        safety: Some(QualityAxis {
                            capture: CaptureLevel::Complete,
                            disclosure: DisclosureLevel::Full,
                            reasons: vec![],
                        }),
                        ..Default::default()
                    },
                    critical_extensions: vec![],
                    extensions: Default::default(),
                },
                Incident {
                    id: "pd-1".into(),
                    number: Some("P-1".into()),
                    tracking_id: None,
                    revision: 1,
                    detail_revision: None,
                    opened_at: Some(now),
                    updated_at: Some(now),
                    incident_type: IncidentType {
                        local: "RESTRICTED".into(),
                        text: None,
                        common: CommonMapping::Unmapped,
                    },
                    status: IncidentStatus {
                        local: "ONS".into(),
                        common: vec![],
                        queue: QueueState::Working,
                        unmapped: None,
                    },
                    priority: None,
                    disciplines: Some(vec![Discipline::Police]),
                    serving_agencies: vec![ServingAgency {
                        agency: "harlowpd.example".into(),
                        discipline: Some(Discipline::Police),
                        beat: None,
                        dispatch_group: None,
                        radio_channel: None,
                    }],
                    radio_channel: None,
                    location: Location {
                        text: Some("100 Main St".into()),
                        ..Default::default()
                    },
                    units: None,
                    dispositions: vec![],
                    timeline: None,
                    safety_report_available: None,
                    quality: QualityMap::default(),
                    critical_extensions: vec![],
                    extensions: Default::default(),
                },
            ],
            extensions: Default::default(),
        }
    }

    #[test]
    fn conservative_default_policy_strips_sensitive_domains_and_passes_self_verification() {
        let feed = sample_feed();
        let policy = DisclosurePolicy {
            allowed_disciplines: Some(BTreeSet::from([Discipline::Fire])),
            exclude_local_types: BTreeSet::from(["RESTRICTED".into()]),
            ..Default::default()
        };

        let projected = policy.project_feed(&feed);
        assert_eq!(projected.incidents.len(), 1);
        assert_eq!(projected.incidents[0].id, "fire-1");
        assert!(projected.incidents[0].units.is_none());
        assert!(projected.incidents[0].radio_channel.is_none());
        assert!(
            projected.incidents[0].serving_agencies[0]
                .radio_channel
                .is_none()
        );
        assert!(projected.incidents[0].timeline.is_none());
        assert!(projected.incidents[0].safety_report_available.is_none());
        // Orphaned Harlow PD agency entry must be pruned!
        assert_eq!(projected.agencies.len(), 1);
        assert_eq!(projected.agencies[0].id, "riverbendfire.example");

        policy
            .verify_feed(&projected)
            .expect("projected feed satisfies policy");
        assert!(
            policy.verify_feed(&feed).is_err(),
            "unprojected feed must fail policy verification"
        );
    }

    #[test]
    fn withholding_units_scrubs_and_rejects_unit_fields_on_surviving_remarks() {
        let mut feed = sample_feed();
        // Attach unit identity and status directly onto a Remark event.
        if let Some(tl) = feed.incidents[0].timeline.as_mut() {
            tl[0].assignment_id = Some("a1".into());
            tl[0].unit_id = Some("e41".into());
            tl[0].callsign = Some("E41".into());
            tl[0].status = Some(UnitStatus {
                local: "ONS".into(),
                primary: CommonMapping::Mapped("Active".into()),
                secondary: vec!["OnScene".into()],
            });
        }
        let policy = DisclosurePolicy {
            notes: Release::Full,
            units: Release::Withheld,
            unit_history: Release::Full,
            safety: Release::Withheld,
            radio_channel: false,
            allowed_disciplines: Some(BTreeSet::from([Discipline::Fire])),
            exclude_local_types: BTreeSet::new(),
        };

        let projected = policy.project_feed(&feed);
        let remark = &projected.incidents[0].timeline.as_ref().expect("tl")[0];
        assert_eq!(remark.kind, TimelineKind::Remark);
        assert!(remark.assignment_id.is_none());
        assert!(remark.unit_id.is_none());
        assert!(remark.callsign.is_none());
        assert!(remark.status.is_none());
        policy.verify_feed(&projected).expect("scrubbed passes");

        // Re-injecting callsign onto the remark MUST fail verify_feed and verify_detail!
        let mut leaked_feed = projected.clone();
        leaked_feed.incidents[0]
            .timeline
            .as_mut()
            .expect("timeline")[0]
            .callsign = Some("E41".into());
        assert!(policy.verify_feed(&leaked_feed).is_err());

        let leaked_detail = IncidentDetail {
            version: "0.1".into(),
            kind: "incident_detail".into(),
            publisher: "cad.harlow.example".into(),
            feed: "test-feed".into(),
            id: "fire-1".into(),
            revision: 1,
            detail_revision: 1,
            published_at: OffsetDateTime::UNIX_EPOCH,
            quality: projected.incidents[0].quality.clone(),
            timeline: leaked_feed.incidents[0].timeline.clone().expect("timeline"),
            safety: None,
            critical_extensions: vec![],
            extensions: Default::default(),
        };
        assert!(policy.verify_detail(&leaked_detail).is_err());

        // R3-5: Withholding notes while allowing unit_history MUST scrub `author`
        // from surviving UnitStatus events so publisher output always passes
        // `detail_contains_prohibited_withheld_content`, and withholding
        // unit_history while allowing units+notes MUST scrub unit identity fields
        // from surviving Remark events!
        let mut unit_ev = leaked_detail.timeline[0].clone();
        unit_ev.kind = TimelineKind::UnitStatus;
        unit_ev.author = Some("disp-01".into());
        unit_ev.text = None;
        let full_quality = QualityMap {
            notes: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Full,
                reasons: vec![],
            }),
            unit_history: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Full,
                reasons: vec![],
            }),
            units: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Full,
                reasons: vec![],
            }),
            safety: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Full,
                reasons: vec![],
            }),
            ..Default::default()
        };
        let src_detail = IncidentDetail {
            quality: full_quality,
            timeline: vec![leaked_detail.timeline[0].clone(), unit_ev],
            ..leaked_detail.clone()
        };
        let notes_withheld_pol = DisclosurePolicy {
            notes: Release::Withheld,
            units: Release::Full,
            unit_history: Release::Full,
            safety: Release::Withheld,
            radio_channel: false,
            allowed_disciplines: Some(BTreeSet::from([Discipline::Fire])),
            exclude_local_types: BTreeSet::new(),
        };
        let (p_inc, p_det) = notes_withheld_pol
            .project_incident(&feed.incidents[0], Some(&src_detail))
            .expect("projected");
        let p_det = p_det.expect("detail");
        assert_eq!(p_det.timeline.len(), 1);
        assert_eq!(p_det.timeline[0].kind, TimelineKind::UnitStatus);
        assert!(p_det.timeline.iter().all(|ev| ev.author.is_none()));
        notes_withheld_pol
            .verify_detail(&p_det)
            .expect("notes-withheld detail valid");
        assert!(
            !crate::receiver::detail_contains_prohibited_withheld_content(&p_inc, &p_det),
            "publisher-projected notes-withheld detail must pass receiver/Direct detail guard"
        );

        let uh_withheld_pol = DisclosurePolicy {
            notes: Release::Full,
            units: Release::Full,
            unit_history: Release::Withheld,
            safety: Release::Withheld,
            radio_channel: false,
            allowed_disciplines: Some(BTreeSet::from([Discipline::Fire])),
            exclude_local_types: BTreeSet::new(),
        };
        let (u_inc, u_det) = uh_withheld_pol
            .project_incident(&feed.incidents[0], Some(&src_detail))
            .expect("projected");
        let u_det = u_det.expect("detail");
        assert!(u_det.timeline.iter().all(|ev| {
            ev.assignment_id.is_none()
                && ev.unit_id.is_none()
                && ev.callsign.is_none()
                && ev.status.is_none()
        }));
        uh_withheld_pol
            .verify_detail(&u_det)
            .expect("uh-withheld detail valid");
        assert!(
            !crate::receiver::detail_contains_prohibited_withheld_content(&u_inc, &u_det),
            "publisher-projected unit_history-withheld detail must pass receiver/Direct detail guard"
        );

        // R4-1: Permissive local policy MUST still reject upstream-withheld
        // domains that retain prohibited inline/detail content, and projecting
        // them scrubs the prohibited content so verification passes!
        let permissive = DisclosurePolicy {
            notes: Release::Full,
            units: Release::Full,
            unit_history: Release::Full,
            safety: Release::Full,
            radio_channel: true,
            allowed_disciplines: None,
            exclude_local_types: BTreeSet::new(),
        };
        let withheld_ax = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Withheld,
            reasons: vec!["upstream_withheld".into()],
        });

        // Upstream units=withheld with callsign retained on inline remark -> MUST fail verify_feed!
        let mut upstream_units_feed = sample_feed();
        upstream_units_feed.incidents[0].units = None;
        upstream_units_feed.incidents[0].quality.units = withheld_ax.clone();
        upstream_units_feed.incidents[0]
            .timeline
            .as_mut()
            .expect("tl")[0]
            .callsign = Some("E41".into());
        assert!(
            permissive.verify_feed(&upstream_units_feed).is_err(),
            "R4-1: permissive policy must reject upstream units=withheld retaining inline callsign"
        );
        let scrubbed_units = permissive.project_feed(&upstream_units_feed);
        permissive
            .verify_feed(&scrubbed_units)
            .expect("project_feed scrubs upstream-withheld units fields");

        // Upstream notes=withheld with inline remark -> MUST fail verify_feed!
        let mut upstream_notes_feed = sample_feed();
        upstream_notes_feed.incidents[0].quality.notes = withheld_ax.clone();
        assert!(
            permissive.verify_feed(&upstream_notes_feed).is_err(),
            "R4-1: permissive policy must reject upstream notes=withheld retaining inline remark"
        );

        // Upstream unitHistory=withheld with UnitStatus on inline timeline -> MUST fail verify_feed!
        let mut upstream_uh_feed = sample_feed();
        upstream_uh_feed.incidents[0].quality.unit_history = withheld_ax.clone();
        assert!(
            permissive.verify_feed(&upstream_uh_feed).is_err(),
            "R4-1: permissive policy must reject upstream unitHistory=withheld retaining unit_status"
        );

        // Upstream notes=withheld on detail carrying remark -> MUST fail verify_detail!
        let mut upstream_notes_det = src_detail.clone();
        upstream_notes_det.quality.notes = withheld_ax.clone();
        assert!(
            permissive.verify_detail(&upstream_notes_det).is_err(),
            "R4-1: permissive policy must reject upstream notes=withheld detail carrying remark"
        );

        // R5-1: Upstream units=withheld on detail with unitHistory=full retaining
        // callsign on a remark -> MUST fail verify_detail, and project_incident
        // must scrub the unit fields so verify_detail passes!
        let mut upstream_units_det = src_detail;
        upstream_units_det.quality.units = withheld_ax;
        upstream_units_det.quality.unit_history = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Full,
            reasons: vec![],
        });
        assert!(
            permissive.verify_detail(&upstream_units_det).is_err(),
            "R5-1: permissive policy must reject detail with quality.units=withheld retaining callsign on remark"
        );
        let (proj_inc, proj_det) = permissive
            .project_incident(&feed.incidents[0], Some(&upstream_units_det))
            .expect("projected");
        let proj_det = proj_det.expect("projected detail");
        assert!(
            proj_det.timeline.iter().all(|ev| {
                ev.kind != TimelineKind::UnitStatus
                    && ev.assignment_id.is_none()
                    && ev.unit_id.is_none()
                    && ev.callsign.is_none()
                    && ev.status.is_none()
            }),
            "R5-1: project_incident must scrub unit fields and unit_status when detail quality.units=withheld"
        );
        permissive
            .verify_detail(&proj_det)
            .expect("R5-1: projected detail with detail-level units=withheld passes verify_detail");
        assert!(
            !crate::receiver::detail_contains_prohibited_withheld_content(&proj_inc, &proj_det),
            "R5-1: projected detail must satisfy receiver/Direct detail guard"
        );
    }
}
