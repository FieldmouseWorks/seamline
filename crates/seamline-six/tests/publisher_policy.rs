//! Milestone 2.3 tests: durable publisher state, two differently authorized
//! recipient projections from identical source data, policy-change revision
//! bumps, generation reset staging, and roster batch validation.

use std::collections::{BTreeMap, BTreeSet};

use seamline_six::{
    AgencyEntry, ApplyOutcome, CanonicalIncident, CanonicalRosterBatch, CaptureLevel,
    ClosureCapability, CommonMapping, Discipline, DisclosureLevel, DisclosurePolicy, Incident,
    IncidentDetail, IncidentKey, IncidentStatus, IncidentType, Location, PublisherError,
    PublisherStore, QualityAxis, QualityMap, QueueState, ReceiverConfig, ReceiverEngine, Release,
    ServingAgency, TimelineEvent, TimelineKind,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

fn make_canonical(
    source_id: &str,
    source_revision: i64,
    local_type: &str,
    common_type: Option<&str>,
    queue: QueueState,
    disciplines: Vec<Discipline>,
    note: &str,
) -> CanonicalIncident {
    let now = OffsetDateTime::parse("2026-12-03T18:00:00Z", &Rfc3339).expect("ts");
    let tl = vec![TimelineEvent {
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
        text: Some(note.into()),
        completeness: None,
        system: None,
        provenance: None,
    }];
    let inc = Incident {
        id: source_id.into(),
        number: Some(format!("NUM-{source_id}")),
        tracking_id: None,
        revision: 1,
        detail_revision: Some(1),
        opened_at: Some(now),
        updated_at: Some(now),
        incident_type: IncidentType {
            local: local_type.into(),
            text: Some(local_type.into()),
            common: match common_type {
                Some(c) => CommonMapping::Mapped(c.into()),
                None => CommonMapping::Unmapped,
            },
        },
        status: IncidentStatus {
            local: "ONS".into(),
            common: vec!["Active".into()],
            queue,
            unmapped: None,
        },
        priority: None,
        disciplines: Some(disciplines),
        serving_agencies: vec![ServingAgency {
            agency: "riverbendfire.example".into(),
            discipline: Some(Discipline::Fire),
            beat: None,
            dispatch_group: None,
            radio_channel: Some("TAC-3".into()),
        }],
        radio_channel: Some("TAC-3".into()),
        location: Location {
            text: Some("418 N Granary St, Riverbend, KS".into()),
            ..Default::default()
        },
        units: None,
        dispositions: vec![],
        timeline: Some(tl.clone()),
        safety_report_available: None,
        quality: QualityMap {
            units: Some(QualityAxis {
                capture: CaptureLevel::Unknown,
                disclosure: DisclosureLevel::Unknown,
                reasons: vec!["source_missing_assignment_identity".into()],
            }),
            notes: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Full,
                reasons: vec![],
            }),
            ..Default::default()
        },
        critical_extensions: vec![],
        extensions: Default::default(),
    };
    let det = IncidentDetail {
        version: "0.1".into(),
        kind: "incident_detail".into(),
        publisher: "cad.harlow.example".into(),
        feed: "unassigned".into(),
        id: source_id.into(),
        revision: 1,
        detail_revision: 1,
        published_at: now,
        quality: QualityMap {
            notes: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Full,
                reasons: vec![],
            }),
            ..Default::default()
        },
        timeline: tl,
        safety: None,
        critical_extensions: vec![],
        extensions: Default::default(),
    };
    let mut registries = BTreeMap::new();
    registries.insert("incidentType".into(), "nena:sta021.1b:3.2".into());
    registries.insert("incidentStatus".into(), "nena:sta021.1b:3.3".into());
    CanonicalIncident {
        source_id: source_id.into(),
        source_revision,
        incident: inc,
        detail: Some(det),
        agencies: vec![AgencyEntry {
            id: "riverbendfire.example".into(),
            name: "Riverbend Fire".into(),
            external_ids: vec![],
        }],
        registries,
        mapping_revision: Some("v1".into()),
    }
}

#[test]
fn two_recipient_feeds_project_differently_and_policy_tightening_advances_revisions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now = OffsetDateTime::parse("2026-12-03T18:05:00Z", &Rfc3339).expect("now");

    let fire_inc = make_canonical(
        "src-1",
        1,
        "STRF",
        Some("FSTRU"),
        QueueState::Working,
        vec![Discipline::Fire],
        "Smoke visible from roof",
    );
    let restricted_inc = make_canonical(
        "src-2",
        1,
        "SENSITIVE",
        None,
        QueueState::Working,
        vec![Discipline::Police],
        "Tactical info",
    );

    // Full PSAP feed sees both incidents, notes, and radio channel.
    let psap_policy = DisclosurePolicy {
        notes: Release::Full,
        unit_history: Release::Full,
        safety: Release::Full,
        units: Release::Full,
        radio_channel: true,
        allowed_disciplines: None,
        exclude_local_types: BTreeSet::new(),
    };
    let mut psap_store = PublisherStore::open(
        dir.path(),
        "cad.harlow.example",
        "harlow.example",
        "peer-psap",
    )
    .expect("open psap");
    let batch1 = CanonicalRosterBatch {
        batch_revision: 1,
        verified_at: now,
        closures: ClosureCapability::Explicit,
        agencies: fire_inc.agencies.clone(),
        registries: fire_inc.registries.clone(),
        mapping_revision: Some("v1".into()),
        incidents: vec![fire_inc.clone(), restricted_inc.clone()],
    };
    let psap_res = psap_store
        .publish_roster_batch(batch1.clone(), &psap_policy, now, None, None)
        .expect("publish psap");
    assert_eq!(psap_res.feed.incidents.len(), 2);
    assert_eq!(psap_res.feed.sequence, 0);
    assert!(
        psap_res
            .feed
            .incidents
            .iter()
            .any(|i| i.radio_channel.is_some())
    );

    // Allied fire-only partner sees ONLY fire_inc with notes/radio stripped.
    let partner_policy = DisclosurePolicy {
        notes: Release::Withheld,
        unit_history: Release::Withheld,
        safety: Release::Withheld,
        units: Release::Withheld,
        radio_channel: false,
        allowed_disciplines: Some(BTreeSet::from([Discipline::Fire])),
        exclude_local_types: BTreeSet::from(["SENSITIVE".to_owned()]),
    };
    let mut partner_store = PublisherStore::open(
        dir.path(),
        "cad.harlow.example",
        "harlow.example",
        "allied-fire",
    )
    .expect("open partner");
    let partner_res = partner_store
        .publish_roster_batch(batch1, &partner_policy, now, None, None)
        .expect("publish partner");
    assert_eq!(partner_res.feed.incidents.len(), 1);
    let p_inc = &partner_res.feed.incidents[0];
    // Canonical (publisher, id) MUST match across differently authorized recipient feeds!
    let psap_fire_inc = psap_res
        .feed
        .incidents
        .iter()
        .find(|i| i.number.as_deref() == Some("NUM-src-1"))
        .expect("fire inc on psap feed");
    assert_eq!(p_inc.id, psap_fire_inc.id);
    assert!(p_inc.radio_channel.is_none());
    assert!(p_inc.timeline.is_none());
    assert_eq!(
        p_inc.quality.notes.as_ref().map(|q| q.disclosure),
        Some(DisclosureLevel::Withheld)
    );

    // Policy tightening on peer-psap (same sourceRevision=1, higher batchRevision=2)
    // MUST bump recipient revision and detailRevision independently!
    let mut tightened = psap_policy.clone();
    tightened.notes = Release::Withheld;
    let batch2 = CanonicalRosterBatch {
        batch_revision: 2,
        verified_at: now,
        closures: ClosureCapability::Explicit,
        agencies: fire_inc.agencies.clone(),
        registries: fire_inc.registries.clone(),
        mapping_revision: Some("v1".into()),
        incidents: vec![fire_inc.clone(), restricted_inc.clone()],
    };
    let psap_res2 = psap_store
        .publish_roster_batch(batch2, &tightened, now, None, None)
        .expect("publish tightened");
    assert_eq!(psap_res2.feed.sequence, 1);
    assert_eq!(psap_res2.feed.incidents[0].revision, 2);
    assert_eq!(psap_res2.feed.incidents[0].detail_revision, Some(2));
    assert!(psap_res2.feed.incidents[0].timeline.is_none());

    // Staging a new generation resets sequence to 0 while preserving stable six_id & revisions.
    let old_gen = psap_store.generation().to_owned();
    let old_id = psap_res2.feed.incidents[0].id.clone();
    let new_gen = psap_store.stage_new_generation().expect("stage gen");
    assert_ne!(old_gen, new_gen);
    let batch3 = CanonicalRosterBatch {
        batch_revision: 3,
        verified_at: now,
        closures: ClosureCapability::Explicit,
        agencies: fire_inc.agencies.clone(),
        registries: fire_inc.registries.clone(),
        mapping_revision: Some("v1".into()),
        incidents: vec![fire_inc, restricted_inc],
    };
    let psap_res3 = psap_store
        .publish_roster_batch(batch3, &tightened, now, None, None)
        .expect("publish reset");
    assert_eq!(psap_res3.feed.generation, new_gen);
    assert_eq!(psap_res3.feed.sequence, 0);
    assert_eq!(psap_res3.feed.incidents[0].id, old_id);
}

#[test]
fn publisher_rejects_holding_regression_stale_batches_and_preserves_observation_inventory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now = OffsetDateTime::parse("2026-12-03T18:10:00Z", &Rfc3339).expect("now");
    let policy = DisclosurePolicy::default();

    let mut store = PublisherStore::open(
        dir.path(),
        "cad.harlow.example",
        "harlow.example",
        "obs-feed",
    )
    .expect("open");

    let inc1 = make_canonical(
        "obs-1",
        1,
        "STRF",
        Some("FSTRU"),
        QueueState::Working,
        vec![Discipline::Fire],
        "first",
    );
    let inc2 = make_canonical(
        "obs-2",
        1,
        "MVAI",
        Some("MVA"),
        QueueState::Working,
        vec![Discipline::Fire],
        "second",
    );
    let r1 = store
        .publish_observation(inc1, &policy, now, None, None)
        .expect("obs 1");
    assert_eq!(r1.feed.incidents.len(), 1);
    let r2 = store
        .publish_observation(inc2, &policy, now, None, None)
        .expect("obs 2");
    // Bounded observation inventory retains both distinct incidents.
    assert_eq!(r2.feed.incidents.len(), 2);

    // Unsupported Holding regression on previously worked obs-1 MUST fail!
    let bad_hold = make_canonical(
        "obs-1",
        2,
        "STRF",
        Some("FSTRU"),
        QueueState::Holding,
        vec![Discipline::Fire],
        "regressed",
    );
    let err = store
        .publish_observation(bad_hold, &policy, now, None, None)
        .expect_err("holding regression must fail");
    assert!(matches!(err, PublisherError::HoldingRegression { .. }));

    // Empty complete roster batch is explicitly legitimate.
    let mut rstore = PublisherStore::open(
        dir.path(),
        "cad.harlow.example",
        "harlow.example",
        "roster-empty",
    )
    .expect("open roster");
    let empty_batch = CanonicalRosterBatch {
        batch_revision: 1,
        verified_at: now,
        closures: ClosureCapability::Explicit,
        agencies: vec![],
        registries: BTreeMap::new(),
        mapping_revision: None,
        incidents: vec![],
    };
    let res = rstore
        .publish_roster_batch(empty_batch, &policy, now, None, None)
        .expect("empty complete roster succeeds");
    assert!(res.feed.incidents.is_empty());
}

#[test]
fn observation_policy_tightening_and_loosening_recompute_revisions_for_retained_incidents() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now = OffsetDateTime::parse("2026-12-03T18:10:00Z", &Rfc3339).expect("now");
    let mut store = PublisherStore::open(
        dir.path(),
        "cad.harlow.example",
        "harlow.example",
        "obs-policy",
    )
    .expect("open");

    let permissive_fire_only = DisclosurePolicy {
        notes: Release::Full,
        unit_history: Release::Full,
        safety: Release::Full,
        units: Release::Full,
        radio_channel: true,
        allowed_disciplines: Some(BTreeSet::from([Discipline::Fire])),
        exclude_local_types: BTreeSet::new(),
    };

    // Publish obs-1 (fire, visible) and obs-pd (police, initially excluded).
    let obs1 = make_canonical(
        "obs-1",
        1,
        "STRF",
        Some("FSTRU"),
        QueueState::Working,
        vec![Discipline::Fire],
        "Sensitive first note",
    );
    let obs_pd = make_canonical(
        "obs-pd",
        1,
        "ASSAULT",
        Some("ASSAULT"),
        QueueState::Working,
        vec![Discipline::Police],
        "Police note",
    );
    let out_feed = dir.path().join("obs-feed.json");
    let details_dir = dir.path().join("details");

    let r1 = store
        .publish_observation(
            obs1,
            &permissive_fire_only,
            now,
            Some(&out_feed),
            Some(&details_dir),
        )
        .expect("obs1");
    assert_eq!(r1.feed.incidents.len(), 1);
    assert_eq!(r1.feed.incidents[0].revision, 1);
    assert_eq!(r1.feed.incidents[0].detail_revision, Some(1));
    let obs1_id = r1.feed.incidents[0].id.clone();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let feed_mode = std::fs::metadata(&out_feed)
            .expect("feed meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(feed_mode, 0o600, "published feed must use 0o600 mode");
        let det_mode = std::fs::metadata(details_dir.join(format!("{obs1_id}.json")))
            .expect("det meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(det_mode, 0o600, "published detail must use 0o600 mode");
    }

    let mut receiver = ReceiverEngine::new(ReceiverConfig::default());
    assert_eq!(
        receiver.apply_feed_bytes(&r1.feed_bytes, now),
        ApplyOutcome::Applied
    );
    let key1 = IncidentKey::new("cad.harlow.example", "obs-policy", &obs1_id);
    assert!(receiver.incident(&key1).expect("inc1").timeline.is_some());

    // Store excluded police observation (not emitted yet).
    let r_excl = store
        .publish_observation(obs_pd, &permissive_fire_only, now, None, None)
        .expect("obs_pd excluded");
    assert_eq!(r_excl.feed.incidents.len(), 1);

    // Now tighten notes to Withheld AND broaden allowed_disciplines to None while
    // publishing a completely different incident obs-2!
    let tightened_broad = DisclosurePolicy {
        notes: Release::Withheld,
        unit_history: Release::Withheld,
        safety: Release::Withheld,
        units: Release::Withheld,
        radio_channel: false,
        allowed_disciplines: None,
        exclude_local_types: BTreeSet::new(),
    };
    let obs2 = make_canonical(
        "obs-2",
        1,
        "MVAI",
        Some("MVA"),
        QueueState::Working,
        vec![Discipline::Fire],
        "Second incident note",
    );
    let r2 = store
        .publish_observation(obs2, &tightened_broad, now, None, None)
        .expect("obs2 with policy change");
    assert_eq!(r2.feed.incidents.len(), 3);

    // Retained obs-1 MUST have bumped BOTH revision and detailRevision, with notes stripped!
    let reprojected_1 = r2
        .feed
        .incidents
        .iter()
        .find(|i| i.id == obs1_id)
        .expect("obs1 present");
    assert_eq!(reprojected_1.revision, 2);
    assert_eq!(reprojected_1.detail_revision, Some(2));
    assert!(reprojected_1.timeline.is_none());

    // Previously excluded obs-pd MUST appear with revision=1 (never 0!).
    let revealed_pd = r2
        .feed
        .incidents
        .iter()
        .find(|i| i.number.as_deref() == Some("NUM-obs-pd"))
        .expect("obs_pd revealed");
    assert_eq!(revealed_pd.revision, 1);
    assert_eq!(revealed_pd.detail_revision, Some(1));

    // Receiver MUST accept the tightened redaction cleanly with ZERO protocol errors!
    assert_eq!(
        receiver.apply_feed_bytes(&r2.feed_bytes, now),
        ApplyOutcome::Applied
    );
    assert_eq!(receiver.protocol_errors(), 0);
    assert!(receiver.incident(&key1).expect("inc1").timeline.is_none());
}

#[test]
fn detail_only_and_roster_only_revision_independence_and_checkpoint_sync_on_output_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now = OffsetDateTime::parse("2026-12-03T18:15:00Z", &Rfc3339).expect("now");
    let policy = DisclosurePolicy {
        notes: Release::Full,
        unit_history: Release::Full,
        safety: Release::Full,
        units: Release::Full,
        radio_channel: true,
        allowed_disciplines: None,
        exclude_local_types: BTreeSet::new(),
    };
    let mut store = PublisherStore::open(
        dir.path(),
        "cad.harlow.example",
        "harlow.example",
        "rev-indep",
    )
    .expect("open");

    let base = make_canonical(
        "src-rev",
        1,
        "STRF",
        Some("FSTRU"),
        QueueState::Working,
        vec![Discipline::Fire],
        "Initial note",
    );
    let r1 = store
        .publish_roster_batch(
            CanonicalRosterBatch {
                batch_revision: 1,
                verified_at: now,
                closures: ClosureCapability::Explicit,
                agencies: base.agencies.clone(),
                registries: base.registries.clone(),
                mapping_revision: Some("v1".into()),
                incidents: vec![base.clone()],
            },
            &policy,
            now,
            None,
            None,
        )
        .expect("b1");
    assert_eq!(r1.feed.incidents[0].revision, 1);
    assert_eq!(r1.feed.incidents[0].detail_revision, Some(1));

    // 1. Roster-only change (location changed, detail unchanged) MUST bump incident
    //    revision to 2 while keeping detailRevision at 1!
    let mut roster_only = base.clone();
    roster_only.source_revision = 2;
    roster_only.incident.location.text = Some("500 Updated Ave".into());
    let r2 = store
        .publish_roster_batch(
            CanonicalRosterBatch {
                batch_revision: 2,
                verified_at: now,
                closures: ClosureCapability::Explicit,
                agencies: roster_only.agencies.clone(),
                registries: roster_only.registries.clone(),
                mapping_revision: Some("v1".into()),
                incidents: vec![roster_only.clone()],
            },
            &policy,
            now,
            None,
            None,
        )
        .expect("b2");
    assert_eq!(r2.feed.incidents[0].revision, 2);
    assert_eq!(r2.feed.incidents[0].detail_revision, Some(1));
    assert_eq!(r2.details[0].1.revision, 2);
    assert_eq!(r2.details[0].1.detail_revision, 1);

    // 2. Detail-only change (detail timeline updated, roster fields unchanged) MUST
    //    bump BOTH detailRevision (1->2) AND incident revision (2->3)!
    let mut detail_only = roster_only.clone();
    detail_only.source_revision = 3;
    if let Some(det) = detail_only.detail.as_mut() {
        det.timeline[0].text = Some("Updated detail-only remark".into());
    }
    let r3 = store
        .publish_roster_batch(
            CanonicalRosterBatch {
                batch_revision: 3,
                verified_at: now,
                closures: ClosureCapability::Explicit,
                agencies: detail_only.agencies.clone(),
                registries: detail_only.registries.clone(),
                mapping_revision: Some("v1".into()),
                incidents: vec![detail_only.clone()],
            },
            &policy,
            now,
            None,
            None,
        )
        .expect("b3");
    assert_eq!(r3.feed.incidents[0].detail_revision, Some(2));
    assert_eq!(r3.feed.incidents[0].revision, 3);
    assert_eq!(r3.details[0].1.revision, 3);
    assert_eq!(r3.details[0].1.detail_revision, 2);

    // 3. Output write failure AFTER checkpoint commit MUST still leave in-memory
    //    next_sequence synchronized with durable state (no sequence reuse!).
    let bad_out_dir = dir.path().join("is-a-directory");
    std::fs::create_dir_all(&bad_out_dir).expect("mkdir");
    let seq_before = store.next_sequence();
    let err = store
        .publish_roster_batch(
            CanonicalRosterBatch {
                batch_revision: 4,
                verified_at: now,
                closures: ClosureCapability::Explicit,
                agencies: detail_only.agencies.clone(),
                registries: detail_only.registries.clone(),
                mapping_revision: Some("v1".into()),
                incidents: vec![detail_only],
            },
            &policy,
            now,
            Some(&bad_out_dir),
            None,
        )
        .expect_err("writing feed over a directory must fail");
    assert!(matches!(err, PublisherError::Storage(_)));
    assert_eq!(
        store.next_sequence(),
        seq_before + 1,
        "live next_sequence must stay synced with committed checkpoint"
    );
}

#[test]
fn publisher_forbids_mixed_modes_guards_observation_withdrawal_and_separates_ledger_locks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now = OffsetDateTime::parse("2026-12-03T18:20:00Z", &Rfc3339).expect("now");
    let policy = DisclosurePolicy::default();

    // N5: Feed slug `ids-cad.harlow.example` MUST NOT collide with identity ledger
    // lock/file for publisher `cad.harlow.example`!
    let mut colliding_slug_store = PublisherStore::open(
        dir.path(),
        "cad.harlow.example",
        "harlow.example",
        "ids-cad.harlow.example",
    )
    .expect("open colliding slug");
    let inc1 = make_canonical(
        "mix-1",
        1,
        "STRF",
        Some("FSTRU"),
        QueueState::Working,
        vec![Discipline::Fire],
        "obs note",
    );
    colliding_slug_store
        .publish_observation(inc1.clone(), &policy, now, None, None)
        .expect("publish observation on ids-<publisher> slug without deadlock");

    // N1: Mixing roster publication into a durable observation feed MUST fail with ModeMismatch!
    let mix_err = colliding_slug_store
        .publish_roster_batch(
            CanonicalRosterBatch {
                batch_revision: 1,
                verified_at: now,
                closures: ClosureCapability::Explicit,
                agencies: inc1.agencies.clone(),
                registries: inc1.registries.clone(),
                mapping_revision: Some("v1".into()),
                incidents: vec![inc1.clone()],
            },
            &policy,
            now,
            None,
            None,
        )
        .expect_err("mixing observation and roster modes must fail");
    assert!(matches!(mix_err, PublisherError::ModeMismatch { .. }));

    // N4: Tightening exclude_local_types on a previously disclosed observation
    // MUST fail loudly with ObservationWithdrawalRequiresPurge instead of silently
    // omitting it from a partial observation feed!
    let mut exclude_strf = policy.clone();
    exclude_strf.exclude_local_types.insert("STRF".into());
    let inc2 = make_canonical(
        "mix-2",
        1,
        "MVAI",
        Some("MVA"),
        QueueState::Working,
        vec![Discipline::Fire],
        "second obs",
    );
    let withdraw_err = colliding_slug_store
        .publish_observation(inc2.clone(), &exclude_strf, now, None, None)
        .expect_err("silently withdrawing disclosed observation must fail");
    assert!(matches!(
        withdraw_err,
        PublisherError::ObservationWithdrawalRequiresPurge { .. }
    ));

    // After coordinated purge + new generation reset, publishing under the tighter
    // policy succeeds cleanly at sequence 0, and subsequent updates to the
    // already-purged excluded incident stay excluded without false alarms!
    let new_gen = colliding_slug_store
        .purge_observations_and_stage_new_generation()
        .expect("purge + stage gen");
    let after_purge = colliding_slug_store
        .publish_observation(inc2, &exclude_strf, now, None, None)
        .expect("publish after purge");
    assert_eq!(after_purge.feed.generation, new_gen);
    assert_eq!(after_purge.feed.sequence, 0);
    assert_eq!(after_purge.feed.incidents.len(), 1);

    let mut inc1_rev2 = inc1;
    inc1_rev2.source_revision = 2;
    let after_excluded_update = colliding_slug_store
        .publish_observation(inc1_rev2, &exclude_strf, now, None, None)
        .expect("post-purge update to excluded incident must not falsely fail");
    assert_eq!(after_excluded_update.feed.incidents.len(), 1);
}
