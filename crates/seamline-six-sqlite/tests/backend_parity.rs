//! Milestone 3.1 dual-backend parity & portability proof:
//! runs the exact same reconciliation, restart, CAS conflict, pending-export
//! recovery, retention sweep, exchange tombstone, and required/protective
//! transactional audit suites against BOTH `FsStore` and external `SqliteStore`,
//! plus SQLite-specific recipient-partitioned structured indexing and
//! transactional deletion proofs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use seamline_six::{
    ApplyOutcome, AuditError, AuditEvent, AuditFamily, AuditManager, AuditMode, AuditOperation,
    AuditOutbox, AuditOutboxLimits, AuditOutcome, AuditSink, BackendError, CanonicalIncident,
    CaptureLevel, ClosureCapability, CommitAudit, CommitReceipt, CommitVersion, CommonMapping,
    Coverage, Discipline, DisclosureLevel, DisclosurePolicy, DurableReceiver, ExchangeBackend,
    ExchangeHead, ExchangeHeadState, FeedKey, FeedKind, FleetResource, FsStore, IdentityRequest,
    IdentityScope, Incident, IncidentDetail, IncidentFeed, IncidentKey, IncidentStatus,
    IncidentType, JsonlAuditSink, Loaded, Location, LocationAvailability, Priority,
    PublishedBundleReader, PublisherBackend, PublisherStore, QualityAxis, QualityMap, QueueState,
    ReadOnlyPublishedHandle, ReceiverBackend, ReceiverChanges, ReceiverConfig, ReceiverState,
    Release, ResourceFeed, ResourceKey, RetentionPolicy, SafetyReport, SafetySection, SafetySource,
    SceneStatus, ServingAgency, SourceInfo, SourceMode, StoreResult, TimelineEvent, TimelineKind,
    UnitAssignment, UnitKind, UnitStatus,
};
use seamline_six_sqlite::{IncidentQuery, SqliteAuditSink, SqliteStore};
use serde_json::json;
use time::{Duration, OffsetDateTime};

struct BackendBundle {
    name: &'static str,
    receiver: Arc<dyn ReceiverBackend>,
    publisher: Arc<dyn PublisherBackend>,
    published_reader: Arc<dyn PublishedBundleReader>,
    exchange: Arc<dyn ExchangeBackend>,
    outbox: Arc<dyn AuditOutbox>,
    _dir: tempfile::TempDir,
}

fn make_fs_bundle(limits: AuditOutboxLimits) -> BackendBundle {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(FsStore::open_with_audit_limits(dir.path(), limits).expect("open fs"));
    let reader: Arc<dyn PublishedBundleReader> =
        Arc::new(ReadOnlyPublishedHandle::new(store.clone()));
    BackendBundle {
        name: "fs",
        receiver: store.clone(),
        publisher: store.clone(),
        published_reader: reader,
        exchange: store.clone(),
        outbox: store,
        _dir: dir,
    }
}

fn make_sqlite_bundle(limits: AuditOutboxLimits) -> BackendBundle {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("seamline.sqlite3");
    let store = Arc::new(SqliteStore::open_with_audit_limits(&db, limits).expect("open sqlite"));
    let reader: Arc<dyn PublishedBundleReader> =
        Arc::new(ReadOnlyPublishedHandle::new(store.clone()));
    BackendBundle {
        name: "sqlite",
        receiver: store.clone(),
        publisher: store.clone(),
        published_reader: reader,
        exchange: store.clone(),
        outbox: store,
        _dir: dir,
    }
}

fn sample_roster_feed(
    publisher: &str,
    feed: &str,
    gen_id: &str,
    seq: u64,
    verified_at: OffsetDateTime,
    incidents: Vec<Incident>,
) -> (serde_json::Value, IncidentFeed) {
    let doc = IncidentFeed {
        version: "0.1".into(),
        kind: FeedKind::Incidents,
        publisher: publisher.into(),
        agency: "harlow.example".into(),
        agencies: vec![],
        feed: feed.into(),
        generation: gen_id.into(),
        sequence: seq,
        published_at: verified_at,
        registries: BTreeMap::new(),
        mapping_revision: None,
        source: SourceInfo {
            mode: SourceMode::Roster,
            closures: Some(ClosureCapability::Explicit),
            coverage: seamline_six::Coverage::Complete,
            verified_at: Some(verified_at),
            last_observation_at: None,
        },
        critical_extensions: vec![],
        incidents,
        extensions: BTreeMap::new(),
    };
    let raw = serde_json::to_value(&doc).expect("raw json");
    (raw, doc)
}

fn sample_incident(
    id: &str,
    rev: i64,
    detail_rev: Option<i64>,
    queue: QueueState,
    now: OffsetDateTime,
    with_remark_and_ext: bool,
) -> Incident {
    let mut extensions = BTreeMap::new();
    if with_remark_and_ext {
        extensions.insert(
            "ext:harlow.example:vendor_blob".into(),
            json!({"secret": "should-be-scrubbed"}),
        );
    }
    let timeline = if with_remark_and_ext {
        Some(vec![
            TimelineEvent {
                id: "ev-rem-1".into(),
                kind: TimelineKind::Remark,
                at: Some(now),
                sequence: Some(1),
                agency: Some("harlow.example".into()),
                author: Some("d07".into()),
                assignment_id: None,
                unit_id: None,
                callsign: None,
                status: None,
                incident_status: None,
                text: Some("SENSITIVE NARRATIVE DO NOT PERSIST".into()),
                completeness: Some(seamline_six::NoteCompleteness::Full),
                system: None,
                provenance: None,
            },
            TimelineEvent {
                id: "ev-unit-2".into(),
                kind: TimelineKind::UnitStatus,
                at: Some(now),
                sequence: Some(2),
                agency: Some("riverbendfire.example".into()),
                author: Some("disp-narrative-author".into()),
                assignment_id: Some("a-41".into()),
                unit_id: Some("E41".into()),
                callsign: Some("E41".into()),
                status: Some(UnitStatus {
                    local: "ONS".into(),
                    primary: CommonMapping::Mapped("NotAvailable".into()),
                    secondary: vec!["OnScene".into()],
                }),
                incident_status: None,
                text: Some("NARRATIVE ON UNIT EVENT MUST BE SCRUBBED".into()),
                completeness: Some(seamline_six::NoteCompleteness::Full),
                system: None,
                provenance: None,
            },
        ])
    } else {
        None
    };

    Incident {
        id: id.into(),
        number: Some("26-1001".into()),
        tracking_id: None,
        revision: rev,
        detail_revision: detail_rev,
        opened_at: Some(now),
        updated_at: Some(now),
        incident_type: IncidentType {
            local: "STRF".into(),
            text: Some("Structure Fire".into()),
            common: CommonMapping::Unmapped,
        },
        status: IncidentStatus {
            local: if queue.is_terminal() { "CLR" } else { "ONS" }.into(),
            common: vec![],
            queue,
            unmapped: None,
        },
        priority: Some(Priority {
            local: Some("1".into()),
            common: Some(9),
        }),
        disciplines: Some(vec![Discipline::Fire]),
        serving_agencies: vec![ServingAgency {
            agency: "riverbendfire.example".into(),
            discipline: Some(Discipline::Fire),
            beat: Some("B-NORTH".into()),
            dispatch_group: Some("F1".into()),
            radio_channel: None,
        }],
        radio_channel: None,
        location: Location {
            text: Some("418 N Granary St".into()),
            place_name: Some("Riverbend Mill".into()),
            civic: Some(seamline_six::CivicAddress {
                city: Some("Riverbend".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
        units: Some(vec![UnitAssignment {
            assignment_id: "a-41".into(),
            agency: "riverbendfire.example".into(),
            id: "E41".into(),
            callsign: "E41".into(),
            kind: UnitKind {
                local: "ENG".into(),
                common: CommonMapping::Unmapped,
            },
            status: UnitStatus {
                local: "ONS".into(),
                primary: CommonMapping::Unmapped,
                secondary: vec![],
            },
            active: !queue.is_terminal(),
            dispatched_at: Some(now),
            status_at: Some(now),
        }]),
        dispositions: vec![],
        timeline,
        safety_report_available: None,
        quality: QualityMap {
            notes: Some(QualityAxis {
                capture: seamline_six::CaptureLevel::Complete,
                disclosure: DisclosureLevel::Withheld,
                reasons: vec!["policy_redacted".into()],
            }),
            unit_history: Some(QualityAxis {
                capture: seamline_six::CaptureLevel::Complete,
                disclosure: DisclosureLevel::Withheld,
                reasons: vec!["policy_redacted".into()],
            }),
            safety: Some(QualityAxis {
                capture: seamline_six::CaptureLevel::Complete,
                disclosure: DisclosureLevel::Withheld,
                reasons: vec!["policy_redacted".into()],
            }),
            ..Default::default()
        },
        critical_extensions: vec![],
        extensions,
    }
}

fn run_receiver_parity(bundle: &BackendBundle) {
    let fkey = FeedKey::new("cad.harlow.example", "regional-fire");
    let t0 = OffsetDateTime::UNIX_EPOCH + Duration::seconds(1_700_000_000);
    let gen1 = "11111111-1111-4111-8111-111111111111";

    // 1. Ingest feed with remarks, narrative text on unit event, and opaque extension.
    let mut recv = DurableReceiver::open(
        bundle.receiver.clone(),
        fkey.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("open receiver");
    let (raw1, feed1) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        0,
        t0,
        vec![sample_incident(
            "inc-1",
            1,
            None,
            QueueState::Working,
            t0,
            true,
        )],
    );
    assert_eq!(
        recv.apply_feed(&raw1, feed1, t0).expect("apply 1"),
        ApplyOutcome::Applied,
        "backend={}",
        bundle.name
    );

    // 2. Verify backend durable projection scrubbed remarks, narrative fields, extensions, and transport clock.
    let loaded = bundle.receiver.load(&fkey).expect("load durable");
    let durable = loaded.state.expect("durable state present");
    let persisted_inc = &durable.incidents["inc-1"].incident;
    assert!(
        persisted_inc.extensions.is_empty(),
        "opaque extensions must be scrubbed on {}",
        bundle.name
    );
    if let Some(tl) = &persisted_inc.timeline {
        assert!(
            tl.iter().all(|e| e.kind != TimelineKind::Remark),
            "remarks must never persist on {}",
            bundle.name
        );
        assert!(
            tl.iter()
                .all(|e| e.text.is_none() && e.author.is_none() && e.completeness.is_none()),
            "narrative fields on surviving events must be scrubbed on {}",
            bundle.name
        );
    }

    // 3. Rejected detail STILL advances max_detail_revision durably across restart (Blueprint §2.2).
    let withheld_detail = IncidentDetail {
        version: "0.1".into(),
        kind: "incident_detail".into(),
        publisher: fkey.publisher.clone(),
        feed: fkey.feed.clone(),
        id: "inc-1".into(),
        revision: 1,
        detail_revision: 5,
        published_at: t0,
        quality: QualityMap {
            notes: Some(QualityAxis {
                capture: seamline_six::CaptureLevel::Complete,
                disclosure: DisclosureLevel::Withheld,
                reasons: vec!["policy_redacted".into()],
            }),
            unit_history: Some(QualityAxis {
                capture: seamline_six::CaptureLevel::Complete,
                disclosure: DisclosureLevel::Withheld,
                reasons: vec!["policy_redacted".into()],
            }),
            safety: Some(QualityAxis {
                capture: seamline_six::CaptureLevel::Complete,
                disclosure: DisclosureLevel::Withheld,
                reasons: vec!["policy_redacted".into()],
            }),
            ..Default::default()
        },
        timeline: vec![],
        safety: None,
        critical_extensions: vec![],
        extensions: BTreeMap::new(),
    };
    let det_out = recv
        .apply_detail(withheld_detail.clone(), t0)
        .expect("apply rejected detail");
    assert!(matches!(det_out, ApplyOutcome::Rejected(_)));

    // Restart receiver from backend and prove detail_revision watermark 5 survived!
    let mut restarted = DurableReceiver::open(
        bundle.receiver.clone(),
        fkey.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("reopen receiver");
    assert!(
        !restarted.engine().feed_freshness(&fkey, t0).transport_fresh,
        "restart must begin transport-stale on {}",
        bundle.name
    );
    let mut older_detail = withheld_detail;
    older_detail.detail_revision = 4;
    assert_eq!(
        restarted
            .apply_detail(older_detail, t0)
            .expect("stale detail check"),
        ApplyOutcome::Stale,
        "persisted watermark from Rejected detail must fence older detail on {}",
        bundle.name
    );

    // 4. CAS conflict check: direct backend commit with stale version returns Conflict { actual }.
    let actual_ver = restarted.version();
    let stale_ver = CommitVersion(actual_ver.0 - 1);
    let err = bundle
        .receiver
        .commit(
            &fkey,
            stale_ver,
            &seamline_six::ReceiverChanges::default(),
            CommitAudit::BestEffort,
        )
        .expect_err("stale CAS version must conflict");
    assert_eq!(err, BackendError::Conflict { actual: actual_ver });

    // 5. Close incident, then advance clock with ONLY 304s + retention sweep -> closed call pruned & fenced.
    let t1 = t0 + Duration::seconds(10);
    let (raw2, feed2) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        1,
        t1,
        vec![sample_incident(
            "inc-1",
            2,
            None,
            QueueState::Closed,
            t1,
            false,
        )],
    );
    assert_eq!(
        restarted.apply_feed(&raw2, feed2, t1).expect("close feed"),
        ApplyOutcome::Applied
    );

    let t_expired = t1 + Duration::seconds(1805);
    assert_eq!(
        restarted
            .record_not_modified(t_expired)
            .expect("record 304"),
        ApplyOutcome::Duplicate
    );
    let ret_policy = RetentionPolicy::default();
    let dry = restarted
        .sweep(t_expired, &ret_policy, true)
        .expect("dry sweep");
    assert_eq!(dry.closed_incidents_pruned, 1);
    assert!(
        restarted
            .engine()
            .incident(&IncidentKey::new(&fkey.publisher, &fkey.feed, "inc-1"))
            .is_some()
    );

    let applied = restarted
        .sweep(t_expired, &ret_policy, false)
        .expect("real sweep");
    assert_eq!(applied.closed_incidents_pruned, 1);
    assert!(
        restarted
            .engine()
            .incident(&IncidentKey::new(&fkey.publisher, &fkey.feed, "inc-1"))
            .is_none()
    );

    // Equal-revision replay after sweep MUST NOT reinstate pruned closed incident!
    let (raw3, feed3) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        2,
        t_expired,
        vec![sample_incident(
            "inc-1",
            2,
            None,
            QueueState::Closed,
            t1,
            false,
        )],
    );
    assert_eq!(
        restarted
            .apply_feed(&raw3, feed3, t_expired)
            .expect("replay"),
        ApplyOutcome::Applied
    );
    assert!(
        restarted
            .engine()
            .incident(&IncidentKey::new(&fkey.publisher, &fkey.feed, "inc-1"))
            .is_none(),
        "purged_revision watermark must prevent closed resurrection on {}",
        bundle.name
    );

    // 5. Nonempty ResourceFeed persists, restarts cleanly, and survives reload on BOTH FsStore & SqliteStore (S12).
    let res_fkey = FeedKey::new("cad.harlow.example", "fleet-readiness");
    let res_gen = "99999999-9999-4999-8999-999999999999";
    let res_feed_json = json!({
        "version": "0.1",
        "kind": "resources",
        "publisher": res_fkey.publisher,
        "agency": "harlow.example",
        "feed": res_fkey.feed,
        "generation": res_gen,
        "sequence": 0,
        "publishedAt": "2026-12-03T18:00:00Z",
        "source": {
            "mode": "roster",
            "coverage": "complete",
            "verifiedAt": "2026-12-03T18:00:00Z"
        },
        "resources": [
            {
                "agency": "riverbendfire.example",
                "id": "E41",
                "callsign": "E41",
                "revision": 1,
                "kind": { "local": "ENG", "common": null, "unmapped": true },
                "status": { "local": "AVQ", "primary": null, "unmapped": true }
            }
        ]
    });
    let res_bytes = serde_json::to_vec(&res_feed_json).expect("ser res feed");
    let mut res_recv = DurableReceiver::open(
        bundle.receiver.clone(),
        res_fkey.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("open res recv");
    assert_eq!(
        res_recv
            .apply_resource_feed_bytes(&res_bytes, t0)
            .expect("apply nonempty resource feed"),
        ApplyOutcome::Applied
    );
    drop(res_recv);
    let reopened_res = DurableReceiver::open(
        bundle.receiver.clone(),
        res_fkey.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("reopen res recv");
    assert_eq!(
        reopened_res.engine().resources().len(),
        1,
        "nonempty resource feed must survive restart on {}",
        bundle.name
    );
}

fn run_publisher_parity(bundle: &BackendBundle) {
    let t0 = OffsetDateTime::UNIX_EPOCH + Duration::seconds(1_700_000_000);

    // 1. Shared canonical identity across two recipient feeds + IdentityConflict enforcement.
    let ids = bundle
        .publisher
        .resolve_ids(
            &[IdentityRequest {
                publisher: "cad.harlow.example".into(),
                scope: IdentityScope::EidoIncident {
                    issuer: "cad.harlow.example".into(),
                },
                source_id: "six-abc".into(),
                proposed_id: Some("urn:emergency:uid:incidentid:abc:cad.harlow.example".into()),
            }],
            CommitAudit::BestEffort,
        )
        .expect("reserve eido urn");
    assert!(ids[0].newly_allocated);
    let conflict = bundle.publisher.resolve_ids(
        &[IdentityRequest {
            publisher: "cad.harlow.example".into(),
            scope: IdentityScope::EidoIncident {
                issuer: "cad.harlow.example".into(),
            },
            source_id: "six-abc".into(),
            proposed_id: Some("urn:emergency:uid:incidentid:different:cad.harlow.example".into()),
        }],
        CommitAudit::BestEffort,
    );
    assert_eq!(conflict, Err(BackendError::IdentityConflict));

    // 2. Two recipient feeds with different policies receive the same canonical SIX ID
    //    and separate published bundles via PublishedBundleReader.
    let mut pub_full = PublisherStore::with_backend(
        bundle.publisher.clone(),
        "cad.harlow.example",
        "harlow.example",
        "feed-full",
        None,
    )
    .expect("open pub full");
    let mut pub_min = PublisherStore::with_backend(
        bundle.publisher.clone(),
        "cad.harlow.example",
        "harlow.example",
        "feed-min",
        None,
    )
    .expect("open pub min");

    let canonical = CanonicalIncident {
        source_id: "cad-src-77".into(),
        source_revision: 1,
        incident: sample_incident("cad-src-77", 1, None, QueueState::Working, t0, true),
        detail: None,
        agencies: vec![],
        registries: BTreeMap::new(),
        mapping_revision: None,
    };

    let full_policy = DisclosurePolicy {
        notes: Release::Full,
        unit_history: Release::Full,
        safety: Release::Full,
        units: Release::Full,
        radio_channel: true,
        allowed_disciplines: None,
        exclude_local_types: BTreeSet::new(),
    };
    let min_policy = DisclosurePolicy::default();

    let r_full = pub_full
        .publish_observation(canonical.clone(), &full_policy, t0, None, None)
        .expect("pub full");
    let r_min = pub_min
        .publish_observation(canonical, &min_policy, t0, None, None)
        .expect("pub min");
    assert_eq!(
        r_full.feed.incidents[0].id, r_min.feed.incidents[0].id,
        "canonical ID must match across feeds on {}",
        bundle.name
    );

    let b_full = bundle
        .published_reader
        .published(&FeedKey::new("cad.harlow.example", "feed-full"))
        .expect("read bundle")
        .expect("bundle present");
    assert_eq!(b_full.feed_bytes, r_full.feed_bytes);

    // 3. Interrupted export crash recovery produces exact same bytes/revision/sequence.
    let export_dir = tempfile::tempdir().expect("export tempdir");
    let blocker = export_dir.path().join("blocked");
    std::fs::write(&blocker, b"file-blocker").expect("write blocker");
    let out_file = blocker.join("feed.json");

    let mut pub_crash = PublisherStore::with_backend(
        bundle.publisher.clone(),
        "cad.harlow.example",
        "harlow.example",
        "feed-crash",
        None,
    )
    .expect("open crash");
    let err = pub_crash
        .publish_observation(
            CanonicalIncident {
                source_id: "cad-src-99".into(),
                source_revision: 1,
                incident: sample_incident("cad-src-99", 1, None, QueueState::Working, t0, false),
                detail: None,
                agencies: vec![],
                registries: BTreeMap::new(),
                mapping_revision: None,
            },
            &min_policy,
            t0,
            Some(&out_file),
            None,
        )
        .expect_err("export must fail due to blocker");
    assert!(matches!(err, seamline_six::PublisherError::Storage(_)));
    drop(pub_crash);

    std::fs::remove_file(&blocker).expect("unblock");
    let mut reopened = PublisherStore::with_backend(
        bundle.publisher.clone(),
        "cad.harlow.example",
        "harlow.example",
        "feed-crash",
        None,
    )
    .expect("reopen crash");
    assert!(reopened.has_pending_publication());
    let expected = reopened.published().expect("pub").expect("bundle");
    let recovered = reopened
        .recover_pending_export()
        .expect("recover")
        .expect("some");
    assert!(!reopened.has_pending_publication());
    assert_eq!(recovered.feed.sequence, 0);
    assert_eq!(recovered.feed_bytes, expected.feed_bytes);
    assert_eq!(
        std::fs::read(&out_file).expect("read out"),
        expected.feed_bytes
    );
}

fn run_exchange_and_audit_parity(bundle: &BackendBundle) {
    let t0 = OffsetDateTime::UNIX_EPOCH + Duration::seconds(1_700_000_000);
    let fkey = FeedKey::new("cad.harlow.example", "regional-fire");

    // 1. Exchange CAS + Tombstone parity.
    let head1 = ExchangeHead {
        publisher: fkey.publisher.clone(),
        agency: "harlow.example".into(),
        feed: fkey.feed.clone(),
        kind: FeedKind::Incidents,
        generation: "11111111-1111-4111-8111-111111111111".into(),
        sequence: 0,
        retired_generations: BTreeSet::new(),
        updated_at: t0,
        body: ExchangeHeadState::Live {
            raw_body: "{\"ok\":true}".into(),
            identity_etag: "\"six-i-aaa\"".into(),
        },
    };
    let v1 = bundle
        .exchange
        .compare_and_swap(
            &fkey,
            CommitVersion::UNINITIALIZED,
            &head1,
            CommitAudit::BestEffort,
        )
        .expect("create head")
        .version;
    assert_eq!(v1, CommitVersion(1));

    // Stale CAS version must conflict.
    let conflict = bundle.exchange.compare_and_swap(
        &fkey,
        CommitVersion::UNINITIALIZED,
        &head1,
        CommitAudit::BestEffort,
    );
    assert_eq!(conflict, Err(BackendError::Conflict { actual: v1 }));

    // Transition to tombstone preserving generation & retired fences.
    let mut tomb = head1.clone();
    tomb.body = ExchangeHeadState::Tombstone {
        expired_at: t0 + Duration::seconds(600),
        last_identity_etag: "\"six-i-aaa\"".into(),
    };
    let v2 = bundle
        .exchange
        .compare_and_swap(&fkey, v1, &tomb, CommitAudit::BestEffort)
        .expect("tombstone")
        .version;
    assert_eq!(v2, CommitVersion(2));
    let loaded = bundle.exchange.load_head(&fkey).expect("load head");
    assert_eq!(loaded.version, v2);
    assert!(loaded.state.expect("head").is_tombstone());
}

fn run_audit_outbox_saturation_and_protective_precedence(bundle: &BackendBundle) {
    // Outbox configured with max_events = 2.
    let t0 = OffsetDateTime::UNIX_EPOCH + Duration::seconds(1_700_000_000);
    let sink_dir = tempfile::tempdir().expect("sink dir");
    let sink = Arc::new(JsonlAuditSink::open(sink_dir.path().join("audit.jsonl")).expect("jsonl"));
    let audit = Arc::new(
        AuditManager::new(
            AuditMode::Required,
            Some(bundle.outbox.clone()),
            sink.clone(),
        )
        .expect("audit mgr"),
    );

    let fkey = FeedKey::new("cad.harlow.example", "audit-feed");
    let mut recv = DurableReceiver::open(
        bundle.receiver.clone(),
        fkey.clone(),
        ReceiverConfig::default(),
        Some(audit.clone()),
    )
    .expect("open recv");

    // 1. Apply 1st feed (consumes 1 outbox slot -> 1/2).
    let gen1 = "22222222-2222-4222-8222-222222222222";
    let (raw0, feed0) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        0,
        t0,
        vec![sample_incident(
            "inc-a",
            1,
            None,
            QueueState::Working,
            t0,
            false,
        )],
    );
    assert_eq!(
        recv.apply_feed(&raw0, feed0, t0).expect("feed 0"),
        ApplyOutcome::Applied
    );

    // 2. Fill 2nd slot via protected read -> outbox is now FULL (2/2).
    let read_ev = AuditEvent::new(
        t0,
        AuditFamily::Read,
        AuditOperation::FeedRead,
        AuditOutcome::Succeeded,
    )
    .with_feed_scope(&fkey.publisher, &fkey.feed)
    .with_status(200);
    audit.record_protected(&read_ev).expect("2nd slot ok");

    // 3rd protected read MUST fail with AuditError::Full.
    let read_ev2 = AuditEvent::new(
        t0,
        AuditFamily::Read,
        AuditOperation::FeedRead,
        AuditOutcome::Succeeded,
    );
    assert_eq!(audit.record_protected(&read_ev2), Err(AuditError::Full));

    // 3. Mixed update under saturation: inc-a vanishes from complete roster AND inc-b is added.
    //    Positive inc-b MUST NOT commit unaudited (returns AuditError::Full), while protective
    //    removal of inc-a MUST apply immediately!
    let (raw1, feed1) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        1,
        t0 + Duration::seconds(5),
        vec![sample_incident(
            "inc-b",
            1,
            None,
            QueueState::Working,
            t0,
            false,
        )],
    );
    let err = recv
        .apply_feed(&raw1, feed1, t0 + Duration::seconds(5))
        .expect_err("positive disclosure must fail when required outbox is full");
    assert_eq!(err, BackendError::Audit(AuditError::Full));
    assert!(
        recv.engine()
            .incident(&IncidentKey::new(&fkey.publisher, &fkey.feed, "inc-a"))
            .is_none(),
        "protective removal of inc-a must take effect even when outbox is full ({})",
        bundle.name
    );
    assert!(
        recv.engine()
            .incident(&IncidentKey::new(&fkey.publisher, &fkey.feed, "inc-b"))
            .is_none(),
        "unaudited positive inc-b must NOT commit ({})",
        bundle.name
    );

    // 3b. Same-incident redaction under saturation (S2), positive detail gate (S4),
    //     and quarantine recovery gate (S3) on BOTH FsStore and SqliteStore!
    audit.drain_all(10).expect("drain to setup S2/S3/S4");
    let mut red_inc = sample_incident("inc-red", 1, Some(1), QueueState::Working, t0, true);
    red_inc.radio_channel = Some("TAC-3".into());
    red_inc.quality.notes = Some(QualityAxis {
        capture: CaptureLevel::Complete,
        disclosure: DisclosureLevel::Full,
        reasons: vec![],
    });
    red_inc.quality.units = Some(QualityAxis {
        capture: CaptureLevel::Complete,
        disclosure: DisclosureLevel::Full,
        reasons: vec![],
    });
    let (raw_r1, feed_r1) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        1,
        t0 + Duration::seconds(6),
        vec![red_inc.clone()],
    );
    assert_eq!(
        recv.apply_feed(&raw_r1, feed_r1, t0 + Duration::seconds(6))
            .expect("seed inc-red"),
        ApplyOutcome::Applied
    );
    let det_r1 = IncidentDetail {
        version: "0.1".into(),
        kind: "incident_detail".into(),
        publisher: fkey.publisher.clone(),
        feed: fkey.feed.clone(),
        id: "inc-red".into(),
        revision: 1,
        detail_revision: 1,
        published_at: t0,
        quality: red_inc.quality.clone(),
        timeline: vec![TimelineEvent {
            id: "rem-sens".into(),
            kind: TimelineKind::Remark,
            at: Some(t0),
            sequence: Some(1),
            agency: Some("harlow.example".into()),
            author: Some("d07".into()),
            assignment_id: None,
            unit_id: None,
            callsign: None,
            status: None,
            incident_status: None,
            text: Some("SENSITIVE DETAIL".into()),
            completeness: Some(seamline_six::NoteCompleteness::Full),
            system: None,
            provenance: None,
        }],
        safety: None,
        critical_extensions: vec![],
        extensions: BTreeMap::new(),
    };
    // Attaching positive detail consumes the 2nd outbox slot (2/2 FULL!).
    assert_eq!(
        recv.apply_detail(det_r1.clone(), t0 + Duration::seconds(6))
            .expect("attach detail 1"),
        ApplyOutcome::Applied
    );
    let red_key = IncidentKey::new(&fkey.publisher, &fkey.feed, "inc-red");
    assert!(recv.engine().detail(&red_key).is_some());

    // S4: Positive apply_detail while outbox is FULL MUST fail with AuditError::Full
    //     (tested both WITH watermark delta AND without watermark delta!).
    let mut det_r1_same = det_r1.clone();
    det_r1_same.timeline[0].text = Some("UPDATED POSITIVE DETAIL SAME DREV".into());
    assert_eq!(
        recv.apply_detail(det_r1_same, t0 + Duration::seconds(7)),
        Err(BackendError::Audit(AuditError::Full)),
        "no-delta positive detail install MUST still require audit acceptance ({})",
        bundle.name
    );
    assert_eq!(
        recv.engine()
            .detail(&red_key)
            .expect("old detail untouched")
            .timeline[0]
            .text
            .as_deref(),
        Some("SENSITIVE DETAIL")
    );
    let mut det_r2 = det_r1;
    det_r2.detail_revision = 2;
    assert_eq!(
        recv.apply_detail(det_r2, t0 + Duration::seconds(7)),
        Err(BackendError::Audit(AuditError::Full)),
        "positive detail install with delta MUST require audit acceptance ({})",
        bundle.name
    );

    // S2: Mixed same-incident redaction (withhold notes, strip units, strip radio, bump detail_revision=2)
    //     alongside a new unaudited incident `inc-unauth` while outbox is FULL!
    let mut redacted_v2 = red_inc;
    redacted_v2.revision = 2;
    redacted_v2.detail_revision = Some(2);
    redacted_v2.units = None;
    redacted_v2.radio_channel = None;
    redacted_v2.quality.notes = Some(QualityAxis {
        capture: CaptureLevel::Complete,
        disclosure: DisclosureLevel::Withheld,
        reasons: vec!["policy_redacted".into()],
    });
    redacted_v2.quality.units = Some(QualityAxis {
        capture: CaptureLevel::Complete,
        disclosure: DisclosureLevel::Withheld,
        reasons: vec!["policy_redacted".into()],
    });
    let (raw_r2, feed_r2) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        2,
        t0 + Duration::seconds(8),
        vec![
            redacted_v2,
            sample_incident("inc-unauth", 1, None, QueueState::Working, t0, false),
        ],
    );
    let err_s2 = recv
        .apply_feed(&raw_r2, feed_r2, t0 + Duration::seconds(8))
        .expect_err("mixed redaction + positive addition must reject positive addition when full");
    assert_eq!(err_s2, BackendError::Audit(AuditError::Full));
    let stored_red = recv
        .engine()
        .incident(&red_key)
        .expect("redacted incident still tracked");
    assert!(
        stored_red.units.is_none(),
        "units MUST be stripped protectively on same-incident redaction ({})",
        bundle.name
    );
    assert!(
        stored_red.radio_channel.is_none(),
        "radioChannel MUST be stripped protectively ({})",
        bundle.name
    );
    assert_eq!(
        stored_red.quality.notes.as_ref().map(|q| q.disclosure),
        Some(DisclosureLevel::Withheld),
        "notes disclosure MUST tighten protectively ({})",
        bundle.name
    );
    assert!(
        recv.engine().detail(&red_key).is_none(),
        "cached sensitive detail MUST be invalidated immediately on same-incident redaction ({})",
        bundle.name
    );
    assert!(
        recv.engine()
            .incident(&IncidentKey::new(&fkey.publisher, &fkey.feed, "inc-unauth"))
            .is_none(),
        "unaudited positive inc-unauth MUST NOT commit ({})",
        bundle.name
    );

    // S3: Feed-level quarantine MUST apply while outbox is full, and quarantine
    //     recovery (`Some(None)`) MUST be rejected while outbox is full!
    let (mut raw_q, mut feed_q) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        3,
        t0 + Duration::seconds(9),
        vec![],
    );
    feed_q.critical_extensions = vec!["ext:harlow.example:crit".into()];
    raw_q["criticalExtensions"] = json!(["ext:harlow.example:crit"]);
    assert_eq!(
        recv.apply_feed(&raw_q, feed_q, t0 + Duration::seconds(9))
            .expect("protective quarantine applies while full"),
        ApplyOutcome::Quarantined
    );
    let (raw_recov, feed_recov) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        4,
        t0 + Duration::seconds(10),
        vec![sample_incident(
            "inc-after-q",
            1,
            None,
            QueueState::Working,
            t0,
            false,
        )],
    );
    let err_recov = recv
        .apply_feed(&raw_recov, feed_recov, t0 + Duration::seconds(10))
        .expect_err("quarantine recovery must require audit acceptance when full");
    assert_eq!(err_recov, BackendError::Audit(AuditError::Full));
    let persisted_q = bundle
        .receiver
        .load(&fkey)
        .expect("load")
        .state
        .expect("state");
    assert!(
        persisted_q.quarantined_feed.is_some(),
        "quarantine MUST remain active until recovery obtains required audit ({})",
        bundle.name
    );

    // 4. Protective scoped purge MUST also succeed while outbox is full.
    let purge = recv
        .purge(None, true, t0 + Duration::seconds(10), true)
        .expect("protective purge");
    assert!(purge.applied);

    // 5. Drain outbox -> capacity recovers -> new protected mutation succeeds cleanly!
    let drained = audit.drain_all(10).expect("drain");
    assert_eq!(drained.delivered, 2);
    assert_eq!(drained.failed, 0);
    assert!(bundle.outbox.pending(10).expect("pending").is_empty());

    let (raw2, feed2) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        gen1,
        5,
        t0 + Duration::seconds(15),
        vec![sample_incident(
            "inc-c",
            1,
            None,
            QueueState::Working,
            t0,
            false,
        )],
    );
    assert_eq!(
        recv.apply_feed(&raw2, feed2, t0 + Duration::seconds(15))
            .expect("apply after drain"),
        ApplyOutcome::Applied
    );
}

#[test]
fn fs_and_sqlite_pass_identical_receiver_publisher_exchange_and_audit_parity() {
    let default_limits = AuditOutboxLimits::default();
    let fs = make_fs_bundle(default_limits);
    let sqlite = make_sqlite_bundle(default_limits);

    for bundle in [&fs, &sqlite] {
        run_receiver_parity(bundle);
        run_publisher_parity(bundle);
        run_exchange_and_audit_parity(bundle);
    }

    let tight_limits = AuditOutboxLimits {
        max_events: 2,
        max_bytes: 64 * 1024,
    };
    let fs_tight = make_fs_bundle(tight_limits);
    let sqlite_tight = make_sqlite_bundle(tight_limits);
    for bundle in [&fs_tight, &sqlite_tight] {
        run_audit_outbox_saturation_and_protective_precedence(bundle);
    }
}

#[test]
fn sqlite_structured_recipient_beat_unit_query_and_transactional_index_deletion() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("indexed.sqlite3");
    let store = Arc::new(SqliteStore::open(&db_path).expect("open sqlite"));
    let t0 = OffsetDateTime::UNIX_EPOCH + Duration::seconds(1_700_000_000);
    let gen1 = "33333333-3333-4333-8333-333333333333";

    let fkey_a = FeedKey::new("cad.harlow.example", "recipient-a");
    let fkey_b = FeedKey::new("cad.harlow.example", "recipient-b");

    let mut recv_a = DurableReceiver::open(
        store.clone(),
        fkey_a.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("open a");
    let mut recv_b = DurableReceiver::open(
        store.clone(),
        fkey_b.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("open b");

    let (raw_a, feed_a) = sample_roster_feed(
        &fkey_a.publisher,
        &fkey_a.feed,
        gen1,
        0,
        t0,
        vec![sample_incident(
            "inc-1",
            1,
            None,
            QueueState::Working,
            t0,
            true,
        )],
    );
    recv_a.apply_feed(&raw_a, feed_a, t0).expect("apply a");

    // Different recipient feed gets a different incident in a different beat.
    let mut other_inc = sample_incident("inc-2", 1, None, QueueState::Holding, t0, false);
    other_inc.serving_agencies[0].beat = Some("B-SOUTH".into());
    other_inc.units = None;
    let (raw_b, feed_b) = sample_roster_feed(
        &fkey_b.publisher,
        &fkey_b.feed,
        gen1,
        0,
        t0,
        vec![other_inc],
    );
    recv_b.apply_feed(&raw_b, feed_b, t0).expect("apply b");

    // Recipient-partitioned structured query combining recipient + beat + active unit membership.
    let hits = store
        .query_incidents(&IncidentQuery {
            publisher: fkey_a.publisher.clone(),
            feed: fkey_a.feed.clone(),
            queue: Some(QueueState::Working),
            min_priority: Some(8),
            city: Some("Riverbend".into()),
            place_name: Some("Riverbend Mill".into()),
            beat: Some("B-NORTH".into()),
            unit_agency: Some("riverbendfire.example".into()),
            unit_id: Some("E41".into()),
            active_units_only: true,
            include_quarantined: false,
        })
        .expect("query a");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].incident_id, "inc-1");
    assert!(!hits[0].quarantined);
    assert_eq!(
        store.indexed_row_counts(&fkey_a).expect("counts a"),
        (1, 1, 1)
    );

    // Recipient B cannot see Recipient A's beat/unit index rows.
    let cross = store
        .query_incidents(&IncidentQuery {
            publisher: fkey_b.publisher.clone(),
            feed: fkey_b.feed.clone(),
            beat: Some("B-NORTH".into()),
            ..Default::default()
        })
        .expect("query b cross");
    assert!(cross.is_empty());

    // Complete-roster withdrawal deletes primary incident AND derived agency/unit index rows in one tx!
    let (raw_a_empty, feed_a_empty) = sample_roster_feed(
        &fkey_a.publisher,
        &fkey_a.feed,
        gen1,
        1,
        t0 + Duration::seconds(5),
        vec![],
    );
    recv_a
        .apply_feed(&raw_a_empty, feed_a_empty, t0 + Duration::seconds(5))
        .expect("withdraw a");
    assert_eq!(
        store
            .indexed_row_counts(&fkey_a)
            .expect("counts after withdraw"),
        (0, 0, 0),
        "derived index entries MUST be removed in the same transaction on withdrawal"
    );

    // External SQLite AuditSink proves deduplicated delivery.
    let sink = SqliteAuditSink::open(&db_path).expect("sqlite audit sink");
    let ev = AuditEvent::new(
        t0,
        AuditFamily::Administration,
        AuditOperation::PolicyChanged,
        AuditOutcome::Succeeded,
    )
    .with_feed_scope(&fkey_a.publisher, &fkey_a.feed);
    sink.record(&ev).expect("record 1");
    sink.record(&ev).expect("dedup 2");
    assert_eq!(sink.list_events().expect("list").len(), 1);
}

#[test]
fn storage_crash_reconciliation_legacy_rejection_and_audit_pii_sanitization() {
    let t0 = OffsetDateTime::UNIX_EPOCH + Duration::seconds(1_700_000_000);

    // S13: Unmigrated Phase 2 state directory MUST fail startup visibly.
    let legacy_dir = tempfile::tempdir().expect("legacy dir");
    std::fs::write(legacy_dir.path().join("publisher-feed-old.json"), b"{}").expect("w");
    assert!(
        matches!(
            FsStore::open(legacy_dir.path()),
            Err(seamline_six::StorageError::LegacyLayout { .. })
        ),
        "legacy Phase 2 publisher-feed file must fail FsStore::open"
    );
    let legacy_recv_dir = tempfile::tempdir().expect("legacy recv dir");
    std::fs::create_dir_all(legacy_recv_dir.path().join("receivers/cad.a.example")).expect("mkdir");
    std::fs::write(
        legacy_recv_dir
            .path()
            .join("receivers/cad.a.example/feed.json"),
        b"{}",
    )
    .expect("w");
    assert!(matches!(
        FsStore::open(legacy_recv_dir.path()),
        Err(seamline_six::StorageError::LegacyLayout { .. })
    ));

    // S1 + S15 + S9: FsStore published() reconciles crash divergence, sweep invalidates
    // published bundle, and BestEffort mode delivers positive mutations into JSONL sink!
    let dir = tempfile::tempdir().expect("dir");
    let fs = Arc::new(FsStore::open(dir.path().join("state")).expect("open fs"));
    let journal_path = dir.path().join("best-effort.jsonl");
    let sink = Arc::new(JsonlAuditSink::open(&journal_path).expect("jsonl"));
    let audit = Arc::new(AuditManager::new(AuditMode::BestEffort, None, sink).expect("am"));

    let mut pub_store = PublisherStore::with_backend(
        fs.clone(),
        "cad.harlow.example",
        "harlow.example",
        "obs-feed",
        Some(audit.clone()),
    )
    .expect("pub");
    let policy = DisclosurePolicy::default();
    let r1 = pub_store
        .publish_observation(
            CanonicalIncident {
                source_id: "src-1".into(),
                source_revision: 1,
                incident: sample_incident("src-1", 1, None, QueueState::Working, t0, false),
                detail: None,
                agencies: vec![],
                registries: BTreeMap::new(),
                mapping_revision: None,
            },
            &policy,
            t0,
            None,
            None,
        )
        .expect("pub obs");

    // S9: Best-effort positive mutation MUST appear in configured JSONL journal!
    let journal_lines = std::fs::read_to_string(&journal_path).expect("read journal");
    assert!(
        journal_lines.contains("observation_published"),
        "best-effort positive mutation must reach configured journal"
    );

    // S1: Simulate crash overwriting published/ with stale older commit_version -> published() heals!
    let pub_dir = dir.path().join("state/publisher/published");
    let pub_file = std::fs::read_dir(&pub_dir)
        .expect("rd")
        .next()
        .expect("file")
        .expect("ent")
        .path();
    let mut stale_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&pub_file).expect("read")).expect("json");
    stale_val["commit_version"] = json!(9999);
    stale_val["state"]["feed_bytes"] = json!(b"STALE-CRASH-DATA".to_vec());
    std::fs::write(&pub_file, serde_json::to_vec(&stale_val).expect("ser")).expect("tamper");
    let healed = PublishedBundleReader::published(
        fs.as_ref(),
        &FeedKey::new("cad.harlow.example", "obs-feed"),
    )
    .expect("published")
    .expect("some");
    assert_eq!(
        healed.feed_bytes, r1.feed_bytes,
        "FsStore::published() must reconcile stale projection against authoritative canonical state"
    );

    // S15: Sweep purging aged observations MUST invalidate `published` bundle atomically!
    let sweep_pol = RetentionPolicy {
        purge_aged_observations: true,
        observation_age_seconds: 60,
        ..Default::default()
    };
    let rep = pub_store
        .sweep(t0 + Duration::seconds(120), &sweep_pol, false)
        .expect("sweep");
    assert_eq!(rep.publisher_snapshots_pruned, 1);
    assert!(
        PublishedBundleReader::published(
            fs.as_ref(),
            &FeedKey::new("cad.harlow.example", "obs-feed")
        )
        .expect("published after sweep")
        .is_none(),
        "aged-observation sweep MUST clear managed published bundle"
    );

    // S10: PII-free audit sanitization on construction AND strict rejection on deserialization!
    let ev = AuditEvent::new(
        t0,
        AuditFamily::Publication,
        AuditOperation::FeedCreate,
        AuditOutcome::Succeeded,
    )
    .with_incident_id("2026-008801-Jane-Doe-418-Granary-St")
    .with_generation_sequence("NOT-A-UUID-CONTAINS-PII", 0);
    assert!(
        ev.generation.is_none(),
        "non-UUID generation must be omitted"
    );
    assert!(
        ev.incident_id
            .as_deref()
            .is_some_and(|s| s.starts_with("sha256:")),
        "raw incident_id must be hashed to opaque sha256 ref"
    );
    let bad_raw = json!({
        "id": "ev-1",
        "at": "2026-12-03T18:00:00Z",
        "family": "publication",
        "operation": "feed_create",
        "outcome": "succeeded",
        "incidentId": "2026-RAW-PII-NUMBER"
    });
    assert!(
        serde_json::from_value::<AuditEvent>(bad_raw).is_err(),
        "deserializing arbitrary incidentId into AuditEvent MUST fail"
    );
    let bad_gen = json!({
        "id": "ev-2",
        "at": "2026-12-03T18:00:00Z",
        "family": "publication",
        "operation": "feed_create",
        "outcome": "succeeded",
        "generation": "ARBITRARY-NON-UUID-TEXT"
    });
    assert!(
        serde_json::from_value::<AuditEvent>(bad_gen).is_err(),
        "deserializing non-UUID generation into AuditEvent MUST fail"
    );
}

#[test]
fn sqlite_rejects_corrupt_file_and_unsupported_future_schema_version() {
    let dir = tempfile::tempdir().expect("tempdir");
    let corrupt_path = dir.path().join("corrupt.sqlite3");
    std::fs::write(&corrupt_path, b"this is definitely not a sqlite database").expect("write");
    assert_eq!(
        SqliteStore::open(&corrupt_path).err(),
        Some(BackendError::Corrupt)
    );

    let future_path = dir.path().join("future.sqlite3");
    {
        let _store = SqliteStore::open(&future_path).expect("init v1");
        let conn = rusqlite::Connection::open(&future_path).expect("raw open");
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (99, '2026-12-31T00:00:00Z')",
            [],
        )
        .expect("insert v99");
    }
    assert_eq!(
        SqliteStore::open(&future_path).err(),
        Some(BackendError::UnsupportedVersion)
    );
}

struct ToggleSink {
    online: std::sync::atomic::AtomicBool,
}

impl AuditSink for ToggleSink {
    fn record(&self, _event: &AuditEvent) -> Result<(), AuditError> {
        if self.online.load(std::sync::atomic::Ordering::Acquire) {
            Ok(())
        } else {
            Err(AuditError::DeliveryFailed)
        }
    }
}

#[test]
fn round2_protective_redaction_sync_quarantine_and_audit_metrics_parity() {
    let t0 = OffsetDateTime::UNIX_EPOCH + Duration::seconds(1_700_000_000);
    let limits = AuditOutboxLimits {
        max_events: 1,
        max_bytes: 64 * 1024,
    };

    for bundle in [make_fs_bundle(limits), make_sqlite_bundle(limits)] {
        let sink = Arc::new(ToggleSink {
            online: std::sync::atomic::AtomicBool::new(true),
        });
        let audit = Arc::new(
            AuditManager::new(
                AuditMode::Required,
                Some(bundle.outbox.clone()),
                sink.clone(),
            )
            .expect("audit"),
        );
        let fkey = FeedKey::new("cad.harlow.example", "r2-incidents");
        let ikey = IncidentKey::new(&fkey.publisher, &fkey.feed, "inc-1");
        let gen1 = uuid::Uuid::new_v4().to_string();

        // 1. S2 + N12: Apply rev 1 with full location & notes, fill outbox (cap=1),
        //    then send mixed rev 3 withdrawing location (availability = withheld)
        //    plus a new incident inc-2 -> location MUST be redacted immediately,
        //    inc-2 NOT added, and redacted_revision=3 persisted across restart so
        //    delayed intermediate rev 2 CANNOT undo the redaction after recovery!
        let mut recv = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("open recv");

        let mut inc1_r1 = sample_incident("inc-1", 1, Some(1), QueueState::Working, t0, true);
        inc1_r1.quality.notes = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Full,
            reasons: vec![],
        });
        inc1_r1.quality.unit_history = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Full,
            reasons: vec![],
        });
        inc1_r1.quality.safety = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Full,
            reasons: vec![],
        });
        let (raw1, feed1) = sample_roster_feed(
            &fkey.publisher,
            &fkey.feed,
            &gen1,
            0,
            t0,
            vec![inc1_r1.clone()],
        );
        assert_eq!(
            recv.apply_feed(&raw1, feed1, t0).expect("r1"),
            ApplyOutcome::Applied
        );
        audit.drain_all(64).expect("drain 1");

        // Install rev 1 detail with ReportedSecure safety report.
        let det1 = IncidentDetail {
            version: "0.1".into(),
            kind: "incident_detail".into(),
            publisher: fkey.publisher.clone(),
            feed: fkey.feed.clone(),
            id: "inc-1".into(),
            revision: 1,
            detail_revision: 1,
            published_at: t0,
            quality: QualityMap {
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
            safety: Some(SafetySection {
                reports: vec![SafetyReport {
                    id: "sr-1".into(),
                    scene_status: SceneStatus::ReportedSecure,
                    reported_by_agency: Some("harlow.example".into()),
                    source: Some(SafetySource::DispatcherConfirmed),
                    scope: None,
                    applies_to: Some(vec![Discipline::Fire]),
                    staging_location: None,
                    note: None,
                    asserted_at: t0,
                    expires_at: Some(t0 + Duration::seconds(120)),
                    withdrawn_at: None,
                }],
            }),
            timeline: vec![TimelineEvent {
                id: "ev-1".into(),
                kind: TimelineKind::Remark,
                at: Some(t0),
                sequence: Some(1),
                agency: None,
                author: None,
                assignment_id: None,
                unit_id: None,
                callsign: None,
                status: None,
                incident_status: None,
                text: Some("Original secret note".into()),
                completeness: None,
                system: None,
                provenance: None,
            }],
            extensions: BTreeMap::new(),
        };
        assert_eq!(
            recv.apply_detail(det1.clone(), t0).expect("det1"),
            ApplyOutcome::Applied
        );
        assert_eq!(
            recv.engine()
                .evaluate_safety(&ikey, Discipline::Fire, t0)
                .effective_status,
            SceneStatus::ReportedSecure
        );
        audit.drain_all(64).expect("drain det1");

        // Saturate the single-slot outbox!
        sink.online
            .store(false, std::sync::atomic::Ordering::Release);
        audit
            .record_protected(&AuditEvent::new(
                t0,
                AuditFamily::Read,
                AuditOperation::DiscoveryRead,
                AuditOutcome::Succeeded,
            ))
            .expect("fill 1-slot outbox");
        let enqueued_before_prot = audit.health().enqueued;

        // N2: Newer detail rev 2 withdraws safety while retaining unit_history ->
        //     must fail audit AND immediately invalidate cached ReportedSecure +
        //     persist max_detail_revision=2 so rev 1 cannot replay!
        let det2 = IncidentDetail {
            detail_revision: 2,
            quality: QualityMap {
                notes: Some(QualityAxis {
                    capture: CaptureLevel::Complete,
                    disclosure: DisclosureLevel::Withheld,
                    reasons: vec![],
                }),
                unit_history: Some(QualityAxis {
                    capture: CaptureLevel::Complete,
                    disclosure: DisclosureLevel::Full,
                    reasons: vec![],
                }),
                safety: Some(QualityAxis {
                    capture: CaptureLevel::Complete,
                    disclosure: DisclosureLevel::Withheld,
                    reasons: vec![],
                }),
                ..Default::default()
            },
            safety: None,
            timeline: vec![],
            ..det1.clone()
        };
        assert_eq!(
            recv.apply_detail(det2, t0 + Duration::seconds(1)),
            Err(BackendError::Audit(AuditError::Full)),
            "[{}] positive detail rev 2 must fail when outbox full",
            bundle.name
        );
        assert_eq!(
            recv.engine()
                .evaluate_safety(&ikey, Discipline::Fire, t0 + Duration::seconds(1))
                .effective_status,
            SceneStatus::Unknown,
            "[{}] N2: superseded ReportedSecure safety MUST be invalidated immediately",
            bundle.name
        );
        assert!(
            recv.engine().detail(&ikey).is_none(),
            "[{}] N2: positive rev 2 detail must NOT be installed without audit",
            bundle.name
        );
        // N12: Dropped protective audit event MUST NOT increment `enqueued`, MUST increment `audit_gaps`!
        let h_after_n2 = audit.health();
        assert_eq!(
            h_after_n2.enqueued, enqueued_before_prot,
            "[{}] N12: dropped protective event must not be counted as enqueued",
            bundle.name
        );
        assert!(
            h_after_n2.audit_gaps >= 1,
            "[{}] N12: dropped protective event must increment manager audit_gaps",
            bundle.name
        );

        // S2 + R3-1 + R5-2: Mixed update with rev 3 location + notes withdrawal +
        // new incident inc-2 under full outbox, followed by repeated withheld
        // rev 5 expanding notes (`Withheld -> Full`) while keeping location
        // withheld -> redacted_revision advances to 5 so delayed rev 4 CANNOT
        // restore address after recovery!
        let mut inc1_r3 = inc1_r1.clone();
        inc1_r3.revision = 3;
        inc1_r3.detail_revision = Some(2);
        inc1_r3.quality.notes = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Withheld,
            reasons: vec!["policy_redacted".into()],
        });
        inc1_r3.timeline = None;
        inc1_r3.location = Location {
            availability: Some(LocationAvailability::Withheld),
            ..Default::default()
        };
        let inc2 = sample_incident("inc-2", 1, None, QueueState::Working, t0, false);
        let (raw_mix, feed_mix) = sample_roster_feed(
            &fkey.publisher,
            &fkey.feed,
            &gen1,
            1,
            t0 + Duration::seconds(2),
            vec![inc1_r3.clone(), inc2.clone()],
        );
        assert_eq!(
            recv.apply_feed(&raw_mix, feed_mix, t0 + Duration::seconds(2)),
            Err(BackendError::Audit(AuditError::Full))
        );
        let redacted_inc = recv.engine().incident(&ikey).expect("inc-1 still present");
        assert_eq!(
            redacted_inc.location.availability,
            Some(LocationAvailability::Withheld),
            "[{}] S2: location withdrawal must apply under saturation",
            bundle.name
        );
        assert!(redacted_inc.location.text.is_none() && redacted_inc.location.civic.is_none());
        assert!(
            recv.engine()
                .incident(&IncidentKey::new(&fkey.publisher, &fkey.feed, "inc-2"))
                .is_none(),
            "[{}] S2: unaudited positive inc-2 must NOT be committed",
            bundle.name
        );

        // R3-1: Repeated withheld rev 5 arrives under saturation — even while
        // expanding an unrelated domain (`notes: Withheld -> Full`), location
        // remains withheld so `redacted_revision` MUST still advance to 5!
        let mut inc1_r5 = inc1_r3.clone();
        inc1_r5.revision = 5;
        inc1_r5.quality.notes = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Full,
            reasons: vec![],
        });
        let (raw_mix5, feed_mix5) = sample_roster_feed(
            &fkey.publisher,
            &fkey.feed,
            &gen1,
            2,
            t0 + Duration::seconds(2),
            vec![inc1_r5.clone(), inc2],
        );
        assert_eq!(
            recv.apply_feed(&raw_mix5, feed_mix5, t0 + Duration::seconds(2)),
            Err(BackendError::Audit(AuditError::Full))
        );

        // Restart receiver from backend, restore audit, and prove:
        // (a) rev 1 detail replay is fenced (Stale),
        // (b) delayed intermediate rev 4 incident with old address is blocked by redacted_revision=5,
        // (c) rev 5 itself applies cleanly once audit recovers!
        sink.online
            .store(true, std::sync::atomic::Ordering::Release);
        audit.drain_all(64).expect("drain recover");
        let mut restarted = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("reopen");
        assert_eq!(
            restarted
                .apply_detail(det1, t0 + Duration::seconds(3))
                .expect("stale det1"),
            ApplyOutcome::Stale,
            "[{}] N2: rev 1 detail replay must stay fenced after restart",
            bundle.name
        );
        let mut inc1_r4 = inc1_r1.clone();
        inc1_r4.revision = 4;
        let (raw_r4, feed_r4) = sample_roster_feed(
            &fkey.publisher,
            &fkey.feed,
            &gen1,
            1,
            t0 + Duration::seconds(3),
            vec![inc1_r4],
        );
        restarted
            .apply_feed(&raw_r4, feed_r4, t0 + Duration::seconds(3))
            .expect("apply r4");
        let after_r4 = restarted.engine().incident(&ikey).expect("inc-1");
        assert_eq!(
            after_r4.location.availability,
            Some(LocationAvailability::Withheld),
            "[{}] R3-1: delayed rev 4 MUST NOT undo rev 5 protective redaction fence",
            bundle.name
        );
        assert!(after_r4.location.text.is_none());
        audit.drain_all(64).expect("drain r4");

        let (raw_r5, feed_r5) = sample_roster_feed(
            &fkey.publisher,
            &fkey.feed,
            &gen1,
            2,
            t0 + Duration::seconds(4),
            vec![inc1_r5],
        );
        restarted
            .apply_feed(&raw_r5, feed_r5, t0 + Duration::seconds(4))
            .expect("apply r5");
        assert_eq!(restarted.engine().incident(&ikey).expect("r5").revision, 5);
        audit.drain_all(64).expect("drain r5");

        // R3-1 (repeated radio-channel removal): rev 1 has TAC-3, rev 2 removes
        // radio_channel under saturation, rev 4 keeps radio_channel=None under
        // saturation -> delayed rev 3 with TAC-3 MUST be blocked after recovery!
        let fkey_rad = FeedKey::new("cad.harlow.example", "r4-radio-fence");
        let ikey_rad = IncidentKey::new(&fkey_rad.publisher, &fkey_rad.feed, "inc-rad");
        let mut recv_rad = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey_rad.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("open rad");
        let mut inc_rad_r1 = sample_incident("inc-rad", 1, None, QueueState::Working, t0, false);
        inc_rad_r1.quality = QualityMap::default();
        inc_rad_r1.serving_agencies[0].radio_channel = Some("DISP-1".into());
        inc_rad_r1.radio_channel = Some("TAC-3".into());
        inc_rad_r1.safety_report_available = Some(true);
        let (raw_rad1, feed_rad1) = sample_roster_feed(
            &fkey_rad.publisher,
            &fkey_rad.feed,
            &gen1,
            0,
            t0,
            vec![inc_rad_r1.clone()],
        );
        recv_rad.apply_feed(&raw_rad1, feed_rad1, t0).expect("rad1");
        audit.drain_all(64).expect("drain rad1");

        sink.online.store(false, Ordering::Release);
        audit
            .record_protected(&AuditEvent::new(
                t0,
                AuditFamily::Read,
                AuditOperation::DiscoveryRead,
                AuditOutcome::Succeeded,
            ))
            .expect("fill outbox rad");
        let mut inc_rad_r2 = inc_rad_r1.clone();
        inc_rad_r2.revision = 2;
        inc_rad_r2.radio_channel = None;
        let (raw_rad2, feed_rad2) = sample_roster_feed(
            &fkey_rad.publisher,
            &fkey_rad.feed,
            &gen1,
            1,
            t0 + Duration::seconds(1),
            vec![inc_rad_r2.clone()],
        );
        assert_eq!(
            recv_rad.apply_feed(&raw_rad2, feed_rad2, t0 + Duration::seconds(1)),
            Err(BackendError::Audit(AuditError::Full))
        );
        let mut inc_rad_r4 = inc_rad_r2;
        inc_rad_r4.revision = 4;
        let (raw_rad4, feed_rad4) = sample_roster_feed(
            &fkey_rad.publisher,
            &fkey_rad.feed,
            &gen1,
            2,
            t0 + Duration::seconds(2),
            vec![inc_rad_r4],
        );
        assert_eq!(
            recv_rad.apply_feed(&raw_rad4, feed_rad4, t0 + Duration::seconds(2)),
            Err(BackendError::Audit(AuditError::Full))
        );

        sink.online.store(true, Ordering::Release);
        audit.drain_all(64).expect("drain rad recover");
        let mut inc_rad_r3 = inc_rad_r1;
        inc_rad_r3.revision = 3;
        let (raw_rad3, feed_rad3) = sample_roster_feed(
            &fkey_rad.publisher,
            &fkey_rad.feed,
            &gen1,
            1,
            t0 + Duration::seconds(3),
            vec![inc_rad_r3],
        );
        recv_rad
            .apply_feed(&raw_rad3, feed_rad3, t0 + Duration::seconds(3))
            .expect("apply rad3");
        assert!(
            recv_rad
                .engine()
                .incident(&ikey_rad)
                .expect("inc-rad")
                .radio_channel
                .is_none(),
            "[{}] R3-1: delayed rev 3 MUST NOT restore radio_channel past repeated rev 4 fence",
            bundle.name
        );
        audit.drain_all(64).expect("drain rad3");

        // R3-1 (repeated Some([]) assignment removal independently):
        // rev 1 has unit E41 (with radio_channel + safetyReportAvailable=true);
        // rev 2 & rev 4 both report `units: Some([])` under saturation ->
        // delayed rev 3 MUST NOT restore E41 after recovery!
        let fkey_u = FeedKey::new("cad.harlow.example", "r5-units-empty-fence");
        let ikey_u = IncidentKey::new(&fkey_u.publisher, &fkey_u.feed, "inc-u");
        let mut recv_u = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey_u.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("open u");
        let e41 = UnitAssignment {
            assignment_id: "asg-e41".into(),
            id: "E41".into(),
            callsign: "E41".into(),
            agency: "riverbendfire.example".into(),
            kind: UnitKind {
                local: "ENG".into(),
                common: CommonMapping::Unmapped,
            },
            status: UnitStatus {
                local: "DISP".into(),
                primary: CommonMapping::Unmapped,
                secondary: vec![],
            },
            dispatched_at: Some(t0),
            status_at: Some(t0),
            active: true,
        };
        let mut inc_u_r1 = sample_incident("inc-u", 1, None, QueueState::Working, t0, false);
        inc_u_r1.quality = QualityMap::default();
        inc_u_r1.serving_agencies[0].radio_channel = Some("DISP-1".into());
        inc_u_r1.radio_channel = Some("TAC-1".into());
        inc_u_r1.safety_report_available = Some(true);
        inc_u_r1.units = Some(vec![e41.clone()]);
        let (raw_u1, feed_u1) = sample_roster_feed(
            &fkey_u.publisher,
            &fkey_u.feed,
            &gen1,
            0,
            t0,
            vec![inc_u_r1.clone()],
        );
        recv_u.apply_feed(&raw_u1, feed_u1, t0).expect("u1");
        audit.drain_all(64).expect("drain u1");

        sink.online.store(false, Ordering::Release);
        audit
            .record_protected(&AuditEvent::new(
                t0,
                AuditFamily::Read,
                AuditOperation::DiscoveryRead,
                AuditOutcome::Succeeded,
            ))
            .expect("fill outbox u");
        let mut inc_u_r2 = inc_u_r1.clone();
        inc_u_r2.revision = 2;
        inc_u_r2.units = Some(vec![]);
        let (raw_u2, feed_u2) = sample_roster_feed(
            &fkey_u.publisher,
            &fkey_u.feed,
            &gen1,
            1,
            t0 + Duration::seconds(1),
            vec![inc_u_r2.clone()],
        );
        assert_eq!(
            recv_u.apply_feed(&raw_u2, feed_u2, t0 + Duration::seconds(1)),
            Err(BackendError::Audit(AuditError::Full))
        );
        let mut inc_u_r4 = inc_u_r2;
        inc_u_r4.revision = 4;
        let (raw_u4, feed_u4) = sample_roster_feed(
            &fkey_u.publisher,
            &fkey_u.feed,
            &gen1,
            2,
            t0 + Duration::seconds(2),
            vec![inc_u_r4],
        );
        assert_eq!(
            recv_u.apply_feed(&raw_u4, feed_u4, t0 + Duration::seconds(2)),
            Err(BackendError::Audit(AuditError::Full))
        );

        sink.online.store(true, Ordering::Release);
        audit.drain_all(64).expect("drain u recover");
        let mut inc_u_r3 = inc_u_r1.clone();
        inc_u_r3.revision = 3;
        let (raw_u3, feed_u3) = sample_roster_feed(
            &fkey_u.publisher,
            &fkey_u.feed,
            &gen1,
            1,
            t0 + Duration::seconds(3),
            vec![inc_u_r3],
        );
        recv_u
            .apply_feed(&raw_u3, feed_u3, t0 + Duration::seconds(3))
            .expect("apply u3");
        assert!(
            recv_u
                .engine()
                .incident(&ikey_u)
                .expect("inc-u")
                .units
                .as_deref()
                .unwrap_or(&[])
                .is_empty(),
            "[{}] R3-1: delayed rev 3 MUST NOT restore unit removed in rev 2 & rev 4",
            bundle.name
        );
        audit.drain_all(64).expect("drain u3");

        // R3-1 (repeated safetyReportAvailable=false independently):
        // rev 1 has safetyReportAvailable=true; rev 2 sets false under saturation;
        // rev 4 repeats false while adding a new unit E42 (so units-subset is false!)
        // -> delayed rev 3 MUST NOT restore safetyReportAvailable=true after recovery!
        let fkey_sf = FeedKey::new("cad.harlow.example", "r5-safety-false-fence");
        let ikey_sf = IncidentKey::new(&fkey_sf.publisher, &fkey_sf.feed, "inc-sf");
        let mut recv_sf = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey_sf.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("open sf");
        let mut inc_sf_r1 = inc_u_r1;
        inc_sf_r1.id = "inc-sf".into();
        let (raw_sf1, feed_sf1) = sample_roster_feed(
            &fkey_sf.publisher,
            &fkey_sf.feed,
            &gen1,
            0,
            t0,
            vec![inc_sf_r1.clone()],
        );
        recv_sf.apply_feed(&raw_sf1, feed_sf1, t0).expect("sf1");
        audit.drain_all(64).expect("drain sf1");

        sink.online.store(false, Ordering::Release);
        audit
            .record_protected(&AuditEvent::new(
                t0,
                AuditFamily::Read,
                AuditOperation::DiscoveryRead,
                AuditOutcome::Succeeded,
            ))
            .expect("fill outbox sf");
        let mut inc_sf_r2 = inc_sf_r1.clone();
        inc_sf_r2.revision = 2;
        inc_sf_r2.safety_report_available = Some(false);
        let (raw_sf2, feed_sf2) = sample_roster_feed(
            &fkey_sf.publisher,
            &fkey_sf.feed,
            &gen1,
            1,
            t0 + Duration::seconds(1),
            vec![inc_sf_r2.clone()],
        );
        assert_eq!(
            recv_sf.apply_feed(&raw_sf2, feed_sf2, t0 + Duration::seconds(1)),
            Err(BackendError::Audit(AuditError::Full))
        );
        let mut inc_sf_r4 = inc_sf_r2;
        inc_sf_r4.revision = 4;
        let e42 = UnitAssignment {
            assignment_id: "asg-e42".into(),
            id: "E42".into(),
            callsign: "E42".into(),
            ..e41
        };
        inc_sf_r4.units.as_mut().expect("units").push(e42);
        let (raw_sf4, feed_sf4) = sample_roster_feed(
            &fkey_sf.publisher,
            &fkey_sf.feed,
            &gen1,
            2,
            t0 + Duration::seconds(2),
            vec![inc_sf_r4],
        );
        assert_eq!(
            recv_sf.apply_feed(&raw_sf4, feed_sf4, t0 + Duration::seconds(2)),
            Err(BackendError::Audit(AuditError::Full))
        );

        sink.online.store(true, Ordering::Release);
        audit.drain_all(64).expect("drain sf recover");
        let mut inc_sf_r3 = inc_sf_r1;
        inc_sf_r3.revision = 3;
        let (raw_sf3, feed_sf3) = sample_roster_feed(
            &fkey_sf.publisher,
            &fkey_sf.feed,
            &gen1,
            1,
            t0 + Duration::seconds(3),
            vec![inc_sf_r3],
        );
        recv_sf
            .apply_feed(&raw_sf3, feed_sf3, t0 + Duration::seconds(3))
            .expect("apply sf3");
        assert_ne!(
            recv_sf
                .engine()
                .incident(&ikey_sf)
                .expect("inc-sf")
                .safety_report_available,
            Some(true),
            "[{}] R3-1: delayed rev 3 MUST NOT restore safetyReportAvailable=true past rev 4 fence",
            bundle.name
        );
        audit.drain_all(64).expect("drain sf3");

        // S2 (full -> filtered): Replacing exact address with generalized text under
        // saturation MUST clear the superseded exact address instead of keeping it!
        let fkey_filt = FeedKey::new("cad.harlow.example", "r2-loc-filter");
        let ikey_filt = IncidentKey::new(&fkey_filt.publisher, &fkey_filt.feed, "inc-loc");
        let mut recv_filt = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey_filt.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("open filt");
        let mut inc_loc_full = sample_incident("inc-loc", 1, None, QueueState::Working, t0, false);
        inc_loc_full.quality.location = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Full,
            reasons: vec![],
        });
        let (raw_lf, feed_lf) = sample_roster_feed(
            &fkey_filt.publisher,
            &fkey_filt.feed,
            &gen1,
            0,
            t0,
            vec![inc_loc_full.clone()],
        );
        recv_filt.apply_feed(&raw_lf, feed_lf, t0).expect("lf1");
        audit.drain_all(64).expect("drain lf1");

        sink.online
            .store(false, std::sync::atomic::Ordering::Release);
        audit
            .record_protected(&AuditEvent::new(
                t0,
                AuditFamily::Read,
                AuditOperation::DiscoveryRead,
                AuditOutcome::Succeeded,
            ))
            .expect("fill outbox filt");
        let mut inc_loc_filtered = inc_loc_full;
        inc_loc_filtered.revision = 2;
        inc_loc_filtered.quality.location = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Filtered,
            reasons: vec!["policy_redacted".into()],
        });
        inc_loc_filtered.location.text = Some("400 block N Granary St".into());
        inc_loc_filtered.location.place_name = Some("General Area".into());
        let (raw_lfilt, feed_lfilt) = sample_roster_feed(
            &fkey_filt.publisher,
            &fkey_filt.feed,
            &gen1,
            1,
            t0 + Duration::seconds(1),
            vec![inc_loc_filtered],
        );
        assert_eq!(
            recv_filt.apply_feed(&raw_lfilt, feed_lfilt, t0 + Duration::seconds(1)),
            Err(BackendError::Audit(AuditError::Full))
        );
        let scrubbed_loc = recv_filt.engine().incident(&ikey_filt).expect("inc-loc");
        assert!(
            scrubbed_loc.location.text.is_none() && scrubbed_loc.location.place_name.is_none(),
            "[{}] S2: full->filtered under saturation MUST clear superseded exact text/placeName",
            bundle.name
        );
        sink.online
            .store(true, std::sync::atomic::Ordering::Release);
        audit.drain_all(64).expect("drain after filt");

        // 2. N1: Both exact replay AND a complete roster removing inc-n1-b while
        //    retaining inc-n1 at the same revision MUST NOT restore inc-n1's inline
        //    narrative when outbox is full (removal applies protectively; narrative stays stripped)!
        let fkey_n1 = FeedKey::new("cad.harlow.example", "r2-n1-inline");
        let ikey_n1 = IncidentKey::new(&fkey_n1.publisher, &fkey_n1.feed, "inc-n1");
        let ikey_n1_b = IncidentKey::new(&fkey_n1.publisher, &fkey_n1.feed, "inc-n1-b");
        let mut recv_n1 = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey_n1.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("open n1");
        let mut inc_n1 = sample_incident("inc-n1", 1, None, QueueState::Working, t0, true);
        inc_n1.quality.notes = Some(QualityAxis {
            capture: CaptureLevel::Complete,
            disclosure: DisclosureLevel::Full,
            reasons: vec![],
        });
        let inc_n1_b = sample_incident("inc-n1-b", 1, None, QueueState::Working, t0, false);
        let (raw_n1, feed_n1) = sample_roster_feed(
            &fkey_n1.publisher,
            &fkey_n1.feed,
            &gen1,
            0,
            t0,
            vec![inc_n1.clone(), inc_n1_b],
        );
        recv_n1
            .apply_feed(&raw_n1, feed_n1.clone(), t0)
            .expect("initial n1");
        audit.drain_all(64).expect("drain n1");

        // Restart drops inline timeline; saturate outbox; exact replay must fail audit!
        let mut recv_n1_restarted = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey_n1.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("reopen n1");
        assert!(
            recv_n1_restarted
                .engine()
                .incident(&ikey_n1)
                .expect("loaded")
                .timeline
                .is_none()
        );
        sink.online
            .store(false, std::sync::atomic::Ordering::Release);
        audit
            .record_protected(&AuditEvent::new(
                t0,
                AuditFamily::Read,
                AuditOperation::DiscoveryRead,
                AuditOutcome::Succeeded,
            ))
            .expect("fill outbox n1");
        assert_eq!(
            recv_n1_restarted.apply_feed(&raw_n1, feed_n1, t0 + Duration::seconds(1)),
            Err(BackendError::Audit(AuditError::Full)),
            "[{}] N1: exact replay restoring inline narrative must require audit",
            bundle.name
        );
        assert!(
            recv_n1_restarted
                .engine()
                .incident(&ikey_n1)
                .expect("still present")
                .timeline
                .is_none(),
            "[{}] N1: rejected replay must NOT install inline narrative in memory",
            bundle.name
        );
        // Complete roster removing inc-n1-b while keeping inc-n1 (same rev with inline timeline):
        // must fail audit, remove inc-n1-b protectively, and NOT restore inc-n1's narrative!
        let (raw_n1_rem_b, feed_n1_rem_b) = sample_roster_feed(
            &fkey_n1.publisher,
            &fkey_n1.feed,
            &gen1,
            1,
            t0 + Duration::seconds(2),
            vec![inc_n1],
        );
        assert_eq!(
            recv_n1_restarted.apply_feed(&raw_n1_rem_b, feed_n1_rem_b, t0 + Duration::seconds(2)),
            Err(BackendError::Audit(AuditError::Full)),
            "[{}] N1: removal + inline restore under saturation must NOT bypass required audit",
            bundle.name
        );
        assert!(
            recv_n1_restarted.engine().incident(&ikey_n1_b).is_none(),
            "[{}] N1: removed inc-n1-b must be removed protectively",
            bundle.name
        );
        assert!(
            recv_n1_restarted
                .engine()
                .incident(&ikey_n1)
                .expect("inc-n1 kept")
                .timeline
                .is_none(),
            "[{}] N1: inc-n1 inline narrative MUST NOT be restored under saturation",
            bundle.name
        );
        sink.online
            .store(true, std::sync::atomic::Ordering::Release);
        audit.drain_all(64).expect("drain after n1");

        // 3. N4: External offline receiver purge MUST be observed by live DurableReceiver
        //    on record_not_modified (304) AND no-delta sweep!
        let mut offline_purger = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey_n1.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("offline purger");
        let purge_rep = offline_purger
            .purge(Some("inc-n1"), false, t0 + Duration::seconds(5), true)
            .expect("purge");
        assert_eq!(purge_rep.incidents_affected, 1);
        audit.drain_all(64).expect("drain purge");
        assert_eq!(
            recv_n1_restarted
                .record_not_modified(t0 + Duration::seconds(6))
                .expect("sync on 304"),
            ApplyOutcome::Duplicate
        );
        assert!(
            recv_n1_restarted.engine().incident(&ikey_n1).is_none(),
            "[{}] N4: live receiver MUST drop externally purged incident on 304",
            bundle.name
        );

        // 4. N3: Mixed resource inventory withdrawing R1 while adding R2 under full outbox
        //    MUST remove R1 and NOT add R2!
        let fkey_res = FeedKey::new("cad.harlow.example", "r2-fleet");
        let mut recv_res = DurableReceiver::open(
            bundle.receiver.clone(),
            fkey_res.clone(),
            ReceiverConfig::default(),
            Some(audit.clone()),
        )
        .expect("open res");
        let r1 = FleetResource {
            agency: "riverbendfire.example".into(),
            id: "E41".into(),
            callsign: "E41".into(),
            kind: UnitKind {
                local: "ENG".into(),
                common: CommonMapping::Unmapped,
            },
            status: UnitStatus {
                local: "AV".into(),
                primary: CommonMapping::Unmapped,
                secondary: vec![],
            },
            revision: 1,
            status_at: Some(t0),
            assigned_incident: None,
            point: None,
        };
        let r2 = FleetResource {
            id: "E42".into(),
            callsign: "E42".into(),
            ..r1.clone()
        };
        let rf1 = ResourceFeed {
            version: "0.1".into(),
            kind: FeedKind::Resources,
            publisher: fkey_res.publisher.clone(),
            agency: "harlow.example".into(),
            agencies: vec![],
            feed: fkey_res.feed.clone(),
            generation: gen1.clone(),
            sequence: 0,
            published_at: t0,
            registries: BTreeMap::new(),
            mapping_revision: None,
            source: SourceInfo {
                mode: SourceMode::Roster,
                closures: Some(ClosureCapability::Explicit),
                coverage: Coverage::Complete,
                verified_at: Some(t0),
                last_observation_at: None,
            },
            quality: None,
            critical_extensions: vec![],
            resources: vec![r1.clone()],
            extensions: BTreeMap::new(),
        };
        let raw_rf1 = serde_json::to_value(&rf1).expect("rf1 json");
        recv_res
            .apply_resource_feed(&raw_rf1, rf1.clone(), t0)
            .expect("rf1");
        audit.drain_all(64).expect("drain rf1");

        sink.online
            .store(false, std::sync::atomic::Ordering::Release);
        audit
            .record_protected(&AuditEvent::new(
                t0,
                AuditFamily::Read,
                AuditOperation::DiscoveryRead,
                AuditOutcome::Succeeded,
            ))
            .expect("fill outbox res");
        let rf2 = ResourceFeed {
            sequence: 1,
            published_at: t0 + Duration::seconds(2),
            source: SourceInfo {
                mode: SourceMode::Roster,
                closures: Some(ClosureCapability::Explicit),
                coverage: Coverage::Complete,
                verified_at: Some(t0 + Duration::seconds(2)),
                last_observation_at: None,
            },
            resources: vec![r2],
            ..rf1
        };
        let raw_rf2 = serde_json::to_value(&rf2).expect("rf2 json");
        assert_eq!(
            recv_res.apply_resource_feed(&raw_rf2, rf2, t0 + Duration::seconds(2)),
            Err(BackendError::Audit(AuditError::Full)),
            "[{}] N3: mixed resource update must fail audit for positive addition",
            bundle.name
        );
        assert!(
            !recv_res
                .engine()
                .resources()
                .contains_key(&ResourceKey::new("riverbendfire.example", "E41")),
            "[{}] N3: withdrawn resource E41 MUST be removed protectively",
            bundle.name
        );
        assert!(
            !recv_res
                .engine()
                .resources()
                .contains_key(&ResourceKey::new("riverbendfire.example", "E42")),
            "[{}] N3: unaudited added resource E42 MUST NOT be installed",
            bundle.name
        );
    }
}

#[test]
fn sqlite_structured_query_excludes_quarantined_feeds_and_incidents_by_default() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(SqliteStore::open(dir.path().join("q.sqlite3")).expect("open sqlite"));
    let t0 = OffsetDateTime::UNIX_EPOCH + Duration::seconds(1_700_000_000);
    let fkey = FeedKey::new("cad.harlow.example", "q-feed");
    let gen1 = uuid::Uuid::new_v4().to_string();

    let mut recv =
        DurableReceiver::open(store.clone(), fkey.clone(), ReceiverConfig::default(), None)
            .expect("open recv");
    let inc1 = sample_incident("inc-1", 1, None, QueueState::Working, t0, false);
    let inc2 = sample_incident("inc-2", 1, None, QueueState::Working, t0, false);
    let (raw0, feed0) = sample_roster_feed(
        &fkey.publisher,
        &fkey.feed,
        &gen1,
        0,
        t0,
        vec![inc1.clone(), inc2],
    );
    recv.apply_feed(&raw0, feed0, t0).expect("seq 0");
    assert_eq!(
        store
            .query_incidents(&IncidentQuery {
                publisher: fkey.publisher.clone(),
                feed: fkey.feed.clone(),
                ..Default::default()
            })
            .expect("query baseline")
            .len(),
        2
    );

    // 1. Incident-level quarantine on partial feed: inc-1 gets unknown critical extension at rev 2.
    let mut inc1_q = inc1;
    inc1_q.revision = 2;
    inc1_q.critical_extensions = vec!["ext:harlow.example:unknown-policy".into()];
    let mut partial_feed = IncidentFeed {
        version: "0.1".into(),
        kind: FeedKind::Incidents,
        publisher: fkey.publisher.clone(),
        agency: "harlow.example".into(),
        agencies: vec![],
        feed: fkey.feed.clone(),
        generation: gen1.clone(),
        sequence: 1,
        published_at: t0 + Duration::seconds(1),
        registries: BTreeMap::new(),
        mapping_revision: None,
        source: SourceInfo {
            mode: SourceMode::Roster,
            closures: Some(ClosureCapability::Explicit),
            coverage: Coverage::Partial,
            verified_at: Some(t0 + Duration::seconds(1)),
            last_observation_at: None,
        },
        critical_extensions: vec![],
        incidents: vec![inc1_q],
        extensions: BTreeMap::new(),
    };
    let raw1 = serde_json::to_value(&partial_feed).expect("raw1");
    recv.apply_feed(&raw1, partial_feed.clone(), t0 + Duration::seconds(1))
        .expect("seq 1");

    let default_hits = store
        .query_incidents(&IncidentQuery {
            publisher: fkey.publisher.clone(),
            feed: fkey.feed.clone(),
            ..Default::default()
        })
        .expect("default excludes inc-1");
    assert_eq!(default_hits.len(), 1);
    assert_eq!(default_hits[0].incident_id, "inc-2");
    assert!(!default_hits[0].quarantined);

    let included = store
        .query_incidents(&IncidentQuery {
            publisher: fkey.publisher.clone(),
            feed: fkey.feed.clone(),
            include_quarantined: true,
            ..Default::default()
        })
        .expect("include quarantined");
    assert_eq!(included.len(), 2);
    assert!(
        included
            .iter()
            .any(|r| r.incident_id == "inc-1" && r.quarantined)
    );
    assert!(
        included
            .iter()
            .any(|r| r.incident_id == "inc-2" && !r.quarantined)
    );

    // 2. Feed-level quarantine hides ALL rows by default and marks ALL rows quarantined when included!
    partial_feed.sequence = 2;
    partial_feed.incidents = vec![];
    partial_feed.critical_extensions = vec!["ext:harlow.example:unknown-feed-crit".into()];
    let raw2 = serde_json::to_value(&partial_feed).expect("raw2");
    assert_eq!(
        recv.apply_feed(&raw2, partial_feed, t0 + Duration::seconds(2))
            .expect("feed quarantine"),
        ApplyOutcome::Quarantined
    );
    assert!(
        store
            .query_incidents(&IncidentQuery {
                publisher: fkey.publisher.clone(),
                feed: fkey.feed.clone(),
                ..Default::default()
            })
            .expect("feed quarantined excluded")
            .is_empty()
    );
    let all_q = store
        .query_incidents(&IncidentQuery {
            publisher: fkey.publisher.clone(),
            feed: fkey.feed.clone(),
            include_quarantined: true,
            ..Default::default()
        })
        .expect("feed quarantined included");
    assert_eq!(all_q.len(), 2);
    assert!(all_q.iter().all(|r| r.quarantined));
}

#[cfg(unix)]
#[test]
fn sqlite_export_lock_canonicalizes_symlink_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let real_dir = dir.path().join("real");
    let link_dir = dir.path().join("link");
    std::fs::create_dir_all(&real_dir).expect("mkdir real");
    std::fs::create_dir_all(&link_dir).expect("mkdir link");

    let real_db = real_dir.join("seamline.sqlite3");
    let store_real = Arc::new(SqliteStore::open(&real_db).expect("open real sqlite"));

    let link_db = link_dir.join("alias.sqlite3");
    std::os::unix::fs::symlink(&real_db, &link_db).expect("symlink db");
    let store_link = Arc::new(SqliteStore::open(&link_db).expect("open symlink sqlite"));

    let fkey = FeedKey::new("cad.harlow.example", "symlink-lock-feed");
    let guard = store_real
        .acquire_feed_export_lock(&fkey)
        .expect("acquire real export lock");

    let acquired = Arc::new(AtomicBool::new(false));
    let acquired_bg = acquired.clone();
    let store_link_bg = store_link.clone();
    let fkey_bg = fkey.clone();
    let handle = std::thread::spawn(move || {
        let _bg_guard = store_link_bg
            .acquire_feed_export_lock(&fkey_bg)
            .expect("acquire symlink export lock");
        acquired_bg.store(true, Ordering::Release);
    });

    std::thread::sleep(std::time::Duration::from_millis(40));
    assert!(
        !acquired.load(Ordering::Acquire),
        "N7: symlink handle MUST block on the same canonical export lock"
    );
    drop(guard);
    handle.join().expect("join symlink lock waiter");
    assert!(
        acquired.load(Ordering::Acquire),
        "N7: symlink handle must acquire export lock once real lock drops"
    );
}

struct ConflictThenLoadFailBackend {
    inner: Arc<FsStore>,
    arm_conflict: AtomicBool,
    fail_next_load: AtomicBool,
}

impl ConflictThenLoadFailBackend {
    fn new(inner: Arc<FsStore>) -> Self {
        Self {
            inner,
            arm_conflict: AtomicBool::new(false),
            fail_next_load: AtomicBool::new(false),
        }
    }

    fn arm(&self) {
        self.arm_conflict.store(true, Ordering::Release);
        self.fail_next_load.store(false, Ordering::Release);
    }
}

impl ReceiverBackend for ConflictThenLoadFailBackend {
    fn load(&self, key: &FeedKey) -> StoreResult<Loaded<ReceiverState>> {
        if self.fail_next_load.swap(false, Ordering::AcqRel) {
            return Err(BackendError::Unavailable);
        }
        ReceiverBackend::load(&*self.inner, key)
    }

    fn commit(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        changes: &ReceiverChanges,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt> {
        if self.arm_conflict.swap(false, Ordering::AcqRel) {
            self.fail_next_load.store(true, Ordering::Release);
            return Err(BackendError::Conflict {
                actual: CommitVersion(expected.0 + 1),
            });
        }
        ReceiverBackend::commit(&*self.inner, key, expected, changes, audit)
    }
}

#[test]
fn receiver_conflict_reload_failure_applies_protective_suppression() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fs = Arc::new(FsStore::open(dir.path()).expect("open fs"));
    let faulty = Arc::new(ConflictThenLoadFailBackend::new(fs));
    let t0 = OffsetDateTime::UNIX_EPOCH + Duration::seconds(1_700_000_000);
    let gen1 = uuid::Uuid::new_v4().to_string();

    // 1. apply_feed: CAS conflict followed by failed reload MUST apply staged withdrawal and latch degraded!
    let fk_feed = FeedKey::new("cad.harlow.example", "s11-feed");
    let ik_feed = IncidentKey::new(&fk_feed.publisher, &fk_feed.feed, "inc-1");
    let mut recv = DurableReceiver::open(
        faulty.clone(),
        fk_feed.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("open feed");
    let inc1 = sample_incident("inc-1", 1, Some(1), QueueState::Working, t0, false);
    let (raw0, feed0) = sample_roster_feed(
        &fk_feed.publisher,
        &fk_feed.feed,
        &gen1,
        0,
        t0,
        vec![inc1.clone()],
    );
    recv.apply_feed(&raw0, feed0, t0).expect("seed inc-1");
    let (raw_empty, feed_empty) = sample_roster_feed(
        &fk_feed.publisher,
        &fk_feed.feed,
        &gen1,
        1,
        t0 + Duration::seconds(1),
        vec![],
    );
    faulty.arm();
    assert_eq!(
        recv.apply_feed(&raw_empty, feed_empty, t0 + Duration::seconds(1)),
        Err(BackendError::Unavailable)
    );
    assert!(
        recv.is_degraded(),
        "S11: apply_feed conflict reload failure must latch degraded"
    );
    assert!(
        recv.engine().incident(&ik_feed).is_none(),
        "S11: apply_feed conflict reload failure must apply withdrawal in memory"
    );

    // 2. apply_detail: CAS conflict followed by failed reload MUST invalidate cached ReportedSecure safety!
    let fk_det = FeedKey::new("cad.harlow.example", "s11-detail");
    let ik_det = IncidentKey::new(&fk_det.publisher, &fk_det.feed, "inc-1");
    let mut recv_det = DurableReceiver::open(
        faulty.clone(),
        fk_det.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("open det");
    let mut inc_s = inc1;
    inc_s.quality.safety = Some(QualityAxis {
        capture: CaptureLevel::Complete,
        disclosure: DisclosureLevel::Full,
        reasons: vec![],
    });
    let (raw_d0, feed_d0) =
        sample_roster_feed(&fk_det.publisher, &fk_det.feed, &gen1, 0, t0, vec![inc_s]);
    recv_det
        .apply_feed(&raw_d0, feed_d0, t0)
        .expect("seed det feed");
    let det1 = IncidentDetail {
        version: "0.1".into(),
        kind: "incident_detail".into(),
        publisher: fk_det.publisher.clone(),
        feed: fk_det.feed.clone(),
        id: "inc-1".into(),
        revision: 1,
        detail_revision: 1,
        published_at: t0,
        quality: QualityMap {
            notes: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Withheld,
                reasons: vec![],
            }),
            unit_history: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Withheld,
                reasons: vec![],
            }),
            safety: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Full,
                reasons: vec![],
            }),
            ..Default::default()
        },
        safety: Some(SafetySection {
            reports: vec![SafetyReport {
                id: "rep-1".into(),
                scene_status: SceneStatus::ReportedSecure,
                reported_by_agency: Some("harlowpd.example".into()),
                source: Some(SafetySource::DispatcherConfirmed),
                scope: None,
                applies_to: Some(vec![Discipline::Fire]),
                staging_location: None,
                note: None,
                asserted_at: t0,
                expires_at: Some(t0 + Duration::seconds(600)),
                withdrawn_at: None,
            }],
        }),
        critical_extensions: vec![],
        timeline: vec![],
        extensions: BTreeMap::new(),
    };
    assert_eq!(
        recv_det.apply_detail(det1.clone(), t0).expect("det1"),
        ApplyOutcome::Applied
    );
    assert_eq!(
        recv_det
            .engine()
            .evaluate_safety(&ik_det, Discipline::Fire, t0)
            .effective_status,
        SceneStatus::ReportedSecure
    );
    let det2_withheld = IncidentDetail {
        detail_revision: 2,
        quality: QualityMap {
            safety: Some(QualityAxis {
                capture: CaptureLevel::Complete,
                disclosure: DisclosureLevel::Withheld,
                reasons: vec![],
            }),
            ..det1.quality
        },
        safety: None,
        ..det1
    };
    faulty.arm();
    assert_eq!(
        recv_det.apply_detail(det2_withheld, t0 + Duration::seconds(1)),
        Err(BackendError::Unavailable)
    );
    assert!(
        recv_det.is_degraded(),
        "S11: apply_detail conflict reload failure must latch degraded"
    );
    assert_eq!(
        recv_det
            .engine()
            .evaluate_safety(&ik_det, Discipline::Fire, t0 + Duration::seconds(1))
            .effective_status,
        SceneStatus::Unknown,
        "S11: apply_detail conflict reload failure must suppress cached safety"
    );

    // 3. apply_resource_feed: CAS conflict + failed reload MUST remove withdrawn resource!
    let fk_res = FeedKey::new("cad.harlow.example", "s11-res");
    let mut recv_res = DurableReceiver::open(
        faulty.clone(),
        fk_res.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("open res");
    let r1 = FleetResource {
        agency: "riverbendfire.example".into(),
        id: "E41".into(),
        callsign: "E41".into(),
        kind: UnitKind {
            local: "ENG".into(),
            common: CommonMapping::Unmapped,
        },
        status: UnitStatus {
            local: "AV".into(),
            primary: CommonMapping::Unmapped,
            secondary: vec![],
        },
        revision: 1,
        status_at: Some(t0),
        assigned_incident: None,
        point: None,
    };
    let rf1 = ResourceFeed {
        version: "0.1".into(),
        kind: FeedKind::Resources,
        publisher: fk_res.publisher.clone(),
        agency: "harlow.example".into(),
        agencies: vec![],
        feed: fk_res.feed.clone(),
        generation: gen1.clone(),
        sequence: 0,
        published_at: t0,
        registries: BTreeMap::new(),
        mapping_revision: None,
        source: SourceInfo {
            mode: SourceMode::Roster,
            closures: Some(ClosureCapability::Explicit),
            coverage: Coverage::Complete,
            verified_at: Some(t0),
            last_observation_at: None,
        },
        quality: None,
        critical_extensions: vec![],
        resources: vec![r1],
        extensions: BTreeMap::new(),
    };
    let raw_rf1 = serde_json::to_value(&rf1).expect("rf1");
    recv_res
        .apply_resource_feed(&raw_rf1, rf1.clone(), t0)
        .expect("seed rf1");
    let rf2 = ResourceFeed {
        sequence: 1,
        published_at: t0 + Duration::seconds(1),
        source: SourceInfo {
            verified_at: Some(t0 + Duration::seconds(1)),
            ..rf1.source
        },
        resources: vec![],
        ..rf1
    };
    let raw_rf2 = serde_json::to_value(&rf2).expect("rf2");
    faulty.arm();
    assert_eq!(
        recv_res.apply_resource_feed(&raw_rf2, rf2, t0 + Duration::seconds(1)),
        Err(BackendError::Unavailable)
    );
    assert!(
        recv_res.is_degraded(),
        "S11: apply_resource_feed conflict reload failure must latch degraded"
    );
    assert!(
        recv_res.engine().resources().is_empty(),
        "S11: apply_resource_feed conflict reload failure must withdraw resource in memory"
    );

    // 4. sweep: CAS conflict + failed reload MUST apply staged retention prune!
    let fk_sw = FeedKey::new("cad.harlow.example", "s11-sweep");
    let ik_sw = IncidentKey::new(&fk_sw.publisher, &fk_sw.feed, "inc-closed");
    let mut recv_sw = DurableReceiver::open(
        faulty.clone(),
        fk_sw.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("open sweep");
    let inc_closed = sample_incident("inc-closed", 1, None, QueueState::Closed, t0, false);
    let (raw_sw, feed_sw) = sample_roster_feed(
        &fk_sw.publisher,
        &fk_sw.feed,
        &gen1,
        0,
        t0,
        vec![inc_closed],
    );
    recv_sw
        .apply_feed(&raw_sw, feed_sw, t0)
        .expect("seed closed");
    faulty.arm();
    assert_eq!(
        recv_sw.sweep(
            t0 + Duration::seconds(3600),
            &RetentionPolicy::default(),
            false
        ),
        Err(BackendError::Unavailable)
    );
    assert!(
        recv_sw.is_degraded(),
        "S11: sweep conflict reload failure must latch degraded"
    );
    assert!(
        recv_sw.engine().incident(&ik_sw).is_none(),
        "S11: sweep conflict reload failure must prune expired incident in memory"
    );

    // 5. purge: CAS conflict + failed reload MUST apply staged purge!
    let fk_pg = FeedKey::new("cad.harlow.example", "s11-purge");
    let ik_pg = IncidentKey::new(&fk_pg.publisher, &fk_pg.feed, "inc-pg");
    let mut recv_pg = DurableReceiver::open(
        faulty.clone(),
        fk_pg.clone(),
        ReceiverConfig::default(),
        None,
    )
    .expect("open purge");
    let inc_pg = sample_incident("inc-pg", 1, None, QueueState::Working, t0, false);
    let (raw_pg, feed_pg) =
        sample_roster_feed(&fk_pg.publisher, &fk_pg.feed, &gen1, 0, t0, vec![inc_pg]);
    recv_pg
        .apply_feed(&raw_pg, feed_pg, t0)
        .expect("seed purge");
    faulty.arm();
    assert_eq!(
        recv_pg.purge(Some("inc-pg"), false, t0 + Duration::seconds(1), true),
        Err(BackendError::Unavailable)
    );
    assert!(
        recv_pg.is_degraded(),
        "S11: purge conflict reload failure must latch degraded"
    );
    assert!(
        recv_pg.engine().incident(&ik_pg).is_none(),
        "S11: purge conflict reload failure must drop purged incident in memory"
    );
}
