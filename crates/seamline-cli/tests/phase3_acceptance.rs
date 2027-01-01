//! Decisive 13-Step Dual-Backend Final Acceptance Experiment (Phase 3 Blueprint §8).
//!
//! Runs the exact same end-to-end scenario TWICE — once against `FsStore` and
//! once against external `SqliteStore` — using identical synthetic `.example`
//! agencies, clocks, PKI, and policies, and asserts equivalent externally
//! observable protocol behavior, durable recovery, audit outage enforcement,
//! protective precedence, EIDO fidelity, and zero prohibited content in audit
//! records or receiver persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use seamline_check::{Schema, mutate};
use seamline_eido::ids::{AgencyId, ElementId};
use seamline_eido::registry::AgencyRole;
use seamline_six::http::{
    ClientCredentials, ClientError, FetchFeedOptions, FetchFeedResponse, PutPrecondition,
    ServerCredentials, SixClient, SixServer, cert_file_fingerprint_sha256,
};
use seamline_six::{
    ApplyOutcome, AuditError, AuditEvent, AuditManager, AuditMode, AuditOutbox, AuditOutboxLimits,
    AuditSink, AuthorizedIncident, CanonicalIncident, CanonicalRosterBatch, CaptureLevel,
    ClosureCapability, CommonMapping, DirectSource, Discipline, DisclosureLevel, DisclosurePolicy,
    Disposition, DurableReceiver, ExchangeBackend, FeedConfig, FeedKey, FeedKind, FsStore,
    GeoPoint, Incident, IncidentDetail, IncidentKey, IncidentStatus, IncidentType, Location,
    LongPollConfig, NoteCompleteness, Priority, PublisherBackend, PublisherStore, QualityAxis,
    QualityMap, QueueState, ReceiverBackend, ReceiverConfig, Release, RetentionPolicy,
    SafetyReport, SafetySection, SafetySource, SceneStatus, ServerConfig, ServerMode,
    ServingAgency, SixConfig, SourceMode, TimelineEvent, TimelineKind, TlsConfig, UnitAssignment,
    UnitKind, UnitStatus, VerticalRef,
};
use seamline_six_eido::{
    AgencyProfile, DiagnosticCode, Fidelity, ProfileAgencyEntry, compile_incident,
};
use seamline_six_sqlite::SqliteStore;
use time::OffsetDateTime;
use tokio::sync::oneshot;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("root")
        .to_path_buf()
}

struct BackendFixture {
    name: &'static str,
    receiver: Arc<dyn ReceiverBackend>,
    publisher: Arc<dyn PublisherBackend>,
    exchange: Arc<dyn ExchangeBackend>,
    outbox: Arc<dyn AuditOutbox>,
    _dir: tempfile::TempDir,
}

fn new_fs_fixture(limits: AuditOutboxLimits) -> BackendFixture {
    let dir = tempfile::tempdir().expect("fs tempdir");
    let store = Arc::new(FsStore::open_with_audit_limits(dir.path(), limits).expect("open fs"));
    BackendFixture {
        name: "fs",
        receiver: store.clone(),
        publisher: store.clone(),
        exchange: store.clone(),
        outbox: store,
        _dir: dir,
    }
}

fn new_sqlite_fixture(limits: AuditOutboxLimits) -> BackendFixture {
    let dir = tempfile::tempdir().expect("sqlite tempdir");
    let db = dir.path().join("acceptance.sqlite3");
    let store = Arc::new(SqliteStore::open_with_audit_limits(&db, limits).expect("open sqlite"));
    BackendFixture {
        name: "sqlite",
        receiver: store.clone(),
        publisher: store.clone(),
        exchange: store.clone(),
        outbox: store,
        _dir: dir,
    }
}

struct ToggleSink {
    online: AtomicBool,
    events: Mutex<Vec<AuditEvent>>,
    seen: Mutex<BTreeSet<String>>,
    attempts: Mutex<usize>,
}

impl ToggleSink {
    fn new(online: bool) -> Self {
        Self {
            online: AtomicBool::new(online),
            events: Mutex::new(Vec::new()),
            seen: Mutex::new(BTreeSet::new()),
            attempts: Mutex::new(0),
        }
    }

    fn set_online(&self, v: bool) {
        self.online.store(v, Ordering::Release);
    }

    fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().expect("lock").clone()
    }
}

impl AuditSink for ToggleSink {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        *self.attempts.lock().expect("attempts") += 1;
        if !self.online.load(Ordering::Acquire) {
            return Err(AuditError::DeliveryFailed);
        }
        let mut seen = self.seen.lock().expect("seen");
        if seen.insert(event.id.0.clone()) {
            self.events.lock().expect("events").push(event.clone());
        }
        Ok(())
    }
}

struct TestPki {
    ca_path: PathBuf,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
}

impl TestPki {
    fn create(dir: &Path) -> Self {
        let mut ca_params = CertificateParams::new(Vec::new()).expect("ca");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Acceptance CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("sign ca");
        let ca_path = dir.join("ca.pem");
        fs::write(&ca_path, ca_cert.pem()).expect("write ca");
        Self {
            ca_path,
            ca_cert,
            ca_key,
        }
    }

    fn issue(&self, dir: &Path, name: &str, san: &str, is_srv: bool) -> (TlsConfig, String) {
        let mut params = CertificateParams::new(vec![san.to_owned()]).expect("p");
        params.distinguished_name.push(DnType::CommonName, name);
        params.subject_alt_names = vec![
            SanType::DnsName(san.try_into().expect("dns")),
            SanType::IpAddress("127.0.0.1".parse().expect("ip")),
        ];
        params.extended_key_usages = if is_srv {
            vec![ExtendedKeyUsagePurpose::ServerAuth]
        } else {
            vec![ExtendedKeyUsagePurpose::ClientAuth]
        };
        let key = KeyPair::generate().expect("k");
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .expect("sign");
        let cp = dir.join(format!("{name}.pem"));
        let kp = dir.join(format!("{name}.key"));
        fs::write(&cp, cert.pem()).expect("wc");
        fs::write(&kp, key.serialize_pem()).expect("wk");
        let fp = cert_file_fingerprint_sha256(&cp).expect("fp");
        (
            TlsConfig {
                ca: self.ca_path.clone(),
                cert: cp,
                key: kp,
            },
            fp,
        )
    }
}

fn sample_registries() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("incidentType".into(), "nena:sta021.1b:3.2".into()),
        ("incidentStatus".into(), "nena:sta021.1b:3.3".into()),
        ("disposition".into(), "nena:sta021.1b:3.5".into()),
        ("primaryUnitStatus".into(), "nena:sta021.1b:3.9".into()),
        ("secondaryUnitStatus".into(), "nena:sta021.1b:3.10".into()),
        ("resourceType".into(), "nena:sta021.1b:3.11".into()),
    ])
}

fn canonical_incident(
    now: OffsetDateTime,
    rev: i64,
    queue: QueueState,
    remark: &str,
) -> CanonicalIncident {
    let inc = Incident {
        id: "src-life-491".into(),
        number: Some("CAD-RAW-491".into()),
        tracking_id: Some(
            "urn:emergency:uid:incidentid:f2026000491:cad.harlowcounty911.example".into(),
        ),
        revision: rev,
        detail_revision: Some(rev),
        opened_at: Some(now),
        updated_at: Some(now),
        incident_type: IncidentType {
            local: "STRF".into(),
            text: Some("Structure Fire".into()),
            common: CommonMapping::Mapped("FSTRU".into()),
        },
        status: IncidentStatus {
            local: if queue.is_terminal() { "CLR" } else { "ONS" }.into(),
            common: if queue.is_terminal() {
                vec!["Closed".into()]
            } else {
                vec!["Active".into(), "ResourcesOnscene".into()]
            },
            queue,
            unmapped: None,
        },
        priority: Some(Priority {
            local: Some("1".into()),
            common: Some(10),
        }),
        disciplines: Some(vec![Discipline::Fire]),
        serving_agencies: vec![ServingAgency {
            agency: "riverbendfire.example".into(),
            discipline: Some(Discipline::Fire),
            beat: Some("BOX-41".into()),
            dispatch_group: Some("F1".into()),
            radio_channel: Some("TAC-3".into()),
        }],
        radio_channel: Some("TAC-3".into()),
        location: Location {
            text: Some("Riverbend Mill".into()),
            place_name: Some("Riverbend Mill".into()),
            civic: None,
            cross_streets: vec!["Granary St & Mill Rd".into()],
            detail: Some("North bay".into()),
            point: Some(GeoPoint {
                lat: 38.12345678901234,
                lon: -98.98765432109876,
                altitude_m: Some(412.34567),
                vertical_ref: Some(VerticalRef::Wgs84Ellipsoidal),
                uncertainty_m: None,
                method: None,
                observed_at: None,
            }),
            availability: None,
        },
        units: Some(vec![
            UnitAssignment {
                assignment_id: "a-1".into(),
                agency: "riverbendfire.example".into(),
                id: "E 41".into(),
                callsign: "E41".into(),
                kind: UnitKind {
                    local: "ENG".into(),
                    common: CommonMapping::Mapped("StructureFireEngineType1".into()),
                },
                status: UnitStatus {
                    local: "ONS".into(),
                    primary: CommonMapping::Mapped("NotAvailable".into()),
                    secondary: vec!["Arrived".into()],
                },
                active: !queue.is_terminal(),
                dispatched_at: Some(now),
                status_at: Some(now),
            },
            UnitAssignment {
                assignment_id: "a-2".into(),
                agency: "riverbendfire.example".into(),
                id: "E 41".into(),
                callsign: "E41".into(),
                kind: UnitKind {
                    local: "ENG".into(),
                    common: CommonMapping::Mapped("StructureFireEngineType1".into()),
                },
                status: UnitStatus {
                    local: "CLR".into(),
                    primary: CommonMapping::Mapped("Available".into()),
                    secondary: vec!["Cleared".into()],
                },
                active: false,
                dispatched_at: Some(now),
                status_at: Some(now),
            },
            UnitAssignment {
                assignment_id: "a-3".into(),
                agency: "riverbendfire.example".into(),
                id: "e-41".into(),
                callsign: "E41B".into(),
                kind: UnitKind {
                    local: "ENG".into(),
                    common: CommonMapping::Mapped("StructureFireEngineType2".into()),
                },
                status: UnitStatus {
                    local: "ENR".into(),
                    primary: CommonMapping::Mapped("NotAvailable".into()),
                    secondary: vec!["EnRoute".into()],
                },
                active: !queue.is_terminal(),
                dispatched_at: Some(now),
                status_at: Some(now),
            },
            UnitAssignment {
                assignment_id: "a-4".into(),
                agency: "riverbendfire.example".into(),
                id: "E/41".into(),
                callsign: "M12".into(),
                kind: UnitKind {
                    local: "MED".into(),
                    common: CommonMapping::Mapped("GroundALSAmbulance".into()),
                },
                status: UnitStatus {
                    local: "DSP".into(),
                    primary: CommonMapping::Mapped("NotAvailable".into()),
                    secondary: vec!["Assigned".into()],
                },
                active: !queue.is_terminal(),
                dispatched_at: Some(now),
                status_at: Some(now),
            },
        ]),
        dispositions: vec![Disposition {
            local: Some("Mutual Aid".into()),
            common: CommonMapping::Mapped("12".into()),
            agency: Some("riverbendfire.example".into()),
            primary: Some(true),
        }],
        timeline: Some(vec![TimelineEvent {
            id: format!("rem-{rev}"),
            kind: TimelineKind::Remark,
            at: Some(now),
            sequence: Some(rev as u64),
            agency: Some("harlowcounty911.example".into()),
            author: Some("d07".into()),
            assignment_id: None,
            unit_id: None,
            callsign: None,
            status: None,
            incident_status: None,
            text: Some(remark.to_owned()),
            completeness: Some(NoteCompleteness::Full),
            system: None,
            provenance: None,
        }]),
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
        extensions: BTreeMap::new(),
    };

    let detail = IncidentDetail {
        version: "0.1".into(),
        kind: "incident_detail".into(),
        publisher: "cad.harlowcounty911.example".into(),
        feed: "placeholder".into(),
        id: "src-life-491".into(),
        revision: rev,
        detail_revision: rev,
        published_at: now,
        quality: inc.quality.clone(),
        timeline: inc.timeline.clone().unwrap_or_default(),
        safety: Some(SafetySection {
            reports: vec![SafetyReport {
                id: format!("saf-{rev}"),
                scene_status: SceneStatus::ReportedSecure,
                reported_by_agency: Some("harlowcounty911.example".into()),
                source: Some(SafetySource::DispatcherConfirmed),
                scope: Some("North bay".into()),
                applies_to: Some(vec![Discipline::Fire]),
                staging_location: None,
                note: None,
                asserted_at: now,
                expires_at: Some(now + time::Duration::seconds(20)),
                withdrawn_at: None,
            }],
        }),
        critical_extensions: vec![],
        extensions: BTreeMap::new(),
    };

    CanonicalIncident {
        source_id: "src-life-491".into(),
        source_revision: rev,
        incident: inc,
        detail: Some(detail),
        agencies: vec![],
        registries: sample_registries(),
        mapping_revision: Some("map-v1".into()),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ObservableSummary {
    canonical_ids_match: bool,
    independent_revisions: bool,
    minimal_hides_units_and_notes: bool,
    woke_on_wait_with_pref_applied: bool,
    revoked_waiter_blocked: bool,
    recovered_export_exact: bool,
    saturated_outbox_returned_503: bool,
    protective_actions_succeeded_under_saturation: bool,
    audit_free_of_prohibited_pii: bool,
    receiver_persistence_free_of_narratives: bool,
    safety_expired_on_304_only: bool,
    closed_pruned_and_fenced_on_304_only: bool,
    eido_fidelity_projected_subset_exact: bool,
    eido_blocked_matrix_passed: bool,
    pidf_xsd_validated_count_nonzero: bool,
}

async fn run_13_step_experiment(backend: &BackendFixture, schema: &Schema) -> ObservableSummary {
    let t0 = OffsetDateTime::now_utc();
    let pki_dir = tempfile::tempdir().expect("pki");
    let pki = TestPki::create(pki_dir.path());
    let (srv_tls, _) = pki.issue(pki_dir.path(), "exchange", "localhost", true);
    let (writer_tls, writer_fp) = pki.issue(pki_dir.path(), "writer", "writer.example", false);
    let (reader_full_tls, reader_full_fp) =
        pki.issue(pki_dir.path(), "reader-full", "rfull.example", false);
    let (reader_min_tls, reader_min_fp) =
        pki.issue(pki_dir.path(), "reader-min", "rmin.example", false);

    // ------------------------------------------------------------------------
    // Steps 1 & 2: Publish one canonical incident to two recipients with
    // materially different disclosure policies; verify canonical ID + independent
    // recipient revisions + no unauthorized detail exposure.
    // ------------------------------------------------------------------------
    let full_policy = DisclosurePolicy {
        notes: Release::Full,
        unit_history: Release::Full,
        safety: Release::Full,
        units: Release::Full,
        radio_channel: true,
        allowed_disciplines: Some(BTreeSet::from([Discipline::Fire])),
        exclude_local_types: BTreeSet::new(),
    };
    let min_policy = DisclosurePolicy::default();

    let mut pub_full = PublisherStore::with_backend(
        backend.publisher.clone(),
        "cad.harlowcounty911.example",
        "harlowcounty911.example",
        "full-partner",
        None,
    )
    .expect("open pub full");
    let mut pub_min = PublisherStore::with_backend(
        backend.publisher.clone(),
        "cad.harlowcounty911.example",
        "harlowcounty911.example",
        "min-partner",
        None,
    )
    .expect("open pub min");

    let c1 = canonical_incident(
        t0,
        1,
        QueueState::Working,
        "<script>alert(1)</script> & 'quoted' SECRET-NARRATIVE",
    );
    let batch1 = CanonicalRosterBatch {
        batch_revision: 1,
        verified_at: t0,
        closures: ClosureCapability::Explicit,
        agencies: vec![],
        registries: sample_registries(),
        mapping_revision: Some("map-v1".into()),
        incidents: vec![c1.clone()],
    };
    let res_full_1 = pub_full
        .publish_roster_batch(batch1.clone(), &full_policy, t0, None, None)
        .expect("pub full 1");
    let res_min_1 = pub_min
        .publish_roster_batch(batch1, &min_policy, t0, None, None)
        .expect("pub min 1");

    let canonical_ids_match = res_full_1.feed.incidents[0].id == res_min_1.feed.incidents[0].id;
    let minimal_hides_units_and_notes = res_min_1.feed.incidents[0].units.is_none()
        && res_min_1.feed.incidents[0].timeline.is_none()
        && res_min_1.feed.incidents[0].radio_channel.is_none();

    // Update ONLY remark text (source rev 2): full-partner revision advances to 2,
    // minimal-partner sees no visible change so its recipient revision stays 1!
    let c2 = canonical_incident(
        t0,
        2,
        QueueState::Working,
        "UPDATED-SECRET-NARRATIVE <tag> & 'more'",
    );
    let batch2 = CanonicalRosterBatch {
        batch_revision: 2,
        verified_at: t0 + time::Duration::seconds(2),
        closures: ClosureCapability::Explicit,
        agencies: vec![],
        registries: sample_registries(),
        mapping_revision: Some("map-v1".into()),
        incidents: vec![c2],
    };
    let res_full_2 = pub_full
        .publish_roster_batch(
            batch2.clone(),
            &full_policy,
            t0 + time::Duration::seconds(2),
            None,
            None,
        )
        .expect("pub full 2");
    let res_min_2 = pub_min
        .publish_roster_batch(
            batch2,
            &min_policy,
            t0 + time::Duration::seconds(2),
            None,
            None,
        )
        .expect("pub min 2");
    let independent_revisions =
        res_full_2.feed.incidents[0].revision == 2 && res_min_2.feed.incidents[0].revision == 1;

    // ------------------------------------------------------------------------
    // Steps 3, 4, 5, 7, 8: Exchange server with required audit + long-poll
    // ------------------------------------------------------------------------
    let sink = Arc::new(ToggleSink::new(true));
    let audit = Arc::new(
        AuditManager::new(
            AuditMode::Required,
            Some(backend.outbox.clone()),
            sink.clone(),
        )
        .expect("audit mgr"),
    );

    let mut feeds = BTreeMap::new();
    feeds.insert(
        "full-partner".into(),
        FeedConfig {
            publisher: "cad.harlowcounty911.example".into(),
            agency: "harlowcounty911.example".into(),
            kind: FeedKind::Incidents,
            mode: Some(SourceMode::Roster),
            direct_source: DirectSource::File,
            file: None,
            details_dir: None,
            read_sha256: vec![reader_full_fp.clone(), writer_fp.clone()],
            write_sha256: vec![writer_fp.clone()],
            reset_sha256: vec![writer_fp.clone()],
            policy: full_policy.clone(),
            eido: Default::default(),
        },
    );
    feeds.insert(
        "min-partner".into(),
        FeedConfig {
            publisher: "cad.harlowcounty911.example".into(),
            agency: "harlowcounty911.example".into(),
            kind: FeedKind::Incidents,
            mode: Some(SourceMode::Roster),
            direct_source: DirectSource::File,
            file: None,
            details_dir: None,
            read_sha256: vec![reader_min_fp.clone(), writer_fp.clone()],
            write_sha256: vec![writer_fp.clone()],
            reset_sha256: vec![writer_fp.clone()],
            policy: min_policy.clone(),
            eido: Default::default(),
        },
    );

    let srv_cfg = SixConfig {
        state_dir: None,
        mapping: None,
        remote: None,
        storage: Default::default(),
        audit: Default::default(),
        retention: Default::default(),
        tls: Some(srv_tls.clone()),
        server: Some(ServerConfig {
            mode: ServerMode::Exchange,
            listen: "127.0.0.1:0".parse().expect("addr"),
            publisher: "exchange.regional.example".into(),
            agency: "regional.example".into(),
            long_poll: LongPollConfig {
                enabled: true,
                max_wait_seconds: 20,
                max_waiters: 32,
                max_waiters_per_feed: 16,
                max_waiters_per_peer: 8,
            },
        }),
        receiver: ReceiverConfig::default(),
        feeds,
    };

    let server = SixServer::builder(srv_cfg)
        .with_credentials(ServerCredentials::from_pem(&srv_tls).expect("srv creds"))
        .with_exchange_backend(backend.exchange.clone())
        .with_audit(audit.clone())
        .bind()
        .await
        .expect("bind exchange");
    let addr = server.local_addr();
    let reload = server.reload_handle();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    let base = format!("https://localhost:{}", addr.port());

    let writer = SixClient::builder(&base)
        .with_credentials(ClientCredentials::from_pem(&writer_tls).expect("w"))
        .build()
        .expect("writer");
    let reader_full = SixClient::builder(&base)
        .with_credentials(ClientCredentials::from_pem(&reader_full_tls).expect("rf"))
        .build()
        .expect("rf");

    // Step 3: Exchange bootstrap + conditional replacement + suspended Prefer: wait=20.
    let p0 = writer
        .push_feed(
            "full-partner",
            &res_full_1.feed_bytes,
            PutPrecondition::Create,
            false,
            Some(&full_policy),
        )
        .await
        .expect("bootstrap full");
    let _pmin = writer
        .push_feed(
            "min-partner",
            &res_min_1.feed_bytes,
            PutPrecondition::Create,
            false,
            Some(&min_policy),
        )
        .await
        .expect("bootstrap min");
    audit.drain_all(64).expect("drain after bootstrap");

    let got0 = reader_full
        .fetch_feed("full-partner", None, true)
        .await
        .expect("initial pull");
    let etag0 = match got0 {
        FetchFeedResponse::Incidents { etag, .. } => etag.expect("etag"),
        other => panic!("expected Incidents, got {other:?}"),
    };
    assert_eq!(etag0, p0.etag);

    // Step 4: Suspend Prefer: wait=20 -> publish seq 1 during wait -> immediate wake-up!
    let wait_client = SixClient::new(&base, &reader_full_tls).expect("wait cli");
    let etag0_c = etag0.clone();
    let wait_task = tokio::spawn(async move {
        wait_client
            .fetch_feed_with_options(
                "full-partner",
                FetchFeedOptions {
                    if_none_match: Some(&etag0_c),
                    prefer_identity: true,
                    prefer_wait_seconds: Some(20),
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    let p1 = writer
        .push_feed(
            "full-partner",
            &res_full_2.feed_bytes,
            PutPrecondition::IfMatch(p0.etag.clone()),
            false,
            Some(&full_policy),
        )
        .await
        .expect("replace seq 1");

    let woke = tokio::time::timeout(Duration::from_secs(3), wait_task)
        .await
        .expect("immediate wakeup")
        .expect("join")
        .expect("ok");
    let (woke_on_wait_with_pref_applied, etag1) = match woke {
        FetchFeedResponse::Incidents {
            etag,
            preference_applied,
            feed,
            ..
        } => (
            preference_applied.as_deref() == Some("wait=20")
                && etag.as_deref() == Some(p1.etag.as_str())
                && feed.sequence == 1,
            etag.expect("etag1"),
        ),
        other => panic!("expected Incidents wakeup, got {other:?}"),
    };
    audit.drain_all(64).expect("drain after wakeup");

    // Step 5: Suspend another request -> revoke its reader grant -> no protected response escapes!
    let rev_client = SixClient::new(&base, &reader_min_tls).expect("rev cli");
    let min_got = rev_client
        .fetch_feed("min-partner", None, true)
        .await
        .expect("min initial");
    let min_etag = match min_got {
        FetchFeedResponse::Incidents { etag, .. } => etag.expect("min etag"),
        other => panic!("expected min Incidents, got {other:?}"),
    };
    let rev_wait = tokio::spawn(async move {
        rev_client
            .fetch_feed_with_options(
                "min-partner",
                FetchFeedOptions {
                    if_none_match: Some(&min_etag),
                    prefer_identity: true,
                    prefer_wait_seconds: Some(20),
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    reload
        .revoke_peer(&reader_min_fp)
        .expect("revoke min reader");
    let rev_err = tokio::time::timeout(Duration::from_secs(3), rev_wait)
        .await
        .expect("revoked exit")
        .expect("join")
        .expect_err("revoked must error");
    let revoked_waiter_blocked = matches!(
        rev_err,
        ClientError::HttpStatus { status: 403, .. } | ClientError::Http(_)
    );
    audit.drain_all(64).expect("drain after revoke");

    // Step 6: Interrupt publication between durable commit and export completion ->
    // restart and recover exact same bytes and revision.
    let crash_dir = tempfile::tempdir().expect("crash dir");
    let blocker = crash_dir.path().join("export-blocker");
    fs::write(&blocker, b"not-a-dir").expect("write blocker");
    let out_file = blocker.join("feed.json");
    let mut pub_crash = PublisherStore::with_backend(
        backend.publisher.clone(),
        "cad.harlowcounty911.example",
        "harlowcounty911.example",
        "crash-export",
        None,
    )
    .expect("open crash pub");
    assert!(
        pub_crash
            .publish_observation(c1.clone(), &min_policy, t0, Some(&out_file), None)
            .is_err()
    );
    drop(pub_crash);
    fs::remove_file(&blocker).expect("unblock");
    let mut pub_reopened = PublisherStore::with_backend(
        backend.publisher.clone(),
        "cad.harlowcounty911.example",
        "harlowcounty911.example",
        "crash-export",
        None,
    )
    .expect("reopen");
    let committed_bundle = pub_reopened.published().expect("pub").expect("bundle");
    let recovered = pub_reopened
        .recover_pending_export()
        .expect("recover")
        .expect("some");
    let recovered_export_exact = !pub_reopened.has_pending_publication()
        && recovered.feed.sequence == 0
        && recovered.feed_bytes == committed_bundle.feed_bytes
        && fs::read(&out_file).expect("read out") == committed_bundle.feed_bytes;

    // Step 7 & 8: Disable audit delivery -> fill bounded outbox (cap=4) ->
    // protected reads/writes return 503 while protective revocation/purge succeed ->
    // restore delivery -> drain & verify retry dedup + zero PII!
    sink.set_online(false);
    // 4 protected reads fill the 4-slot outbox.
    for _ in 0..4 {
        let _ = reader_full
            .fetch_feed("full-partner", Some(&etag1), true)
            .await
            .expect("fill outbox slot");
    }
    let err_get_503 = reader_full
        .fetch_feed("full-partner", Some(&etag1), true)
        .await
        .expect_err("saturated GET must 503");
    let c3_close = canonical_incident(
        t0 + time::Duration::seconds(5),
        3,
        QueueState::Closed,
        "Closed",
    );
    let batch3 = CanonicalRosterBatch {
        batch_revision: 3,
        verified_at: t0 + time::Duration::seconds(5),
        closures: ClosureCapability::Explicit,
        agencies: vec![],
        registries: sample_registries(),
        mapping_revision: Some("map-v1".into()),
        incidents: vec![c3_close],
    };
    let res_full_3 = pub_full
        .publish_roster_batch(
            batch3,
            &full_policy,
            t0 + time::Duration::seconds(5),
            None,
            None,
        )
        .expect("pub full 3");
    let err_put_503 = writer
        .push_feed(
            "full-partner",
            &res_full_3.feed_bytes,
            PutPrecondition::IfMatch(p1.etag.clone()),
            false,
            Some(&full_policy),
        )
        .await
        .expect_err("saturated PUT must 503");
    let saturated_outbox_returned_503 =
        matches!(err_get_503, ClientError::HttpStatus { status: 503, .. })
            && matches!(err_put_503, ClientError::HttpStatus { status: 503, .. });

    // Protective revocation still succeeds while outbox is saturated!
    let dummy_fp = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let prot_revoke_ok = reload.revoke_peer(dummy_fp).is_ok();

    // Restore sink -> drain + verify deduplication + zero PII/narratives/addresses/callsigns!
    sink.set_online(true);
    let drained = audit.drain_all(64).expect("drain after restore");
    assert_eq!(drained.failed, 0);
    // Re-deliver an already-delivered event to verify sink deduplication.
    let first_ev = sink.events()[0].clone();
    let count_before = sink.events().len();
    sink.record(&first_ev).expect("idempotent retry");
    assert_eq!(sink.events().len(), count_before);

    // Protected PUT succeeds again after drain!
    let _p2 = writer
        .push_feed(
            "full-partner",
            &res_full_3.feed_bytes,
            PutPrecondition::IfMatch(p1.etag.clone()),
            false,
            Some(&full_policy),
        )
        .await
        .expect("PUT succeeds after drain");
    audit.drain_all(64).expect("drain final");

    let mut audit_free_of_prohibited_pii = true;
    for ev in sink.events() {
        let line = ev.to_json_line().expect("json");
        for forbidden in [
            "SECRET-NARRATIVE",
            "Riverbend Mill",
            "CAD-RAW-491",
            "E41",
            "TAC-3",
            "North bay",
        ] {
            if line.contains(forbidden) {
                audit_free_of_prohibited_pii = false;
            }
        }
    }

    // ------------------------------------------------------------------------
    // Steps 9 & 10: Receiver reconciliation, 304-only time advancement,
    // independent source staleness, safety expiry, closed retention, purge,
    // stale replay & generation resurrection fencing!
    // ------------------------------------------------------------------------
    let fkey = FeedKey::new("cad.harlowcounty911.example", "full-partner");
    let mut recv = DurableReceiver::open(
        backend.receiver.clone(),
        fkey.clone(),
        ReceiverConfig::default(),
        Some(audit.clone()),
    )
    .expect("open durable receiver");

    assert_eq!(
        recv.apply_feed_bytes(&res_full_1.feed_bytes, t0)
            .expect("apply seq 0"),
        ApplyOutcome::Applied
    );
    let (_, det1, _) = &res_full_1.details[0];
    assert_eq!(
        recv.apply_detail(det1.clone(), t0).expect("apply det 1"),
        ApplyOutcome::Applied
    );
    let ikey = IncidentKey::new(
        &fkey.publisher,
        &fkey.feed,
        &res_full_1.feed.incidents[0].id,
    );
    assert_eq!(
        recv.engine()
            .evaluate_safety(&ikey, Discipline::Fire, t0 + time::Duration::seconds(5))
            .effective_status,
        SceneStatus::ReportedSecure
    );

    // Check durable receiver state contains ZERO narratives!
    let persisted_recv = backend
        .receiver
        .load(&fkey)
        .expect("load recv")
        .state
        .expect("state");
    let persisted_json = serde_json::to_string(&persisted_recv).expect("ser recv");
    let receiver_persistence_free_of_narratives = !persisted_json.contains("SECRET-NARRATIVE");

    // Advance time with ONLY 304s past safety expiry (20s) and source staleness (30s):
    // transport stays fresh via 304 while source goes stale and safety reverts to Unknown!
    let t_304 = t0 + time::Duration::seconds(35);
    assert_eq!(
        recv.record_not_modified(t_304).expect("record 304"),
        ApplyOutcome::Duplicate
    );
    let fresh_after_304 = recv.engine().feed_freshness(&fkey, t_304);
    let safety_after_304 = recv
        .engine()
        .evaluate_safety(&ikey, Discipline::Fire, t_304);
    let safety_expired_on_304_only = fresh_after_304.transport_fresh
        && !fresh_after_304.source_fresh
        && safety_after_304.effective_status == SceneStatus::Unknown;

    // Apply closed incident (rev 3), then advance +1805s with ONLY 304s + retention sweep!
    let t_close = t0 + time::Duration::seconds(5);
    assert_eq!(
        recv.apply_feed_bytes(&res_full_3.feed_bytes, t_close)
            .expect("apply close"),
        ApplyOutcome::Applied
    );
    let t_expired = t_close + time::Duration::seconds(1805);
    assert_eq!(
        recv.record_not_modified(t_expired).expect("record 304"),
        ApplyOutcome::Duplicate
    );

    // Saturate outbox again to prove protective sweep/purge still succeed!
    sink.set_online(false);
    let swept = recv
        .sweep(t_expired, &RetentionPolicy::default(), false)
        .expect("protective sweep");
    assert_eq!(swept.closed_incidents_pruned, 1);
    let protective_actions_succeeded_under_saturation =
        prot_revoke_ok && swept.closed_incidents_pruned == 1;

    // Step 10: Attempt stale replay & retired generation resurrection!
    let stale_out = recv
        .apply_feed_bytes(&res_full_1.feed_bytes, t_expired)
        .expect("stale seq");
    assert_eq!(stale_out, ApplyOutcome::Stale);
    // Stage new generation on publisher, apply gen2, then attempt gen1 resurrection -> Stale!
    let _gen2 = pub_full.stage_new_generation().expect("stage gen2");
    let c4 = canonical_incident(t_expired, 4, QueueState::Working, "Gen2");
    let res_gen2 = pub_full
        .publish_roster_batch(
            CanonicalRosterBatch {
                batch_revision: 4,
                verified_at: t_expired,
                closures: ClosureCapability::Explicit,
                agencies: vec![],
                registries: sample_registries(),
                mapping_revision: Some("map-v1".into()),
                incidents: vec![c4],
            },
            &full_policy,
            t_expired,
            None,
            None,
        )
        .expect("pub gen2");
    sink.set_online(true);
    audit.drain_all(64).expect("drain before gen2");
    assert_eq!(
        recv.apply_feed_bytes(&res_gen2.feed_bytes, t_expired)
            .expect("apply gen2"),
        ApplyOutcome::Applied
    );
    assert_eq!(
        recv.apply_feed_bytes(&res_full_3.feed_bytes, t_expired)
            .expect("retired gen1 rejected"),
        ApplyOutcome::Stale
    );
    // Also verify protective purge preserves purge watermark!
    let purged = recv.purge(None, true, t_expired, true).expect("purge");
    assert!(purged.applied && purged.incidents_affected == 1);
    let closed_pruned_and_fenced_on_304_only = recv.engine().incident(&ikey).is_none();

    // ------------------------------------------------------------------------
    // Steps 11, 12, 13: Conditional EIDO compilation, blocking matrix,
    // checker self-test (35 planted defects), and xmllint PIDF XSD validation!
    // ------------------------------------------------------------------------
    let mut agencies = BTreeMap::new();
    agencies.insert(
        "riverbendfire.example".into(),
        ProfileAgencyEntry {
            agency_type: vec!["fire".into()],
            roles: vec![AgencyRole::new("Dispatched").expect("role")],
        },
    );
    let profile = AgencyProfile {
        profile_version: 1,
        issuing_element: ElementId::new("cad.harlowcounty911.example").expect("el"),
        owning_agency: AgencyId::new("harlowcounty911.example").expect("ag"),
        owning_agency_type: vec!["psap".into()],
        owning_agency_roles: vec![
            AgencyRole::new("CallReceiving").expect("r1"),
            AgencyRole::new("Dispatching").expect("r2"),
        ],
        unit_role_agent_role: "Responder".into(),
        dispatcher_agent_role: "Dispatcher".into(),
        require_crew_agents: false,
        compatibility_advisory: false,
        allow_identity_issuance: false,
        default_registries: BTreeMap::new(),
        pidf_retransmission_allowed: Some(false),
        pidf_retention_seconds: Some(86_400),
        agencies,
    };

    let compiled = compile_incident(
        &AuthorizedIncident {
            publisher: &res_full_1.feed.publisher,
            agency: &res_full_1.feed.agency,
            feed: &res_full_1.feed.feed,
            published_at: res_full_1.feed.published_at,
            registries: &res_full_1.feed.registries,
            agencies: &res_full_1.feed.agencies,
            feed_critical_extensions: &res_full_1.feed.critical_extensions,
            incident: &res_full_1.feed.incidents[0],
            detail: Some(det1),
        },
        &profile,
        None,
        schema,
    );
    let eido_fidelity_projected_subset_exact = compiled.fidelity == Fidelity::Projected
        && compiled.subset_exact
        && compiled.json_bytes.is_some();

    // Step 12: Missing secondary status, absent mapping, strict crew policy -> Blocked with no output!
    let mut no_sec = res_full_1.feed.incidents[0].clone();
    no_sec.units.as_mut().expect("units")[0]
        .status
        .secondary
        .clear();
    let b1 = compile_incident(
        &AuthorizedIncident {
            publisher: &res_full_1.feed.publisher,
            agency: &res_full_1.feed.agency,
            feed: &res_full_1.feed.feed,
            published_at: res_full_1.feed.published_at,
            registries: &res_full_1.feed.registries,
            agencies: &res_full_1.feed.agencies,
            feed_critical_extensions: &res_full_1.feed.critical_extensions,
            incident: &no_sec,
            detail: None,
        },
        &profile,
        None,
        schema,
    );
    let mut unmapped = res_full_1.feed.incidents[0].clone();
    unmapped.incident_type.common = CommonMapping::Unmapped;
    let b2 = compile_incident(
        &AuthorizedIncident {
            publisher: &res_full_1.feed.publisher,
            agency: &res_full_1.feed.agency,
            feed: &res_full_1.feed.feed,
            published_at: res_full_1.feed.published_at,
            registries: &res_full_1.feed.registries,
            agencies: &res_full_1.feed.agencies,
            feed_critical_extensions: &res_full_1.feed.critical_extensions,
            incident: &unmapped,
            detail: None,
        },
        &profile,
        None,
        schema,
    );
    let mut strict_prof = profile.clone();
    strict_prof.require_crew_agents = true;
    let b3 = compile_incident(
        &AuthorizedIncident {
            publisher: &res_full_1.feed.publisher,
            agency: &res_full_1.feed.agency,
            feed: &res_full_1.feed.feed,
            published_at: res_full_1.feed.published_at,
            registries: &res_full_1.feed.registries,
            agencies: &res_full_1.feed.agencies,
            feed_critical_extensions: &res_full_1.feed.critical_extensions,
            incident: &res_full_1.feed.incidents[0],
            detail: None,
        },
        &strict_prof,
        None,
        schema,
    );
    let eido_blocked_matrix_passed = b1.fidelity == Fidelity::Blocked
        && b1.json_bytes.is_none()
        && b1
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::MissingSecondaryUnitStatus)
        && b2.fidelity == Fidelity::Blocked
        && b2.json_bytes.is_none()
        && b2
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::MissingIncidentTypeCommon)
        && b3.fidelity == Fidelity::Blocked
        && b3.json_bytes.is_none()
        && b3
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::MissingCrewAgent);

    // Step 13: Run checker self-test (all planted defects caught) + xmllint PIDF XSD validation!
    let eido_bytes = compiled.json_bytes.as_ref().expect("compiled eido");
    let eido_val: serde_json::Value = serde_json::from_slice(eido_bytes).expect("json");
    let mutate_outcomes = mutate::run(&eido_val, Some(schema));
    let applied_mutations = mutate_outcomes.iter().filter(|o| o.applied).count();
    assert!(
        applied_mutations >= 20,
        "expected >= 20 applied planted defects, got {applied_mutations}"
    );
    assert!(
        mutate_outcomes
            .iter()
            .all(|o| !o.applied || o.as_expected()),
        "every applied planted EIDO checker defect must be caught as expected on backend={}",
        backend.name
    );

    let pidf_tmp = tempfile::tempdir().expect("pidf tmp");
    let eido_file = pidf_tmp.path().join(format!("{}.eido.json", backend.name));
    fs::write(&eido_file, eido_bytes).expect("write eido");
    let xsd_out = Command::new(workspace_root().join("scripts/validate-pidf-xsd.sh"))
        .current_dir(workspace_root())
        .arg(&eido_file)
        .output()
        .expect("run validate-pidf-xsd.sh");
    let xsd_stdout = String::from_utf8_lossy(&xsd_out.stdout);
    let validated_count: usize = xsd_stdout
        .split_whitespace()
        .skip_while(|w| *w != "Validated")
        .nth(1)
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let pidf_xsd_validated_count_nonzero =
        xsd_out.status.success() && validated_count >= 2 && xsd_stdout.contains("0 failure(s)");

    let _ = stop_tx.send(());
    let _ = srv_handle.await;

    ObservableSummary {
        canonical_ids_match,
        independent_revisions,
        minimal_hides_units_and_notes,
        woke_on_wait_with_pref_applied,
        revoked_waiter_blocked,
        recovered_export_exact,
        saturated_outbox_returned_503,
        protective_actions_succeeded_under_saturation,
        audit_free_of_prohibited_pii,
        receiver_persistence_free_of_narratives,
        safety_expired_on_304_only,
        closed_pruned_and_fenced_on_304_only,
        eido_fidelity_projected_subset_exact,
        eido_blocked_matrix_passed,
        pidf_xsd_validated_count_nonzero,
    }
}

#[tokio::test]
async fn dual_backend_13_step_final_acceptance_experiment() {
    let schema = Schema::load(&workspace_root().join("vendor-nena/openapi.yaml"))
        .expect("pinned NENA schema present");
    let tight_limits = AuditOutboxLimits {
        max_events: 4,
        max_bytes: 128 * 1024,
    };

    let fs_fixture = new_fs_fixture(tight_limits);
    let sqlite_fixture = new_sqlite_fixture(tight_limits);

    let fs_summary = run_13_step_experiment(&fs_fixture, &schema).await;
    let sqlite_summary = run_13_step_experiment(&sqlite_fixture, &schema).await;

    let expected = ObservableSummary {
        canonical_ids_match: true,
        independent_revisions: true,
        minimal_hides_units_and_notes: true,
        woke_on_wait_with_pref_applied: true,
        revoked_waiter_blocked: true,
        recovered_export_exact: true,
        saturated_outbox_returned_503: true,
        protective_actions_succeeded_under_saturation: true,
        audit_free_of_prohibited_pii: true,
        receiver_persistence_free_of_narratives: true,
        safety_expired_on_304_only: true,
        closed_pruned_and_fenced_on_304_only: true,
        eido_fidelity_projected_subset_exact: true,
        eido_blocked_matrix_passed: true,
        pidf_xsd_validated_count_nonzero: true,
    };

    assert_eq!(fs_summary, expected, "FsStore acceptance summary");
    assert_eq!(sqlite_summary, expected, "SqliteStore acceptance summary");
    assert_eq!(
        fs_summary, sqlite_summary,
        "FsStore and SqliteStore MUST produce equivalent externally observable results"
    );
}
