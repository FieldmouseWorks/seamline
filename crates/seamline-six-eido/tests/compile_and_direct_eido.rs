//! Milestone 3.3 integration tests:
//! - Deterministic `SIX -> EIDO` compilation with countryless place names,
//!   high-precision coordinates, repeated/punctuation-colliding unit IDs,
//!   HTML-escaped plain-text remarks, safety-report non-flattening, and
//!   non-ellipsoidal altitude handling;
//! - Blocking prerequisite matrix (missing/empty secondaryUnitStatus, unknown
//!   registry token, unmapped incident type, unverified registry edition,
//!   require_crew_agents, shared 0 root, missing trackingId);
//! - Durable EIDO URN issuance via `PublisherBackend::resolve_ids`;
//! - External `scripts/validate-pidf-xsd.sh` (`xmllint`) check asserting nonzero
//!   validated PIDF XML documents;
//! - Direct-mode HTTPS `GET /six/v1/feeds/{feed}/incidents/{id}/eido` over
//!   real loopback TLS 1.3 mTLS with EIDO grant subset enforcement and `422`
//!   blocked responses.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use seamline_check::Schema;
use seamline_eido::ids::{AgencyId, ElementId};
use seamline_eido::registry::AgencyRole;
use seamline_six::http::{
    ClientError, FetchEidoResponse, SixClient, SixServer, cert_file_fingerprint_sha256,
};
use seamline_six::{
    AuthorizedIncident, CaptureLevel, ClosureCapability, CommitAudit, CommonMapping, Coverage,
    DirectSource, Discipline, DisclosureLevel, DisclosurePolicy, Disposition, FeedConfig,
    FeedEidoConfig, FeedKind, FsStore, GeoPoint, Incident, IncidentDetail, IncidentFeed,
    IncidentStatus, IncidentType, Location, NoteCompleteness, Priority, QualityAxis, QualityMap,
    QueueState, ReadOnlyIdentityHandle, ReceiverConfig, Release, SafetyReport, SafetySection,
    SafetySource, SceneStatus, ServerConfig, ServerMode, ServingAgency, SixConfig, SourceInfo,
    SourceMode, TimelineEvent, TimelineKind, TlsConfig, UnitAssignment, UnitKind, UnitStatus,
    VerticalRef,
};
use seamline_six_eido::{
    AgencyProfile, DiagnosticCode, DirectEidoResolver, FeedEidoBinding, Fidelity,
    ProfileAgencyEntry, ResolverInitError, compile_incident, issue_or_lookup_tracking_id,
};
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

fn load_pinned_schema() -> Arc<Schema> {
    let path = workspace_root().join("vendor-nena/openapi.yaml");
    Arc::new(
        Schema::load(&path)
            .expect("vendor-nena/openapi.yaml must be present (run scripts/fetch-nena-schema.sh)"),
    )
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

fn sample_profile(allow_issuance: bool, require_crew: bool) -> AgencyProfile {
    let mut agencies = BTreeMap::new();
    agencies.insert(
        "riverbendfire.example".into(),
        ProfileAgencyEntry {
            agency_type: vec!["fire".into()],
            roles: vec![AgencyRole::new("Dispatched").expect("role")],
        },
    );
    AgencyProfile {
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
        require_crew_agents: require_crew,
        compatibility_advisory: false,
        allow_identity_issuance: allow_issuance,
        default_registries: BTreeMap::new(),
        pidf_retransmission_allowed: Some(false),
        pidf_retention_seconds: Some(86_400),
        agencies,
    }
}

fn rich_incident(now: OffsetDateTime) -> (Incident, IncidentDetail) {
    let inc = Incident {
        id: "six-rich-1".into(),
        number: Some("F2026-004417".into()),
        tracking_id: Some(
            "urn:emergency:uid:incidentid:f2026004417:cad.harlowcounty911.example".into(),
        ),
        revision: 3,
        detail_revision: Some(2),
        opened_at: Some(now),
        updated_at: Some(now),
        incident_type: IncidentType {
            local: "STRF".into(),
            text: Some("Structure Fire".into()),
            common: CommonMapping::Mapped("FSTRU".into()),
        },
        status: IncidentStatus {
            local: "ONS".into(),
            common: vec!["Active".into(), "ResourcesOnscene".into()],
            queue: QueueState::Working,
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
            radio_channel: None,
        }],
        radio_channel: None,
        // Countryless placeName + high-precision 3D WGS-84 ellipsoidal point + omitted method!
        location: Location {
            text: Some("Riverbend Feed & Grain".into()),
            place_name: Some("Riverbend Feed & Grain".into()),
            civic: None,
            cross_streets: vec!["Granary St & Mill Rd".into()],
            detail: Some("North loading dock".into()),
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
        // Repeated unit identity ("E 41" twice on 2 assignments) + punctuation variants ("e-41", "E/41")!
        units: Some(vec![
            UnitAssignment {
                assignment_id: "assign-1".into(),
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
                active: true,
                dispatched_at: Some(now),
                status_at: Some(now),
            },
            UnitAssignment {
                assignment_id: "assign-1b".into(),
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
                assignment_id: "assign-2".into(),
                agency: "riverbendfire.example".into(),
                id: "e-41".into(),
                callsign: "E41-B".into(),
                kind: UnitKind {
                    local: "ENG".into(),
                    common: CommonMapping::Mapped("StructureFireEngineType2".into()),
                },
                status: UnitStatus {
                    local: "ENR".into(),
                    primary: CommonMapping::Mapped("NotAvailable".into()),
                    secondary: vec!["EnRoute".into()],
                },
                active: true,
                dispatched_at: Some(now),
                status_at: Some(now),
            },
            UnitAssignment {
                assignment_id: "assign-3".into(),
                agency: "riverbendfire.example".into(),
                id: "E/41".into(),
                callsign: "E41-C".into(),
                kind: UnitKind {
                    local: "MED".into(),
                    common: CommonMapping::Mapped("GroundALSAmbulance".into()),
                },
                status: UnitStatus {
                    local: "DSP".into(),
                    primary: CommonMapping::Mapped("NotAvailable".into()),
                    secondary: vec!["Assigned".into()],
                },
                active: true,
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
        timeline: None,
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
        feed: "pinecrest-fire".into(),
        id: "six-rich-1".into(),
        revision: 3,
        detail_revision: 2,
        published_at: now,
        quality: inc.quality.clone(),
        timeline: vec![TimelineEvent {
            id: "rem-1".into(),
            kind: TimelineKind::Remark,
            at: Some(now),
            sequence: Some(1),
            agency: Some("harlowcounty911.example".into()),
            author: Some("d07".into()),
            assignment_id: None,
            unit_id: None,
            callsign: None,
            status: None,
            incident_status: None,
            text: Some("<script>alert(1)</script> & 'quoted' &lt;literal&gt;".into()),
            completeness: Some(NoteCompleteness::Full),
            system: None,
            provenance: None,
        }],
        safety: Some(SafetySection {
            reports: vec![SafetyReport {
                id: "saf-1".into(),
                scene_status: SceneStatus::StagingRequired,
                reported_by_agency: Some("harlowcounty911.example".into()),
                source: Some(SafetySource::DispatcherConfirmed),
                scope: Some("North gate".into()),
                applies_to: Some(vec![Discipline::Fire]),
                staging_location: None,
                note: Some("DO NOT FLATTEN INTO NARRATIVE".into()),
                asserted_at: now,
                expires_at: Some(now + time::Duration::seconds(300)),
                withdrawn_at: None,
            }],
        }),
        critical_extensions: vec![],
        extensions: BTreeMap::new(),
    };

    (inc, detail)
}

#[test]
fn compile_rich_incident_passes_schema_28_rules_reverse_projection_and_pidf_xsd() {
    let schema = load_pinned_schema();
    let profile = sample_profile(false, false);
    let regs = sample_registries();
    let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
    let (inc, det) = rich_incident(now);

    let auth = AuthorizedIncident {
        publisher: "cad.harlowcounty911.example",
        agency: "harlowcounty911.example",
        feed: "pinecrest-fire",
        published_at: now,
        registries: &regs,
        agencies: &[],
        feed_critical_extensions: &[],
        incident: &inc,
        detail: Some(&det),
    };

    let res1 = compile_incident(&auth, &profile, None, &schema);
    let res2 = compile_incident(&auth, &profile, None, &schema);
    assert_eq!(res1.fidelity, Fidelity::Projected);
    assert!(res1.subset_exact, "diagnostics: {:?}", res1.diagnostics);
    let bytes1 = res1.json_bytes.as_ref().expect("compiled json bytes");
    let bytes2 = res2.json_bytes.as_ref().expect("compiled json bytes 2");
    assert_eq!(bytes1, bytes2, "compiler output must be byte-deterministic");

    let eido = res1.eido.expect("eido struct");
    // 3 distinct unit IDs ("E 41", "e-41", "E/41") -> 3 distinct injective agents (repeated E 41 deduplicated)!
    assert_eq!(eido.agent_component.len(), 3);
    assert_eq!(eido.emergency_resource_component.len(), 4);
    // Safety report was NOT flattened into notesComponent!
    assert_eq!(eido.notes_component.len(), 1);
    let body_str = String::from_utf8_lossy(bytes1);
    assert!(!body_str.contains("DO NOT FLATTEN INTO NARRATIVE"));
    assert!(
        res1.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::SafetyReportsOmitted)
    );
    assert!(
        res1.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::UnitRoleAgent)
    );

    // Non-ellipsoidal altitude (AGL) MUST NOT emit EPSG::4979 altitude and marks subset_exact=false.
    let mut agl_inc = inc.clone();
    agl_inc.location.point.as_mut().expect("pt").vertical_ref = Some(VerticalRef::Agl);
    let agl_auth = AuthorizedIncident {
        incident: &agl_inc,
        ..auth
    };
    let agl_res = compile_incident(&agl_auth, &profile, None, &schema);
    assert_eq!(agl_res.fidelity, Fidelity::Projected);
    assert!(!agl_res.subset_exact);
    assert!(
        agl_res
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::NonEllipsoidalAltitudeOmitted)
    );
    let agl_bytes = agl_res.json_bytes.as_ref().expect("agl bytes");
    assert!(String::from_utf8_lossy(agl_bytes).contains("EPSG::4326"));
    assert!(!String::from_utf8_lossy(agl_bytes).contains("EPSG::4979"));

    // Run real scripts/validate-pidf-xsd.sh (xmllint) over BOTH generated EIDOs and assert nonzero XML count!
    let tmp = tempfile::tempdir().expect("tempdir");
    let f1 = tmp.path().join("rich.eido.json");
    let f2 = tmp.path().join("agl.eido.json");
    fs::write(&f1, bytes1).expect("write f1");
    fs::write(&f2, agl_bytes).expect("write f2");

    let script = workspace_root().join("scripts/validate-pidf-xsd.sh");
    let output = Command::new(&script)
        .current_dir(workspace_root())
        .arg(&f1)
        .arg(&f2)
        .output()
        .expect("run validate-pidf-xsd.sh");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "PIDF XSD validation failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // Verify nonzero PIDF XML validation count ("Validated N PIDF-LO document(s) ...: 0 failure(s)").
    let validated_count: usize = stdout
        .split_whitespace()
        .skip_while(|w| *w != "Validated")
        .nth(1)
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(
        validated_count >= 4 && stdout.contains("0 failure(s)"),
        "expected >= 4 validated PIDF-LO docs with 0 failures, got stdout:\n{stdout}"
    );
}

#[test]
fn blocking_matrix_and_durable_identity_issuance() {
    let schema = load_pinned_schema();
    let profile = sample_profile(false, false);
    let regs = sample_registries();
    let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
    let (base_inc, base_det) = rich_incident(now);

    // 1. Missing/empty secondaryUnitStatus (even on inactive/released unit!) -> BLOCKED.
    let mut missing_sec = base_inc.clone();
    missing_sec.units.as_mut().expect("units")[1]
        .status
        .secondary
        .clear();
    let r = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &missing_sec,
            detail: Some(&base_det),
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r.fidelity, Fidelity::Blocked);
    assert!(!r.subset_exact);
    assert!(r.eido.is_none() && r.json_bytes.is_none());
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::MissingSecondaryUnitStatus)
    );

    // 2. Unknown secondaryUnitStatus token -> BLOCKED.
    let mut bad_sec = base_inc.clone();
    bad_sec.units.as_mut().expect("units")[0].status.secondary = vec!["NotARealStatus".into()];
    let r = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &bad_sec,
            detail: None,
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r.fidelity, Fidelity::Blocked);
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::InvalidSecondaryUnitStatus)
    );

    // 3. Unmapped incident type -> BLOCKED.
    let mut unmapped_type = base_inc.clone();
    unmapped_type.incident_type.common = CommonMapping::Unmapped;
    let r = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &unmapped_type,
            detail: None,
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r.fidelity, Fidelity::Blocked);
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::MissingIncidentTypeCommon)
    );

    // 4. Unverified registry edition -> BLOCKED.
    let empty_regs = BTreeMap::new();
    let r = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &empty_regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &base_inc,
            detail: None,
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r.fidelity, Fidelity::Blocked);
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::UnverifiedRegistry)
    );

    // 5. require_crew_agents = true -> BLOCKED.
    let strict_profile = sample_profile(false, true);
    let r = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &base_inc,
            detail: None,
        },
        &strict_profile,
        None,
        &schema,
    );
    assert_eq!(r.fidelity, Fidelity::Blocked);
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::MissingCrewAgent)
    );

    // 6. Shared non-incident `0` root -> BLOCKED.
    let mut zero_root = base_inc.clone();
    zero_root.tracking_id =
        Some("urn:emergency:uid:incidentid:0:cad.harlowcounty911.example".into());
    let r = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &zero_root,
            detail: None,
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r.fidelity, Fidelity::Blocked);
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::NonIncidentRootForbidden)
    );

    // 7. Absent trackingId blocked without issuance, succeeds with durable issuance!
    let mut no_urn = base_inc;
    no_urn.tracking_id = None;
    let r_block = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &no_urn,
            detail: None,
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r_block.fidelity, Fidelity::Blocked);
    assert!(
        r_block
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::MissingTrackingId)
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let fs_store = FsStore::open(dir.path()).expect("fs");
    assert!(
        issue_or_lookup_tracking_id(
            &fs_store,
            &profile,
            "cad.harlowcounty911.example",
            &no_urn.id,
            CommitAudit::BestEffort,
        )
        .is_err(),
        "issuance must fail when allow_identity_issuance = false"
    );

    let issuing_profile = sample_profile(true, false);
    let (urn1, newly1) = issue_or_lookup_tracking_id(
        &fs_store,
        &issuing_profile,
        "cad.harlowcounty911.example",
        &no_urn.id,
        CommitAudit::BestEffort,
    )
    .expect("issue urn");
    assert!(newly1);
    let (urn2, newly2) = issue_or_lookup_tracking_id(
        &fs_store,
        &issuing_profile,
        "cad.harlowcounty911.example",
        &no_urn.id,
        CommitAudit::BestEffort,
    )
    .expect("lookup existing urn");
    assert!(!newly2);
    assert_eq!(urn1, urn2);

    // 8. Two different publishers using the SAME six_incident_id under one issuing
    //    element MUST receive distinct URNs (issuer-scoped injective encoding, S19).
    let (urn_pub_b, newly_b) = issue_or_lookup_tracking_id(
        &fs_store,
        &issuing_profile,
        "cad.pinecrest911.example",
        &no_urn.id,
        CommitAudit::BestEffort,
    )
    .expect("issue urn for second publisher");
    assert!(newly_b);
    assert_ne!(
        urn1, urn_pub_b,
        "distinct publishers must never collide on issued EIDO tracking URN"
    );

    let r_ok = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &no_urn,
            detail: Some(&base_det),
        },
        &issuing_profile,
        Some(&urn1),
        &schema,
    );
    assert_eq!(r_ok.fidelity, Fidelity::Projected);
    assert!(r_ok.subset_exact);
    assert!(
        r_ok.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::IssuedEidoTrackingId)
    );

    // 9. Unknown critical extensions at feed, incident, and detail scopes ALL block (S17).
    let (crit_inc, crit_det) = rich_incident(now);
    let r_feed_crit = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &["ext:harlow.example:unknown-policy".into()],
            incident: &crit_inc,
            detail: Some(&crit_det),
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r_feed_crit.fidelity, Fidelity::Blocked);
    assert!(
        r_feed_crit
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::UnsupportedCriticalExtension)
    );

    let mut inc_with_crit = crit_inc.clone();
    inc_with_crit
        .critical_extensions
        .push("ext:harlow.example:unknown-inc".into());
    let r_inc_crit = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &inc_with_crit,
            detail: None,
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r_inc_crit.fidelity, Fidelity::Blocked);
    assert!(
        r_inc_crit
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::UnsupportedCriticalExtension)
    );

    let mut det_with_crit = crit_det.clone();
    det_with_crit
        .critical_extensions
        .push("ext:harlow.example:unknown-det".into());
    let r_det_crit = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &crit_inc,
            detail: Some(&det_with_crit),
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r_det_crit.fidelity, Fidelity::Blocked);
    assert!(
        r_det_crit
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::UnsupportedCriticalExtension)
    );

    // 10. Roster Filtered/Unknown notes paired with Full detail suppresses remarks (S18).
    let mut filtered_inc = crit_inc.clone();
    filtered_inc
        .quality
        .notes
        .as_mut()
        .expect("notes")
        .disclosure = DisclosureLevel::Filtered;
    let r_ceil = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &filtered_inc,
            detail: Some(&crit_det),
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r_ceil.fidelity, Fidelity::Projected);
    assert!(
        r_ceil
            .eido
            .as_ref()
            .expect("eido")
            .notes_component
            .is_empty(),
        "Full detail remarks MUST NOT leak when roster disclosure ceiling is Filtered"
    );

    // 11. Duplicate assignment tuples block with DuplicateUnitAssignment instead of positional fallback (S29).
    let mut dup_unit_inc = crit_inc.clone();
    let dup = dup_unit_inc.units.as_ref().expect("units")[0].clone();
    dup_unit_inc.units.as_mut().expect("units").push(dup);
    let r_dup = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &dup_unit_inc,
            detail: None,
        },
        &profile,
        None,
        &schema,
    );
    assert_eq!(r_dup.fidelity, Fidelity::Blocked);
    assert!(
        r_dup
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::DuplicateUnitAssignment)
    );

    // 12. Tampered / unpinned OpenAPI schema MUST fail both `load_binding` AND `compile_incident` (S21).
    let fake_schema_path = dir.path().join("fake-openapi.yaml");
    fs::write(
        &fake_schema_path,
        "openapi: 3.0.0\ncomponents:\n  schemas:\n    EmergencyIncidentDataObjectType:\n      type: object\n",
    )
    .expect("write fake schema");
    let fake_profile_path = dir.path().join("prof.toml");
    fs::write(
        &fake_profile_path,
        r#"
profile_version = 1
issuing_element = "cad.harlowcounty911.example"
owning_agency = "harlowcounty911.example"
owning_agency_type = ["psap"]
owning_agency_roles = ["CallReceiving", "Dispatching"]
"#,
    )
    .expect("write prof");
    let bind_err =
        DirectEidoResolver::load_binding(&fake_profile_path, &fake_schema_path, false, false);
    assert!(
        matches!(
            bind_err,
            Err(ResolverInitError::SchemaDigestMismatch { .. })
        ),
        "unpinned schema must fail DigestMismatch"
    );
    let fake_schema = Schema::load(&fake_schema_path).expect("load fake");
    let r_fake = compile_incident(
        &AuthorizedIncident {
            publisher: "cad.harlowcounty911.example",
            agency: "harlowcounty911.example",
            feed: "pinecrest-fire",
            published_at: now,
            registries: &regs,
            agencies: &[],
            feed_critical_extensions: &[],
            incident: &crit_inc,
            detail: None,
        },
        &profile,
        None,
        &fake_schema,
    );
    assert_eq!(r_fake.fidelity, Fidelity::Blocked);
    assert!(
        r_fake
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::ValidationGateFailed)
    );
}

#[tokio::test]
async fn direct_http_eido_endpoint_enforces_subset_grants_and_422_on_blocked() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Create test CA + server + 2 readers (one with EIDO grant, one feed-only).
    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "EIDO Test CA");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_path = dir.path().join("ca.pem");
    fs::write(&ca_path, ca_cert.pem()).expect("write ca");

    let issue = |name: &str, san: &str, is_srv: bool| -> (TlsConfig, String) {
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
        let cert = params.signed_by(&key, &ca_cert, &ca_key).expect("sign");
        let cp = dir.path().join(format!("{name}.pem"));
        let kp = dir.path().join(format!("{name}.key"));
        fs::write(&cp, cert.pem()).expect("wc");
        fs::write(&kp, key.serialize_pem()).expect("wk");
        let fp = cert_file_fingerprint_sha256(&cp).expect("fp");
        (
            TlsConfig {
                ca: ca_path.clone(),
                cert: cp,
                key: kp,
            },
            fp,
        )
    };

    let (srv_tls, _) = issue("srv", "localhost", true);
    let (eido_reader_tls, eido_reader_fp) = issue("eido-reader", "eido.example", false);
    let (feed_only_tls, feed_only_fp) = issue("feed-only", "feed.example", false);

    let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_700_000_000);
    let (ok_inc, ok_det) = rich_incident(now);
    let mut issued_inc = ok_inc.clone();
    issued_inc.id = "six-issued-3".into();
    issued_inc.tracking_id = None;
    issued_inc.detail_revision = None;

    let mut blocked_inc = ok_inc.clone();
    blocked_inc.id = "six-blocked-2".into();
    blocked_inc.detail_revision = None;
    blocked_inc.units.as_mut().expect("units")[0]
        .status
        .secondary
        .clear();

    // Issue durable tracking URN into FsStore prior to serving (S28).
    let state_dir = dir.path().join("state");
    let fs_store = Arc::new(FsStore::open(&state_dir).expect("open fs"));
    let issuing_profile = sample_profile(true, false);
    let (pre_issued_urn, newly) = issue_or_lookup_tracking_id(
        fs_store.as_ref(),
        &issuing_profile,
        "cad.harlowcounty911.example",
        &issued_inc.id,
        CommitAudit::BestEffort,
    )
    .expect("issue urn");
    assert!(newly);

    let feed = IncidentFeed {
        version: "0.1".into(),
        kind: FeedKind::Incidents,
        publisher: "cad.harlowcounty911.example".into(),
        agency: "harlowcounty911.example".into(),
        agencies: vec![],
        feed: "pinecrest-fire".into(),
        generation: "44444444-4444-4444-8444-444444444444".into(),
        sequence: 1,
        published_at: now,
        registries: sample_registries(),
        mapping_revision: None,
        source: SourceInfo {
            mode: SourceMode::Roster,
            closures: Some(ClosureCapability::Explicit),
            coverage: Coverage::Complete,
            verified_at: Some(now),
            last_observation_at: None,
        },
        critical_extensions: vec![],
        incidents: vec![ok_inc, issued_inc, blocked_inc],
        extensions: BTreeMap::new(),
    };
    let feed_path = dir.path().join("feed.json");
    let details_dir = dir.path().join("details");
    fs::create_dir_all(&details_dir).expect("mkdir details");
    fs::write(&feed_path, serde_json::to_vec_pretty(&feed).expect("ser")).expect("wf");
    fs::write(
        details_dir.join("six-rich-1.json"),
        serde_json::to_vec_pretty(&ok_det).expect("ser det"),
    )
    .expect("wd");

    let mut feeds = BTreeMap::new();
    feeds.insert(
        "pinecrest-fire".into(),
        FeedConfig {
            publisher: "cad.harlowcounty911.example".into(),
            agency: "harlowcounty911.example".into(),
            kind: FeedKind::Incidents,
            mode: Some(SourceMode::Roster),
            direct_source: DirectSource::File,
            file: Some(feed_path),
            details_dir: Some(details_dir),
            read_sha256: vec![eido_reader_fp.clone(), feed_only_fp.clone()],
            write_sha256: vec![],
            reset_sha256: vec![],
            policy: DisclosurePolicy {
                notes: Release::Full,
                unit_history: Release::Full,
                safety: Release::Full,
                units: Release::Full,
                radio_channel: false,
                allowed_disciplines: Some(BTreeSet::from([Discipline::Fire])),
                exclude_local_types: BTreeSet::new(),
            },
            eido: FeedEidoConfig {
                enabled: true,
                profile: Some(dir.path().join("profile.toml")),
                schema: Some(workspace_root().join("vendor-nena/openapi.yaml")),
                require_crew_agents: false,
                compatibility_advisory: false,
                read_sha256: vec![eido_reader_fp.clone()],
            },
        },
    );
    let cfg = SixConfig {
        state_dir: None,
        mapping: None,
        remote: None,
        storage: Default::default(),
        audit: Default::default(),
        retention: Default::default(),
        tls: Some(srv_tls),
        server: Some(ServerConfig {
            mode: ServerMode::Direct,
            listen: "127.0.0.1:0".parse().expect("addr"),
            publisher: "cad.harlowcounty911.example".into(),
            agency: "harlowcounty911.example".into(),
            long_poll: Default::default(),
        }),
        receiver: ReceiverConfig::default(),
        feeds,
    };

    let mut bindings = BTreeMap::new();
    bindings.insert(
        "pinecrest-fire".into(),
        FeedEidoBinding {
            profile: issuing_profile,
            schema: load_pinned_schema(),
            issued_urns: BTreeMap::new(),
            identity_reader: Some(Arc::new(ReadOnlyIdentityHandle::new(fs_store))),
        },
    );
    let resolver = Arc::new(DirectEidoResolver::new(bindings));

    let server = SixServer::builder(cfg)
        .with_eido(resolver)
        .bind()
        .await
        .expect("bind");
    let addr = server.local_addr();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let h = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    let base = format!("https://localhost:{}", addr.port());

    let eido_cli = SixClient::new(&base, &eido_reader_tls).expect("eido cli");
    let feed_cli = SixClient::new(&base, &feed_only_tls).expect("feed cli");

    // Discovery advertises eidoExport ONLY to authorized EIDO readers!
    let disc_eido = eido_cli.fetch_discovery().await.expect("disc eido");
    assert_eq!(
        disc_eido.capabilities.as_ref().and_then(|c| c.eido_export),
        Some(true)
    );
    let disc_feed = feed_cli.fetch_discovery().await.expect("disc feed");
    assert_eq!(
        disc_feed.capabilities.as_ref().and_then(|c| c.eido_export),
        Some(false)
    );

    // Feed-only reader gets 403 on /eido.
    let err403 = feed_cli
        .fetch_eido("pinecrest-fire", "six-rich-1", None)
        .await
        .expect_err("feed-only reader must 403 on /eido");
    assert!(matches!(
        err403,
        ClientError::HttpStatus { status: 403, .. }
    ));

    // Authorized EIDO reader gets 200 application/emergency.eido+json; version="1" + ETag + 304!
    let got = eido_cli
        .fetch_eido("pinecrest-fire", "six-rich-1", None)
        .await
        .expect("eido 200");
    let etag = match got {
        FetchEidoResponse::Ok {
            etag,
            content_type,
            raw_bytes,
        } => {
            assert_eq!(
                content_type.as_deref(),
                Some("application/emergency.eido+json; version=\"1\"")
            );
            let val: serde_json::Value = serde_json::from_slice(&raw_bytes).expect("eido json");
            assert_eq!(val["eidoVersion"], "1.0");
            etag.expect("etag")
        }
        other => panic!("expected Ok, got {other:?}"),
    };
    let got304 = eido_cli
        .fetch_eido("pinecrest-fire", "six-rich-1", Some(&etag))
        .await
        .expect("eido 304");
    assert!(matches!(got304, FetchEidoResponse::NotModified { .. }));

    // Pre-issued URN resolves over read-only Direct HTTP GET via `IdentityReader` (S28)!
    let got_issued = eido_cli
        .fetch_eido("pinecrest-fire", "six-issued-3", None)
        .await
        .expect("pre-issued incident resolves over HTTP GET");
    match got_issued {
        FetchEidoResponse::Ok { raw_bytes, .. } => {
            let val: serde_json::Value = serde_json::from_slice(&raw_bytes).expect("json");
            assert_eq!(val["$id"].as_str(), Some(pre_issued_urn.as_str()));
        }
        other => panic!("expected Ok for pre-issued URN, got {other:?}"),
    }

    // Blocked incident returns 422 Unprocessable Entity.
    let err422 = eido_cli
        .fetch_eido("pinecrest-fire", "six-blocked-2", None)
        .await
        .expect_err("blocked EIDO must 422");
    assert!(matches!(
        err422,
        ClientError::HttpStatus { status: 422, .. }
    ));

    let _ = stop_tx.send(());
    let _ = h.await;
}

#[test]
fn eido_point_timestamp_advisory_id_and_ttl_bounds() {
    let now = OffsetDateTime::from_unix_timestamp(1_796_320_000).expect("ts");
    let schema = load_pinned_schema();
    let profile = sample_profile(false, false);
    let regs = sample_registries();
    let agencies = vec![];

    // N14: point.observedAt MUST emit PointTimestampOmitted and mark subset_exact = false!
    let (mut inc_obs, det_obs) = rich_incident(now);
    inc_obs.location.point.as_mut().expect("point").observed_at = Some(now);
    let auth_obs = AuthorizedIncident {
        publisher: "cad.harlowcounty911.example",
        agency: "harlowcounty911.example",
        feed: "pinecrest-fire",
        published_at: now,
        registries: &regs,
        agencies: &agencies,
        feed_critical_extensions: &[],
        incident: &inc_obs,
        detail: Some(&det_obs),
    };
    let res_obs = compile_incident(&auth_obs, &profile, None, &schema);
    assert_eq!(res_obs.fidelity, Fidelity::Projected);
    assert!(!res_obs.subset_exact);
    assert!(
        res_obs
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::PointTimestampOmitted),
        "N14: expected PointTimestampOmitted, got {:?}",
        res_obs.diagnostics
    );

    // N15: Genuine remark starting with `[INCOMPLETE NARRATIVE]` MUST survive
    //      reverse projection in compatibility_advisory mode (advisory skipped by $id only)!
    let mut compat_profile = sample_profile(false, false);
    compat_profile.compatibility_advisory = true;
    let (mut inc_adv, mut det_adv) = rich_incident(now);
    inc_adv.quality.notes = Some(QualityAxis {
        capture: CaptureLevel::Partial,
        disclosure: DisclosureLevel::Full,
        reasons: vec!["initial_entry_only".into()],
    });
    det_adv.quality.notes = inc_adv.quality.notes.clone();
    det_adv.timeline.push(TimelineEvent {
        id: "ev-genuine-advisory-prefix".into(),
        kind: TimelineKind::Remark,
        at: Some(now),
        sequence: Some(99),
        agency: Some("harlowcounty911.example".into()),
        author: Some("d01".into()),
        assignment_id: None,
        unit_id: None,
        callsign: None,
        status: None,
        incident_status: None,
        text: Some("[INCOMPLETE NARRATIVE] Caller hung up mid-sentence.".into()),
        completeness: Some(NoteCompleteness::Full),
        system: None,
        provenance: None,
    });
    let auth_adv = AuthorizedIncident {
        publisher: "cad.harlowcounty911.example",
        agency: "harlowcounty911.example",
        feed: "pinecrest-fire",
        published_at: now,
        registries: &regs,
        agencies: &agencies,
        feed_critical_extensions: &[],
        incident: &inc_adv,
        detail: Some(&det_adv),
    };
    let res_adv = compile_incident(&auth_adv, &compat_profile, None, &schema);
    assert_eq!(
        res_adv.fidelity,
        Fidelity::Projected,
        "N15: genuine remark beginning with [INCOMPLETE NARRATIVE] must compile cleanly; diags={:?}",
        res_adv.diagnostics
    );
    let eido_text = String::from_utf8(res_adv.json_bytes.expect("bytes")).expect("utf8");
    assert!(eido_text.contains("Caller hung up mid-sentence."));

    // N16: Oversized pidf_retention_seconds fails profile validation, and near-max
    //      published_at + valid TTL blocks cleanly without panicking!
    let mut bad_ttl = sample_profile(false, false);
    bad_ttl.pidf_retention_seconds = Some(i64::MAX);
    assert!(
        bad_ttl.validate().is_err(),
        "N16: oversized pidf_retention_seconds must fail AgencyProfile::validate()"
    );
    let (inc_ov, det_ov) = rich_incident(now);
    let near_max_ts = OffsetDateTime::from_unix_timestamp(253_402_300_799).expect("max-ish ts");
    let auth_ov = AuthorizedIncident {
        publisher: "cad.harlowcounty911.example",
        agency: "harlowcounty911.example",
        feed: "pinecrest-fire",
        published_at: near_max_ts,
        registries: &regs,
        agencies: &agencies,
        feed_critical_extensions: &[],
        incident: &inc_ov,
        detail: Some(&det_ov),
    };
    let res_ov = compile_incident(&auth_ov, &profile, None, &schema);
    assert_eq!(
        res_ov.fidelity,
        Fidelity::Blocked,
        "N16: timestamp overflow must block cleanly instead of panicking"
    );
    assert!(
        res_ov
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::InvalidLocation)
    );
}
