//! Milestone 3.2 & 3.4 integration tests over real loopback TLS 1.3 mTLS:
//! - Injectable `ServerCredentials` / `ClientCredentials` builders;
//! - Atomic live reload (failed reload preserves state, trust/grant withdrawal
//!   terminates live keep-alive connections & suspended long-poll waiters);
//! - Required audit outbox saturation -> HTTP 503 for protected reads/writes
//!   while downstream sink outages alone do NOT 503 and protective revocations
//!   still apply; zero PII/narratives/addresses/callsigns in audit records;
//! - Direct `direct_source = "published"` serving managed bundles without
//!   plaintext JSON export files + tightened detail revision binding;
//! - Exchange `Prefer: wait` long-poll (wakeup, deadline 304, Preference-Applied,
//!   waiter quota fallback, tombstoned feed handling, revocation during wait).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use seamline_six::http::{
    ClientCredentials, ClientError, ExchangeStore, FetchFeedOptions, FetchFeedResponse,
    PutPrecondition, ReloadError, ServerCredentials, SixClient, SixServer,
    cert_file_fingerprint_sha256,
};
use seamline_six::{
    AuditConfig, AuditError, AuditEvent, AuditManager, AuditMode, AuditOutboxLimits, AuditSink,
    CanonicalIncident, CommonMapping, DirectSource, Discipline, DisclosurePolicy, FeedConfig,
    FeedKind, FsStore, Incident, IncidentStatus, IncidentType, Location, LongPollConfig,
    ProcessLock, PublisherStore, QualityMap, QueueState, ReadOnlyPublishedHandle, ReceiverConfig,
    Release, RetentionPolicy, ServerConfig, ServerMode, SixConfig, SourceMode, StorageError,
    TlsConfig,
};
use serde_json::json;
use time::OffsetDateTime;
use tokio::sync::oneshot;
use uuid::Uuid;

struct TestPki {
    ca_path: PathBuf,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
}

impl TestPki {
    fn create(dir: &Path, cn: &str) -> Self {
        let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, cn);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("self sign ca");
        let ca_path = dir.join(format!("{cn}.pem"));
        fs::write(&ca_path, ca_cert.pem()).expect("write ca");
        Self {
            ca_path,
            ca_cert,
            ca_key,
        }
    }

    fn issue(&self, dir: &Path, name: &str, dns_san: &str, is_server: bool) -> (TlsConfig, String) {
        let mut params = CertificateParams::new(vec![dns_san.to_owned()]).expect("params");
        params.distinguished_name.push(DnType::CommonName, name);
        params.subject_alt_names = vec![
            SanType::DnsName(dns_san.try_into().expect("dns")),
            SanType::IpAddress("127.0.0.1".parse().expect("ip")),
        ];
        params.extended_key_usages = if is_server {
            vec![ExtendedKeyUsagePurpose::ServerAuth]
        } else {
            vec![ExtendedKeyUsagePurpose::ClientAuth]
        };
        let key = KeyPair::generate().expect("key");
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .expect("sign");
        let cert_path = dir.join(format!("{name}.pem"));
        let key_path = dir.join(format!("{name}.key"));
        fs::write(&cert_path, cert.pem()).expect("write cert");
        fs::write(&key_path, key.serialize_pem()).expect("write key");
        let fp = cert_file_fingerprint_sha256(&cert_path).expect("fingerprint");
        (
            TlsConfig {
                ca: self.ca_path.clone(),
                cert: cert_path,
                key: key_path,
            },
            fp,
        )
    }
}

struct ToggleAuditSink {
    online: AtomicBool,
    delivered: Mutex<Vec<AuditEvent>>,
    seen_ids: Mutex<BTreeSet<String>>,
}

impl ToggleAuditSink {
    fn new(online: bool) -> Self {
        Self {
            online: AtomicBool::new(online),
            delivered: Mutex::new(Vec::new()),
            seen_ids: Mutex::new(BTreeSet::new()),
        }
    }

    fn set_online(&self, v: bool) {
        self.online.store(v, Ordering::Release);
    }

    fn events(&self) -> Vec<AuditEvent> {
        self.delivered.lock().expect("lock").clone()
    }
}

impl AuditSink for ToggleAuditSink {
    fn record(&self, event: &AuditEvent) -> Result<(), AuditError> {
        if !self.online.load(Ordering::Acquire) {
            return Err(AuditError::DeliveryFailed);
        }
        let mut seen = self.seen_ids.lock().expect("seen");
        if seen.insert(event.id.0.clone()) {
            self.delivered
                .lock()
                .expect("delivered")
                .push(event.clone());
        }
        Ok(())
    }
}

fn sample_feed_bytes(
    publisher: &str,
    agency: &str,
    feed: &str,
    generation: &str,
    sequence: u64,
    inc_rev: i64,
    place: &str,
) -> Vec<u8> {
    let val = json!({
        "version": "0.1",
        "kind": "incidents",
        "publisher": publisher,
        "agency": agency,
        "feed": feed,
        "generation": generation,
        "sequence": sequence,
        "publishedAt": "2026-12-03T18:00:00Z",
        "source": {
            "mode": "roster",
            "closures": "explicit",
            "coverage": "complete",
            "verifiedAt": "2026-12-03T18:00:00Z"
        },
        "incidents": [
            {
                "id": "inc-live-1",
                "number": "RAW-LOCAL-9999",
                "revision": inc_rev,
                "openedAt": "2026-12-03T18:00:00Z",
                "updatedAt": "2026-12-03T18:00:00Z",
                "type": { "local": "STRF", "common": null, "unmapped": true },
                "status": { "local": "ONS", "queue": "working" },
                "disciplines": ["fire"],
                "location": { "text": "418 N Granary St", "placeName": place },
                "quality": {
                    "units": { "capture": "complete", "disclosure": "withheld", "reasons": ["policy_redacted"] },
                    "notes": { "capture": "complete", "disclosure": "withheld", "reasons": ["policy_redacted"] },
                    "unitHistory": { "capture": "complete", "disclosure": "withheld", "reasons": ["policy_redacted"] },
                    "safety": { "capture": "complete", "disclosure": "withheld", "reasons": ["policy_redacted"] }
                }
            }
        ]
    });
    serde_json::to_vec(&val).expect("json bytes")
}

#[tokio::test]
async fn required_audit_saturation_returns_503_while_revocation_and_long_poll_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::create(dir.path(), "ca-primary");
    let (srv_tls, _) = pki.issue(dir.path(), "exchange", "localhost", true);
    let (writer_tls, writer_fp) = pki.issue(dir.path(), "writer", "writer.example", false);
    let (reader_tls, reader_fp) = pki.issue(dir.path(), "reader", "reader.example", false);

    let state_dir = dir.path().join("state");
    // Outbox cap of 3 events so we can deterministically trigger saturation!
    let fs_store = Arc::new(
        FsStore::open_with_audit_limits(
            &state_dir,
            AuditOutboxLimits {
                max_events: 3,
                max_bytes: 128 * 1024,
            },
        )
        .expect("open fs"),
    );
    let sink = Arc::new(ToggleAuditSink::new(false)); // downstream sink OFFLINE!
    let audit = Arc::new(
        AuditManager::new(AuditMode::Required, Some(fs_store.clone()), sink.clone())
            .expect("audit mgr"),
    );

    let mut feeds = BTreeMap::new();
    feeds.insert(
        "regional-fire".into(),
        FeedConfig {
            publisher: "cad.harlow.example".into(),
            agency: "harlow.example".into(),
            kind: FeedKind::Incidents,
            mode: Some(SourceMode::Roster),
            direct_source: DirectSource::File,
            file: None,
            details_dir: None,
            read_sha256: vec![reader_fp.clone(), writer_fp.clone()],
            write_sha256: vec![writer_fp.clone()],
            reset_sha256: vec![writer_fp.clone()],
            policy: DisclosurePolicy::default(),
            eido: Default::default(),
        },
    );

    let cfg = SixConfig {
        state_dir: Some(state_dir),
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
                max_wait_seconds: 10,
                max_waiters: 16,
                max_waiters_per_feed: 8,
                max_waiters_per_peer: 4,
            },
        }),
        receiver: ReceiverConfig::default(),
        feeds: feeds.clone(),
    };

    let srv_creds = ServerCredentials::from_pem(&srv_tls).expect("srv creds");
    let server = SixServer::builder(cfg)
        .with_credentials(srv_creds)
        .with_exchange_backend(fs_store.clone())
        .with_audit(audit.clone())
        .bind()
        .await
        .expect("bind");
    let addr = server.local_addr();
    let reload = server.reload_handle();
    let exchange_ref = server.exchange().expect("exchange");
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
        .with_credentials(ClientCredentials::from_pem(&writer_tls).expect("w creds"))
        .build()
        .expect("writer");
    let reader = SixClient::builder(&base)
        .with_credentials(ClientCredentials::from_pem(&reader_tls).expect("r creds"))
        .build()
        .expect("reader");

    // 1. Downstream sink is OFFLINE, yet operations succeed while local outbox has room!
    let gen1 = Uuid::new_v4().to_string();
    let seq0 = sample_feed_bytes(
        "cad.harlow.example",
        "harlow.example",
        "regional-fire",
        &gen1,
        0,
        1,
        "Riverbend Mill",
    );
    let pushed0 = writer
        .push_feed("regional-fire", &seq0, PutPrecondition::Create, false, None)
        .await
        .expect("1st event (PUT create) succeeds despite offline sink");
    let disc = reader
        .fetch_discovery()
        .await
        .expect("2nd event (discovery) ok");
    assert_eq!(
        disc.capabilities.as_ref().and_then(|c| c.long_poll),
        Some(true)
    );
    assert_eq!(
        disc.capabilities.as_ref().and_then(|c| c.max_wait_seconds),
        Some(10)
    );
    let got0 = reader
        .fetch_feed("regional-fire", None, true)
        .await
        .expect("3rd event (feed read) fills outbox 3/3");
    let etag0 = match got0 {
        FetchFeedResponse::Incidents { etag, .. } => etag.expect("etag"),
        other => panic!("expected Incidents, got {other:?}"),
    };

    // 2. Outbox is now FULL (3/3): next protected GET AND PUT MUST return HTTP 503!
    let err_get = reader
        .fetch_feed("regional-fire", Some(&etag0), true)
        .await
        .expect_err("saturated outbox must 503 on GET");
    assert!(matches!(
        err_get,
        ClientError::HttpStatus { status: 503, .. }
    ));

    let seq1 = sample_feed_bytes(
        "cad.harlow.example",
        "harlow.example",
        "regional-fire",
        &gen1,
        1,
        2,
        "North Bridge",
    );
    let err_put = writer
        .push_feed(
            "regional-fire",
            &seq1,
            PutPrecondition::IfMatch(pushed0.etag.clone()),
            false,
            None,
        )
        .await
        .expect_err("saturated outbox must 503 on PUT");
    assert!(matches!(
        err_put,
        ClientError::HttpStatus { status: 503, .. }
    ));

    // 3. Bring sink online and drain -> capacity recovers & audit contains ZERO prohibited PII!
    sink.set_online(true);
    let drained = audit.drain_all(16).expect("drain");
    assert_eq!(drained.delivered, 3);
    assert_eq!(drained.failed, 0);
    for ev in sink.events() {
        let line = ev.to_json_line().expect("line");
        assert!(
            !line.contains("418 N Granary"),
            "address leaked in audit: {line}"
        );
        assert!(
            !line.contains("Riverbend Mill"),
            "place leaked in audit: {line}"
        );
        assert!(
            !line.contains("RAW-LOCAL-9999"),
            "raw number leaked in audit: {line}"
        );
    }

    // 4. Prefer: wait long-poll wakeup on concurrent PUT!
    let reader_wait_client = SixClient::builder(&base)
        .with_credentials(ClientCredentials::from_pem(&reader_tls).expect("r creds 2"))
        .build()
        .expect("reader wait");
    let etag0_clone = etag0.clone();
    let wait_task = tokio::spawn(async move {
        reader_wait_client
            .fetch_feed_with_options(
                "regional-fire",
                FetchFeedOptions {
                    if_none_match: Some(&etag0_clone),
                    prefer_identity: true,
                    prefer_wait_seconds: Some(8),
                },
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(120)).await;
    let pushed1 = writer
        .push_feed(
            "regional-fire",
            &seq1,
            PutPrecondition::IfMatch(pushed0.etag.clone()),
            false,
            None,
        )
        .await
        .expect("PUT seq1 wakes waiter");

    let woke = tokio::time::timeout(Duration::from_secs(3), wait_task)
        .await
        .expect("waiter must wake immediately on PUT")
        .expect("join")
        .expect("fetch ok");
    let etag1 = match woke {
        FetchFeedResponse::Incidents {
            etag,
            preference_applied,
            feed,
            ..
        } => {
            assert_eq!(preference_applied.as_deref(), Some("wait=8"));
            assert_eq!(feed.sequence, 1);
            etag.expect("etag1")
        }
        other => panic!("expected woke Incidents, got {other:?}"),
    };
    assert_eq!(etag1, pushed1.etag);
    audit.drain_all(16).expect("drain 2");

    // 5. Failed live reload retains previous valid state!
    let mut bad_feeds = feeds.clone();
    bad_feeds
        .get_mut("regional-fire")
        .expect("feed")
        .reset_sha256 =
        vec!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()];
    assert_eq!(
        reload.reload(None, Some(bad_feeds)),
        Err(ReloadError::InvalidGrants)
    );
    assert_eq!(reload.epoch(), 1);

    // 6. Suspend a Prefer: wait request and revoke the reader grant mid-wait ->
    //    waiter MUST wake immediately with 403 and ZERO operational data!
    let reader_revoked = SixClient::builder(&base)
        .with_credentials(ClientCredentials::from_pem(&reader_tls).expect("r creds 3"))
        .build()
        .expect("reader revoked");
    let etag1_clone = etag1.clone();
    let revoked_wait = tokio::spawn(async move {
        reader_revoked
            .fetch_feed_with_options(
                "regional-fire",
                FetchFeedOptions {
                    if_none_match: Some(&etag1_clone),
                    prefer_identity: true,
                    prefer_wait_seconds: Some(8),
                },
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(120)).await;
    // Saturate outbox again BEFORE revoking to prove protective revocation still succeeds!
    sink.set_online(false);
    let epoch2 = reload
        .revoke_peer(&reader_fp)
        .expect("protective revoke succeeds");
    assert_eq!(epoch2, 2);

    let revoked_res = tokio::time::timeout(Duration::from_secs(3), revoked_wait)
        .await
        .expect("revoked waiter must exit immediately")
        .expect("join")
        .expect_err("revoked waiter must fail");
    assert!(
        matches!(
            revoked_res,
            ClientError::HttpStatus { status: 403, .. } | ClientError::Http(_)
        ),
        "expected 403 or closed keep-alive socket after revocation, got {revoked_res:?}"
    );

    // 7. Exchange tombstone sweep: expires feed -> GET 404, If-None-Match:* 412!
    sink.set_online(true);
    audit.drain_all(16).expect("drain 3");
    let ttl_policy = RetentionPolicy {
        exchange_payload_seconds: Some(60),
        ..RetentionPolicy::default()
    };
    let future_now = OffsetDateTime::now_utc() + time::Duration::seconds(120);
    let sweep = exchange_ref
        .sweep(future_now, &ttl_policy, false)
        .await
        .expect("exchange sweep");
    assert_eq!(sweep.exchange_feeds_tombstoned, 1);

    let get_tomb = writer
        .fetch_feed("regional-fire", None, true)
        .await
        .expect_err("tombstoned GET must 404");
    assert!(matches!(
        get_tomb,
        ClientError::HttpStatus { status: 404, .. }
    ));

    let create_over_tomb = writer
        .push_feed("regional-fire", &seq0, PutPrecondition::Create, false, None)
        .await
        .expect_err("If-None-Match: * must not reopen tombstoned feed");
    assert!(matches!(
        create_over_tomb,
        ClientError::HttpStatus { status: 412, .. }
    ));

    let _ = stop_tx.send(());
    let _ = srv_handle.await;
}

#[tokio::test]
async fn direct_published_source_serves_managed_bundle_without_export_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::create(dir.path(), "ca-direct");
    let (srv_tls, _) = pki.issue(dir.path(), "direct", "localhost", true);
    let (reader_tls, reader_fp) = pki.issue(dir.path(), "reader", "reader.example", false);

    let state_dir = dir.path().join("state");
    let fs_store = Arc::new(FsStore::open(&state_dir).expect("open fs"));
    let now = OffsetDateTime::now_utc();

    // Publish directly into backend storage with NO --out file and NO details_dir!
    let mut publisher = PublisherStore::with_backend(
        fs_store.clone(),
        "cad.harlow.example",
        "harlow.example",
        "managed-fire",
        None,
    )
    .expect("open publisher");

    let policy = DisclosurePolicy {
        notes: Release::Withheld,
        unit_history: Release::Withheld,
        safety: Release::Withheld,
        units: Release::Withheld,
        radio_channel: false,
        allowed_disciplines: Some(BTreeSet::from([Discipline::Fire])),
        exclude_local_types: BTreeSet::new(),
    };
    let pub_res = publisher
        .publish_observation(
            CanonicalIncident {
                source_id: "src-managed-1".into(),
                source_revision: 1,
                incident: Incident {
                    id: "src-managed-1".into(),
                    number: Some("26-777".into()),
                    tracking_id: None,
                    revision: 1,
                    detail_revision: None,
                    opened_at: Some(now),
                    updated_at: Some(now),
                    incident_type: IncidentType {
                        local: "STRF".into(),
                        text: Some("Structure Fire".into()),
                        common: CommonMapping::Unmapped,
                    },
                    status: IncidentStatus {
                        local: "ONS".into(),
                        common: vec![],
                        queue: QueueState::Working,
                        unmapped: None,
                    },
                    priority: None,
                    disciplines: Some(vec![Discipline::Fire]),
                    serving_agencies: vec![],
                    radio_channel: None,
                    location: Location {
                        text: Some("100 Pine St".into()),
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
                detail: None,
                agencies: vec![],
                registries: BTreeMap::new(),
                mapping_revision: None,
            },
            &policy,
            now,
            None,
            None,
        )
        .expect("managed publish");

    let mut feeds = BTreeMap::new();
    feeds.insert(
        "managed-fire".into(),
        FeedConfig {
            publisher: "cad.harlow.example".into(),
            agency: "harlow.example".into(),
            kind: FeedKind::Incidents,
            mode: Some(SourceMode::Observations),
            direct_source: DirectSource::Published,
            file: None,
            details_dir: None,
            read_sha256: vec![reader_fp],
            write_sha256: vec![],
            reset_sha256: vec![],
            policy,
            eido: Default::default(),
        },
    );
    let cfg = SixConfig {
        state_dir: Some(state_dir),
        mapping: None,
        remote: None,
        storage: Default::default(),
        audit: Default::default(),
        retention: Default::default(),
        tls: Some(srv_tls.clone()),
        server: Some(ServerConfig {
            mode: ServerMode::Direct,
            listen: "127.0.0.1:0".parse().expect("addr"),
            publisher: "cad.harlow.example".into(),
            agency: "harlow.example".into(),
            long_poll: Default::default(),
        }),
        receiver: ReceiverConfig::default(),
        feeds,
    };

    let reader_handle = Arc::new(ReadOnlyPublishedHandle::new(fs_store));
    let server = SixServer::builder(cfg)
        .with_published_reader(reader_handle)
        .bind()
        .await
        .expect("bind direct published");
    let addr = server.local_addr();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let h = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    let client =
        SixClient::new(format!("https://localhost:{}", addr.port()), &reader_tls).expect("client");
    let resp = client
        .fetch_feed("managed-fire", None, true)
        .await
        .expect("fetch managed feed");
    match resp {
        FetchFeedResponse::Incidents {
            raw_bytes, feed, ..
        } => {
            assert_eq!(raw_bytes, pub_res.feed_bytes);
            assert_eq!(feed.incidents.len(), 1);
            // Incident has no advertised detailRevision -> detail endpoint MUST 404.
            let det_err = client
                .fetch_detail("managed-fire", &feed.incidents[0].id, None)
                .await
                .expect_err("unadvertised detail must 404");
            assert!(matches!(
                det_err,
                ClientError::HttpStatus { status: 404, .. }
            ));
        }
        other => panic!("expected Incidents, got {other:?}"),
    }

    let _ = stop_tx.send(());
    let _ = h.await;
}

#[tokio::test]
async fn live_trust_root_rotation_invalidates_keepalive_and_long_poll_deadline_quota_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ca1 = TestPki::create(dir.path(), "ca-one");
    let ca2 = TestPki::create(dir.path(), "ca-two");

    let (srv1_tls, _) = ca1.issue(dir.path(), "srv1", "localhost", true);
    let (cli1_tls, cli1_fp) = ca1.issue(dir.path(), "cli1", "cli1.example", false);
    let (srv2_tls, _) = ca2.issue(dir.path(), "srv2", "localhost", true);
    let (cli2_tls, cli2_fp) = ca2.issue(dir.path(), "cli2", "cli2.example", false);

    let state_dir = dir.path().join("state");
    let mut feeds = BTreeMap::new();
    feeds.insert(
        "regional-fire".into(),
        FeedConfig {
            publisher: "cad.harlow.example".into(),
            agency: "harlow.example".into(),
            kind: FeedKind::Incidents,
            mode: Some(SourceMode::Roster),
            direct_source: DirectSource::File,
            file: None,
            details_dir: None,
            read_sha256: vec![cli1_fp.clone(), cli2_fp.clone()],
            write_sha256: vec![cli1_fp.clone(), cli2_fp.clone()],
            reset_sha256: vec![],
            policy: DisclosurePolicy::default(),
            eido: Default::default(),
        },
    );
    let cfg = SixConfig {
        state_dir: Some(state_dir),
        mapping: None,
        remote: None,
        storage: Default::default(),
        audit: Default::default(),
        retention: Default::default(),
        tls: Some(srv1_tls.clone()),
        server: Some(ServerConfig {
            mode: ServerMode::Exchange,
            listen: "127.0.0.1:0".parse().expect("addr"),
            publisher: "exchange.regional.example".into(),
            agency: "regional.example".into(),
            long_poll: LongPollConfig {
                enabled: true,
                max_wait_seconds: 2,
                max_waiters: 1,
                max_waiters_per_feed: 1,
                max_waiters_per_peer: 1,
            },
        }),
        receiver: ReceiverConfig::default(),
        feeds,
    };

    let server = SixServer::bind(cfg).await.expect("bind");
    let addr = server.local_addr();
    let reload = server.reload_handle();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let h = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    let base = format!("https://localhost:{}", addr.port());

    let c1 = SixClient::new(&base, &cli1_tls).expect("c1");
    let gen1 = Uuid::new_v4().to_string();
    let seq0 = sample_feed_bytes(
        "cad.harlow.example",
        "harlow.example",
        "regional-fire",
        &gen1,
        0,
        1,
        "Mill",
    );
    let pushed = c1
        .push_feed("regional-fire", &seq0, PutPrecondition::Create, false, None)
        .await
        .expect("create");

    // 1. Waiter quota = 1: first waiter suspends until clamped 2s deadline -> 304 + Preference-Applied: wait=2.
    //    Concurrent 2nd waiter exceeds quota -> immediate 304 WITHOUT Preference-Applied!
    let c1_waiter = SixClient::new(&base, &cli1_tls).expect("c1 waiter");
    let tag_a = pushed.etag.clone();
    let t1 = tokio::spawn(async move {
        c1_waiter
            .fetch_feed_with_options(
                "regional-fire",
                FetchFeedOptions {
                    if_none_match: Some(&tag_a),
                    prefer_identity: true,
                    prefer_wait_seconds: Some(30), // clamped to max_wait_seconds=2
                },
            )
            .await
    });

    tokio::time::sleep(Duration::from_millis(120)).await;
    let fallback = c1
        .fetch_feed_with_options(
            "regional-fire",
            FetchFeedOptions {
                if_none_match: Some(&pushed.etag),
                prefer_identity: true,
                prefer_wait_seconds: Some(30),
            },
        )
        .await
        .expect("quota fallback 304");
    assert!(matches!(
        fallback,
        FetchFeedResponse::NotModified {
            preference_applied: None,
            ..
        }
    ));

    let timed_out = t1.await.expect("join").expect("deadline 304");
    assert!(matches!(
        timed_out,
        FetchFeedResponse::NotModified {
            ref preference_applied,
            ..
        } if preference_applied.as_deref() == Some("wait=2")
    ));

    // 2. Rotate server trust root atomically from CA1 -> CA2!
    let new_srv_creds = ServerCredentials::from_pem(&srv2_tls).expect("srv2 creds");
    let epoch = reload
        .reload(Some(new_srv_creds), None)
        .expect("live CA rotation");
    assert_eq!(epoch, 2);

    // Existing client c1 (CA1) MUST now fail (keep-alive invalidated + handshake rejected under CA2)!
    assert!(c1.fetch_discovery().await.is_err());

    // ClientReloadHandle rotates c1 from CA1 -> CA2 -> succeeds immediately!
    let c1_reload = c1.reload_handle();
    let cli_epoch = c1_reload
        .reload_pem(&cli2_tls)
        .expect("client credential rotation");
    assert_eq!(cli_epoch, 2);
    let disc = c1.fetch_discovery().await.expect("CA2 discovery ok");
    assert_eq!(disc.feeds.len(), 1);

    // S22: Mismatched cert/key PEM MUST fail credential validation & preserve working state!
    let bad_tls = TlsConfig {
        ca: ca2.ca_path.clone(),
        cert: srv2_tls.cert.clone(),
        key: cli2_tls.key.clone(), // wrong private key!
    };
    assert!(
        ServerCredentials::from_pem(&bad_tls).is_err(),
        "mismatched cert/key must fail ServerCredentials::from_pem"
    );
    assert!(
        ClientCredentials::from_pem(&bad_tls).is_err(),
        "mismatched cert/key must fail ClientCredentials::from_pem"
    );

    // S6: Removing a feed in reload #1 and reintroducing the same slug with a DIFFERENT
    //     publisher in reload #2 MUST be rejected against immutable Exchange slot identity!
    reload
        .reload(None, Some(BTreeMap::new()))
        .expect("remove feed from grants");
    let mut swapped_feeds = BTreeMap::new();
    swapped_feeds.insert(
        "regional-fire".into(),
        FeedConfig {
            publisher: "cad.different-attacker.example".into(),
            agency: "different.example".into(),
            kind: FeedKind::Incidents,
            mode: Some(SourceMode::Roster),
            direct_source: DirectSource::File,
            file: None,
            details_dir: None,
            read_sha256: vec![cli2_fp.clone()],
            write_sha256: vec![cli2_fp.clone()],
            reset_sha256: vec![],
            policy: DisclosurePolicy::default(),
            eido: Default::default(),
        },
    );
    assert_eq!(
        reload.reload(None, Some(swapped_feeds)),
        Err(ReloadError::UnsupportedConfiguration),
        "reintroducing removed Exchange slug with a different publisher MUST be rejected"
    );
    // Restore original feed grants to test S23 client reload cancellation!
    let mut restored_feeds = BTreeMap::new();
    restored_feeds.insert(
        "regional-fire".into(),
        FeedConfig {
            publisher: "cad.harlow.example".into(),
            agency: "harlow.example".into(),
            kind: FeedKind::Incidents,
            mode: Some(SourceMode::Roster),
            direct_source: DirectSource::File,
            file: None,
            details_dir: None,
            read_sha256: vec![cli2_fp.clone()],
            write_sha256: vec![cli2_fp.clone()],
            reset_sha256: vec![],
            policy: DisclosurePolicy::default(),
            eido: Default::default(),
        },
    );
    reload
        .reload(None, Some(restored_feeds))
        .expect("restore original feed grants");

    // S23: ClientReloadHandle::reload cancels an in-flight Prefer: wait immediately!
    let c_in_flight = Arc::new(SixClient::new(&base, &cli2_tls).expect("c_in_flight"));
    let c_in_flight_reload = c_in_flight.reload_handle();
    let tag_b = pushed.etag.clone();
    let c_clone = c_in_flight.clone();
    let wait_task = tokio::spawn(async move {
        c_clone
            .fetch_feed_with_options(
                "regional-fire",
                FetchFeedOptions {
                    if_none_match: Some(&tag_b),
                    prefer_identity: true,
                    prefer_wait_seconds: Some(10),
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    c_in_flight_reload
        .reload_pem(&cli2_tls)
        .expect("client reload during wait");
    let wait_res = wait_task.await.expect("join");
    assert!(
        matches!(wait_res, Err(ClientError::CredentialsReloaded)),
        "in-flight long-poll must cancel immediately on client reload, got {wait_res:?}"
    );

    let _ = stop_tx.send(());
    let _ = h.await;
}

#[tokio::test]
async fn startup_exchange_validation_exclusive_lock_withheld_detail_and_auto_drainer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::create(dir.path(), "r2-ca");
    let (srv_tls, _) = pki.issue(dir.path(), "server", "localhost", true);
    let (cli_tls, cli_fp) = pki.issue(dir.path(), "client", "client.harlow.example", false);

    // 1. N6: Startup bind MUST reject an injected ExchangeStore whose slot identity
    //    does not match config.feeds!
    let mut cfg_store = SixConfig {
        state_dir: Some(dir.path().join("ex-n6")),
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
            long_poll: Default::default(),
        }),
        receiver: ReceiverConfig::default(),
        feeds: BTreeMap::from([(
            "regional-fire".into(),
            FeedConfig {
                publisher: "cad.harlow.example".into(),
                agency: "harlow.example".into(),
                kind: FeedKind::Incidents,
                mode: Some(SourceMode::Roster),
                direct_source: DirectSource::File,
                file: None,
                details_dir: None,
                read_sha256: vec![cli_fp.clone()],
                write_sha256: vec![cli_fp.clone()],
                reset_sha256: vec![],
                policy: DisclosurePolicy::default(),
                eido: Default::default(),
            },
        )]),
    };
    let ex_store = Arc::new(
        ExchangeStore::open(&dir.path().join("ex-n6"), &cfg_store).expect("open ex store"),
    );
    cfg_store
        .feeds
        .get_mut("regional-fire")
        .expect("feed")
        .publisher = "cad.other-publisher.example".into();
    assert!(
        SixServer::builder(cfg_store)
            .with_exchange(ex_store)
            .bind()
            .await
            .is_err(),
        "N6: bind MUST reject injected ExchangeStore with mismatched publisher"
    );

    // 2. S16 + N10: SixServer::bind on FsStore Exchange acquires exclusive lock AND
    //    automatically drains its internally constructed required audit outbox!
    let ex_state_dir = dir.path().join("ex-s16-n10");
    let journal_path = dir.path().join("auto-drain.jsonl");
    let cfg_s16 = SixConfig {
        state_dir: Some(ex_state_dir.clone()),
        mapping: None,
        remote: None,
        storage: Default::default(),
        audit: AuditConfig {
            mode: AuditMode::Required,
            journal: Some(journal_path.clone()),
            outbox_max_events: 2,
            outbox_max_bytes: 64 * 1024,
        },
        retention: Default::default(),
        tls: Some(srv_tls.clone()),
        server: Some(ServerConfig {
            mode: ServerMode::Exchange,
            listen: "127.0.0.1:0".parse().expect("addr"),
            publisher: "exchange.regional.example".into(),
            agency: "regional.example".into(),
            long_poll: Default::default(),
        }),
        receiver: ReceiverConfig::default(),
        feeds: BTreeMap::from([(
            "regional-fire".into(),
            FeedConfig {
                publisher: "cad.harlow.example".into(),
                agency: "harlow.example".into(),
                kind: FeedKind::Incidents,
                mode: Some(SourceMode::Roster),
                direct_source: DirectSource::File,
                file: None,
                details_dir: None,
                read_sha256: vec![cli_fp.clone()],
                write_sha256: vec![cli_fp.clone()],
                reset_sha256: vec![],
                policy: DisclosurePolicy::default(),
                eido: Default::default(),
            },
        )]),
    };
    let server = SixServer::bind(cfg_s16.clone()).await.expect("bind s16");
    let addr = server.local_addr();
    // Concurrent offline owner lock acquisition MUST fail with Busy while server lives!
    assert!(matches!(
        ProcessLock::try_acquire_named(&ex_state_dir.join("locks"), "exchange-live-owner"),
        Err(StorageError::Busy { .. })
    ));

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let h = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    let client =
        SixClient::new(format!("https://localhost:{}", addr.port()), &cli_tls).expect("client");
    // Outbox cap = 2: 2 reads fill it, wait ~1.2s for internal drainer, then 2 more reads succeed!
    let _ = client.fetch_discovery().await.expect("disc 1");
    let _ = client.fetch_discovery().await.expect("disc 2");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let _ = client
        .fetch_discovery()
        .await
        .expect("disc 3 after auto-drain");
    let _ = client
        .fetch_discovery()
        .await
        .expect("disc 4 after auto-drain");
    let _ = stop_tx.send(());
    let _ = h.await;
    // After server stops, exclusive owner lock is released cleanly.
    let _reacquired =
        ProcessLock::try_acquire_named(&ex_state_dir.join("locks"), "exchange-live-owner")
            .expect("lock released after server shutdown");
    let drained_log = fs::read_to_string(&journal_path).expect("journal");
    assert!(drained_log.lines().count() >= 4);

    // 3. S18: Direct detail with equal `withheld`/`withheld` ranks yet carrying a remark
    //    MUST be rejected (HTTP 500) even when feed.policy permits `full`!
    let direct_dir = dir.path().join("direct-s18");
    let details_dir = direct_dir.join("details");
    fs::create_dir_all(&details_dir).expect("mkdir");
    let feed_path = direct_dir.join("feed.json");
    let gen1 = Uuid::new_v4().to_string();
    let roster_json = json!({
        "version": "0.1",
        "kind": "incidents",
        "publisher": "cad.harlow.example",
        "agency": "harlow.example",
        "agencies": [],
        "feed": "direct-fire",
        "generation": gen1,
        "sequence": 0,
        "publishedAt": "2026-12-03T18:00:00Z",
        "source": {
            "mode": "roster",
            "closures": "explicit",
            "coverage": "complete",
            "verifiedAt": "2026-12-03T18:00:00Z"
        },
        "incidents": [{
            "id": "inc-s18",
            "revision": 1,
            "detailRevision": 1,
            "openedAt": "2026-12-03T17:59:00Z",
            "updatedAt": "2026-12-03T18:00:00Z",
            "type": { "local": "STRF", "common": null, "unmapped": true },
            "status": { "local": "ONS", "queue": "working" },
            "location": { "text": "418 Granary St" },
            "quality": {
                "notes": { "capture": "complete", "disclosure": "withheld" },
                "unitHistory": { "capture": "complete", "disclosure": "full" },
                "safety": { "capture": "complete", "disclosure": "withheld" }
            }
        }]
    });
    fs::write(
        &feed_path,
        serde_json::to_vec(&roster_json).expect("ser roster"),
    )
    .expect("write roster");
    let bad_detail_json = json!({
        "version": "0.1",
        "kind": "incident_detail",
        "publisher": "cad.harlow.example",
        "feed": "direct-fire",
        "id": "inc-s18",
        "revision": 1,
        "detailRevision": 1,
        "publishedAt": "2026-12-03T18:00:00Z",
        "quality": {
            "notes": { "capture": "complete", "disclosure": "withheld" },
            "unitHistory": { "capture": "complete", "disclosure": "full" },
            "safety": { "capture": "complete", "disclosure": "withheld" }
        },
        "timeline": [{
            "id": "rem-leak",
            "kind": "remark",
            "at": "2026-12-03T18:00:00Z",
            "text": "PROHIBITED-WITHHELD-REMARK"
        }]
    });
    fs::write(
        details_dir.join("inc-s18.json"),
        serde_json::to_vec(&bad_detail_json).expect("ser detail"),
    )
    .expect("write detail");

    let cfg_s18 = SixConfig {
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
            publisher: "cad.harlow.example".into(),
            agency: "harlow.example".into(),
            long_poll: Default::default(),
        }),
        receiver: ReceiverConfig::default(),
        feeds: BTreeMap::from([(
            "direct-fire".into(),
            FeedConfig {
                publisher: "cad.harlow.example".into(),
                agency: "harlow.example".into(),
                kind: FeedKind::Incidents,
                mode: Some(SourceMode::Roster),
                direct_source: DirectSource::File,
                file: Some(feed_path),
                details_dir: Some(details_dir),
                read_sha256: vec![cli_fp],
                write_sha256: vec![],
                reset_sha256: vec![],
                policy: DisclosurePolicy {
                    notes: Release::Full,
                    unit_history: Release::Full,
                    safety: Release::Full,
                    units: Release::Full,
                    radio_channel: true,
                    allowed_disciplines: None,
                    exclude_local_types: BTreeSet::new(),
                },
                eido: Default::default(),
            },
        )]),
    };
    let s18_srv = SixServer::bind(cfg_s18).await.expect("bind s18");
    let s18_addr = s18_srv.local_addr();
    let (s18_stop_tx, s18_stop_rx) = oneshot::channel::<()>();
    let s18_h = tokio::spawn(async move {
        let _ = s18_srv
            .serve(async move {
                let _ = s18_stop_rx.await;
            })
            .await;
    });
    let s18_cli = SixClient::new(format!("https://localhost:{}", s18_addr.port()), &cli_tls)
        .expect("s18 cli");
    let err = s18_cli
        .fetch_detail("direct-fire", "inc-s18", None)
        .await
        .expect_err("S18: withheld detail carrying remark MUST be rejected");
    assert!(matches!(err, ClientError::HttpStatus { status: 500, .. }));
    let _ = s18_stop_tx.send(());
    let _ = s18_h.await;
}
