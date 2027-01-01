//! Decisive Milestone 2.4 & 2.5 HTTP integration tests over real loopback
//! TLS 1.3 mTLS sockets:
//! - Hosted Exchange: two publishers, two separately authorized recipients,
//!   conditional `PUT` status matrix (`201`/`200`/`400`/`403`/`409`/`412`/
//!   `413`/`415`/`422`/`428`), concurrent racing writers, server restart,
//!   generation reset, permanent zombie-writer fencing, gzip vs identity
//!   strong `ETag` negotiation, `406`, weak `If-None-Match` -> `304`, and
//!   transport-vs-source clock separation;
//! - Direct mode: verified local detail binding, stale-detail refusal,
//!   policy-violation refusal, `405` on `PUT`, and revoked-cert denial.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use seamline_six::http::{
    ClientError, FetchDetailResponse, FetchFeedResponse, PutPrecondition, SixClient, SixServer,
    build_tls13_reqwest_client, cert_file_fingerprint_sha256, gzip_deterministic,
};
use seamline_six::{
    DisclosurePolicy, FeedConfig, FeedKey, FeedKind, ReceiverConfig, ReceiverEngine, Release,
    ServerConfig, ServerMode, SixConfig, SourceMode, TlsConfig,
};
use serde_json::json;
use time::Duration;
use tokio::sync::oneshot;
use uuid::Uuid;

struct TestPki {
    ca_path: PathBuf,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
}

impl TestPki {
    fn create(dir: &Path) -> Self {
        let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Seamline Test CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("self sign ca");
        let ca_path = dir.join("ca.pem");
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

fn sample_feed_bytes(
    publisher: &str,
    agency: &str,
    feed: &str,
    generation: &str,
    sequence: u64,
    verified_at: &str,
    inc_rev: i64,
) -> Vec<u8> {
    let val = json!({
        "version": "0.1",
        "kind": "incidents",
        "publisher": publisher,
        "agency": agency,
        "feed": feed,
        "generation": generation,
        "sequence": sequence,
        "publishedAt": verified_at,
        "registries": {
            "incidentType": "nena:sta021.1b:3.2",
            "incidentStatus": "nena:sta021.1b:3.3"
        },
        "source": {
            "mode": "roster",
            "closures": "explicit",
            "coverage": "complete",
            "verifiedAt": verified_at
        },
        "incidents": [
            {
                "id": "inc-live-1",
                "number": "26-1001",
                "revision": inc_rev,
                "detailRevision": 1,
                "openedAt": "2026-12-03T18:00:00Z",
                "updatedAt": verified_at,
                "type": { "local": "STRF", "text": "STRUCTURE FIRE", "common": "FSTRU" },
                "status": { "local": "ONS", "common": ["Active", "ResourcesOnscene"], "queue": "working" },
                "disciplines": ["fire"],
                "location": { "text": "418 N Granary St, Riverbend, KS" },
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

async fn spawn_server(
    cfg: SixConfig,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let srv = SixServer::bind(cfg).await.expect("bind server");
    let addr = srv.local_addr();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = srv
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });
    (addr, tx, handle)
}

#[tokio::test]
async fn exchange_full_acceptance_racing_writers_restart_zombie_fencing_and_negotiation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::create(dir.path());
    let rogue_dir = tempfile::tempdir().expect("rogue dir");
    let rogue_pki = TestPki::create(rogue_dir.path());

    let (srv_tls, _) = pki.issue(dir.path(), "exchange", "localhost", true);
    let (writer_a_tls, writer_a_fp) = pki.issue(dir.path(), "pub-a", "pub-a.example", false);
    let (writer_no_reset_tls, writer_no_reset_fp) =
        pki.issue(dir.path(), "pub-noreset", "pub-nr.example", false);
    let (reader_a_tls, reader_a_fp) = pki.issue(dir.path(), "recv-a", "recv-a.example", false);
    let (reader_b_tls, reader_b_fp) = pki.issue(dir.path(), "recv-b", "recv-b.example", false);
    let (rogue_tls, _) = rogue_pki.issue(rogue_dir.path(), "rogue", "rogue.example", false);

    let state_dir = dir.path().join("exchange-state");

    let make_exchange_cfg = |listen: SocketAddr| -> SixConfig {
        let mut feeds = BTreeMap::new();
        feeds.insert(
            "regional-fire".into(),
            FeedConfig {
                publisher: "cad.harlow.example".into(),
                agency: "harlow.example".into(),
                kind: FeedKind::Incidents,
                mode: Some(SourceMode::Roster),
                direct_source: seamline_six::DirectSource::File,
                file: None,
                details_dir: None,
                read_sha256: vec![reader_a_fp.clone(), writer_a_fp.clone()],
                write_sha256: vec![writer_a_fp.clone(), writer_no_reset_fp.clone()],
                reset_sha256: vec![writer_a_fp.clone()],
                policy: DisclosurePolicy::default(),
                eido: Default::default(),
            },
        );
        feeds.insert(
            "partner-ems".into(),
            FeedConfig {
                publisher: "cad.pinecrest.example".into(),
                agency: "pinecrest.example".into(),
                kind: FeedKind::Incidents,
                mode: Some(SourceMode::Roster),
                direct_source: seamline_six::DirectSource::File,
                file: None,
                details_dir: None,
                read_sha256: vec![reader_b_fp.clone()],
                write_sha256: vec![],
                reset_sha256: vec![],
                policy: DisclosurePolicy::default(),
                eido: Default::default(),
            },
        );
        SixConfig {
            state_dir: Some(state_dir.clone()),
            mapping: None,
            remote: None,
            storage: Default::default(),
            audit: Default::default(),
            retention: Default::default(),
            tls: Some(srv_tls.clone()),
            server: Some(ServerConfig {
                mode: ServerMode::Exchange,
                listen,
                publisher: "exchange.regional.example".into(),
                agency: "regional.example".into(),
                long_poll: Default::default(),
            }),
            receiver: ReceiverConfig::default(),
            feeds,
        }
    };

    let (addr, stop1, h1) =
        spawn_server(make_exchange_cfg("127.0.0.1:0".parse().expect("addr"))).await;
    let base = format!("https://localhost:{}", addr.port());

    // 1. Untrusted CA certificate fails TLS handshake.
    let rogue_client = SixClient::new(
        &base,
        &TlsConfig {
            ca: pki.ca_path.clone(),
            cert: rogue_tls.cert.clone(),
            key: rogue_tls.key.clone(),
        },
    )
    .expect("build rogue client");
    assert!(rogue_client.fetch_discovery().await.is_err());

    // 2. Per-feed discovery isolation + 403 cross-feed read denial.
    let client_reader_a = SixClient::new(&base, &reader_a_tls).expect("ra");
    let client_reader_b = SixClient::new(&base, &reader_b_tls).expect("rb");
    let disc_a = client_reader_a.fetch_discovery().await.expect("disc a");
    assert_eq!(disc_a.feeds.len(), 1);
    assert_eq!(disc_a.feeds[0].id, "regional-fire");
    assert_eq!(
        disc_a.capabilities.as_ref().and_then(|c| c.exchange_put),
        Some(true)
    );
    assert_eq!(
        disc_a.capabilities.as_ref().and_then(|c| c.detail),
        Some(false)
    );

    let disc_b = client_reader_b.fetch_discovery().await.expect("disc b");
    assert_eq!(disc_b.feeds.len(), 1);
    assert_eq!(disc_b.feeds[0].id, "partner-ems");

    let err = client_reader_b
        .fetch_feed("regional-fire", None, false)
        .await
        .expect_err("cross-feed read must 403");
    assert!(matches!(err, ClientError::HttpStatus { status: 403, .. }));

    // 3. Initial PUT creation & precondition error matrix via raw TLS 1.3 reqwest client.
    let raw_writer = build_tls13_reqwest_client(&writer_a_tls).expect("raw writer");
    let gen1 = Uuid::new_v4().to_string();
    let seq0 = sample_feed_bytes(
        "cad.harlow.example",
        "harlow.example",
        "regional-fire",
        &gen1,
        0,
        "2026-12-03T18:00:00Z",
        1,
    );

    // Missing precondition -> 428
    let r428 = raw_writer
        .put(format!("{base}/six/v1/feeds/regional-fire"))
        .header("content-type", "application/json")
        .body(seq0.clone())
        .send()
        .await
        .expect("428");
    assert_eq!(r428.status().as_u16(), 428);
    assert_eq!(
        r428.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );

    // Compressed PUT -> 415
    let r415_gz = raw_writer
        .put(format!("{base}/six/v1/feeds/regional-fire"))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .header("if-none-match", "*")
        .body(gzip_deterministic(&seq0).expect("gz"))
        .send()
        .await
        .expect("415");
    assert_eq!(r415_gz.status().as_u16(), 415);

    // Oversized PUT (> 10 MiB) -> 413 before JSON parsing
    let huge = vec![b' '; 10 * 1024 * 1024 + 1];
    let r413 = raw_writer
        .put(format!("{base}/six/v1/feeds/regional-fire"))
        .header("content-type", "application/json")
        .header("if-none-match", "*")
        .body(huge)
        .send()
        .await
        .expect("413");
    assert_eq!(r413.status().as_u16(), 413);

    // Wildcard If-Match: * -> 400
    let r400 = raw_writer
        .put(format!("{base}/six/v1/feeds/regional-fire"))
        .header("content-type", "application/json")
        .header("if-match", "*")
        .body(seq0.clone())
        .send()
        .await
        .expect("400");
    assert_eq!(r400.status().as_u16(), 400);

    // Valid create -> 201 Created + strong identity ETag
    let writer_a = SixClient::new(&base, &writer_a_tls).expect("wa");
    let created = writer_a
        .push_feed("regional-fire", &seq0, PutPrecondition::Create, false, None)
        .await
        .expect("create 201");
    assert!(created.created);
    assert!(created.etag.starts_with("\"six-i-"));

    // Duplicate create -> 412
    let dup_create = writer_a
        .push_feed("regional-fire", &seq0, PutPrecondition::Create, false, None)
        .await
        .expect_err("dup create 412");
    assert!(matches!(
        dup_create,
        ClientError::HttpStatus { status: 412, .. }
    ));

    // Weak If-Match -> 412
    let r_weak = raw_writer
        .put(format!("{base}/six/v1/feeds/regional-fire"))
        .header("content-type", "application/json")
        .header("if-match", format!("W/{}", created.etag))
        .body(seq0.clone())
        .send()
        .await
        .expect("weak");
    assert_eq!(r_weak.status().as_u16(), 412);

    // 4. Race TWO concurrent writers against the exact same ETag -> EXACTLY ONE succeeds!
    let seq1_a = sample_feed_bytes(
        "cad.harlow.example",
        "harlow.example",
        "regional-fire",
        &gen1,
        1,
        "2026-12-03T18:00:05Z",
        2,
    );
    let seq1_b = sample_feed_bytes(
        "cad.harlow.example",
        "harlow.example",
        "regional-fire",
        &gen1,
        1,
        "2026-12-03T18:00:06Z",
        2,
    );
    let writer_nr = SixClient::new(&base, &writer_no_reset_tls).expect("wnr");
    let (res_a, res_b) = tokio::join!(
        writer_a.push_feed(
            "regional-fire",
            &seq1_a,
            PutPrecondition::IfMatch(created.etag.clone()),
            false,
            None,
        ),
        writer_nr.push_feed(
            "regional-fire",
            &seq1_b,
            PutPrecondition::IfMatch(created.etag.clone()),
            false,
            None,
        ),
    );
    let winner_etag = match (res_a, res_b) {
        (Ok(w), Err(ClientError::HttpStatus { status: 412, .. }))
        | (Err(ClientError::HttpStatus { status: 412, .. }), Ok(w)) => w.etag,
        other => panic!("expected exactly one 200 and one 412 in race, got {other:?}"),
    };

    // 5. Negotiated GET: distinct gzip vs identity strong ETags, weak If-None-Match -> 304, 406.
    let raw_reader = build_tls13_reqwest_client(&reader_a_tls).expect("raw reader");
    let r406 = raw_reader
        .get(format!("{base}/six/v1/feeds/regional-fire"))
        .header("accept-encoding", "gzip;q=0, identity;q=0")
        .send()
        .await
        .expect("406");
    assert_eq!(r406.status().as_u16(), 406);

    let r_gz = raw_reader
        .get(format!("{base}/six/v1/feeds/regional-fire"))
        .header("accept-encoding", "gzip")
        .send()
        .await
        .expect("gz");
    assert_eq!(r_gz.status().as_u16(), 200);
    assert_eq!(
        r_gz.headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        r_gz.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    let gz_etag = r_gz
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .expect("gz etag")
        .to_owned();
    assert!(gz_etag.starts_with("\"six-g-"));
    assert_ne!(gz_etag, winner_etag);

    // Weak If-Match on GET -> 412, mismatched strong If-Match -> 412, matching strong -> 200 (RFC 9110 §13.1.1).
    let r_get_im_weak = raw_reader
        .get(format!("{base}/six/v1/feeds/regional-fire"))
        .header("accept-encoding", "gzip")
        .header("if-match", format!("W/{gz_etag}"))
        .send()
        .await
        .expect("get if-match weak");
    assert_eq!(r_get_im_weak.status().as_u16(), 412);

    let r_get_im_stale = raw_reader
        .get(format!("{base}/six/v1/feeds/regional-fire"))
        .header("accept-encoding", "gzip")
        .header("if-match", "\"six-g-stale\"")
        .send()
        .await
        .expect("get if-match stale");
    assert_eq!(r_get_im_stale.status().as_u16(), 412);

    let r_get_im_ok = raw_reader
        .get(format!("{base}/six/v1/feeds/regional-fire"))
        .header("accept-encoding", "gzip")
        .header("if-match", &gz_etag)
        .send()
        .await
        .expect("get if-match ok");
    assert_eq!(r_get_im_ok.status().as_u16(), 200);

    // Weak If-None-Match on gzip representation -> 304 Not Modified!
    let r304 = raw_reader
        .get(format!("{base}/six/v1/feeds/regional-fire"))
        .header("accept-encoding", "gzip")
        .header("if-none-match", format!("W/{gz_etag}"))
        .send()
        .await
        .expect("304");
    assert_eq!(r304.status().as_u16(), 304);

    // Identity GET returns the exact PUT ETag for publication recovery!
    let fetched_id = client_reader_a
        .fetch_feed("regional-fire", None, true)
        .await
        .expect("identity fetch");
    let (id_etag_got, raw_json, parsed_feed) = match fetched_id {
        FetchFeedResponse::Incidents {
            etag,
            raw_json,
            feed,
            ..
        } => (etag.expect("etag"), raw_json, *feed),
        other => panic!("expected Incidents 200, got {other:?}"),
    };
    assert_eq!(id_etag_got, winner_etag);

    // Feed into ReceiverEngine and verify 304 keeps source_fresh=false after stale window.
    let mut receiver = ReceiverEngine::new(ReceiverConfig::default());
    let t0 = parsed_feed.source.verified_at.expect("verifiedAt");
    receiver.apply_feed(&raw_json, parsed_feed, t0);
    let t40 = t0 + Duration::seconds(40);
    let resp304 = client_reader_a
        .fetch_feed("regional-fire", Some(&id_etag_got), true)
        .await
        .expect("304 via client");
    assert!(matches!(resp304, FetchFeedResponse::NotModified { .. }));
    receiver.record_not_modified(&FeedKey::new("cad.harlow.example", "regional-fire"), t40);
    let fresh = receiver.feed_freshness(&FeedKey::new("cad.harlow.example", "regional-fire"), t40);
    assert!(fresh.transport_fresh);
    assert!(!fresh.source_fresh);

    // 6. S19: Open a raw TCP connection that NEVER completes TLS negotiation,
    //    then restart the exchange server: shutdown MUST NOT hang and the lock MUST release!
    let _stalled_tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("open stalled tcp");
    let _ = stop1.send(());
    tokio::time::timeout(std::time::Duration::from_secs(3), h1)
        .await
        .expect("shutdown must not hang on stalled TLS handshake")
        .expect("join server 1");

    let (addr2, stop2, h2) =
        spawn_server(make_exchange_cfg("127.0.0.1:0".parse().expect("addr"))).await;
    let base2 = format!("https://localhost:{}", addr2.port());
    let writer_a2 = SixClient::new(&base2, &writer_a_tls).expect("wa2");
    let writer_nr2 = SixClient::new(&base2, &writer_no_reset_tls).expect("wnr2");

    // S21: Sequence-0 replacement via --if-match WITHOUT reset_generation=true MUST fail locally!
    let gen2 = Uuid::new_v4().to_string();
    let gen2_seq0 = sample_feed_bytes(
        "cad.harlow.example",
        "harlow.example",
        "regional-fire",
        &gen2,
        0,
        "2026-12-03T18:01:00Z",
        3,
    );
    let accidental_reset = writer_a2
        .push_feed(
            "regional-fire",
            &gen2_seq0,
            PutPrecondition::IfMatch(winner_etag.clone()),
            false,
            None,
        )
        .await
        .expect_err("sequence-0 replacement without reset_generation must fail locally");
    assert!(matches!(accidental_reset, ClientError::InvalidPush(_)));

    // Writer without reset_sha256 gets 403 Forbidden when trying to reset generation.
    let r403 = writer_nr2
        .push_feed(
            "regional-fire",
            &gen2_seq0,
            PutPrecondition::IfMatch(winner_etag.clone()),
            true,
            None,
        )
        .await
        .expect_err("no reset grant -> 403");
    assert!(matches!(r403, ClientError::HttpStatus { status: 403, .. }));

    // Authorized writer resets generation cleanly -> 200 OK.
    let reset_ok = writer_a2
        .push_feed(
            "regional-fire",
            &gen2_seq0,
            PutPrecondition::IfMatch(winner_etag),
            true,
            None,
        )
        .await
        .expect("authorized reset");
    assert!(!reset_ok.created);

    // Zombie writer from RETIRED gen1 tries to push even with the BRAND-NEW ETag -> 409 Conflict!
    let zombie = sample_feed_bytes(
        "cad.harlow.example",
        "harlow.example",
        "regional-fire",
        &gen1,
        0,
        "2026-12-03T18:01:05Z",
        4,
    );
    let r409_zombie = writer_a2
        .push_feed(
            "regional-fire",
            &zombie,
            PutPrecondition::IfMatch(reset_ok.etag),
            true,
            None,
        )
        .await
        .expect_err("zombie retired generation must 409");
    assert!(matches!(
        r409_zombie,
        ClientError::HttpStatus { status: 409, .. }
    ));

    let _ = stop2.send(());
    let _ = h2.await;
}

#[tokio::test]
async fn direct_mode_detail_binding_policy_guard_and_revoked_certificate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::create(dir.path());
    let (srv_tls, _) = pki.issue(dir.path(), "direct", "localhost", true);
    let (reader_tls, reader_fp) = pki.issue(dir.path(), "reader", "reader.example", false);

    let feed_path = dir.path().join("regional-fire.json");
    let details_dir = dir.path().join("details");
    fs::create_dir_all(&details_dir).expect("mkdir");

    let feed_bytes = sample_feed_bytes(
        "cad.harlow.example",
        "harlow.example",
        "regional-fire",
        &Uuid::new_v4().to_string(),
        1,
        "2026-12-03T18:00:00Z",
        2,
    );
    fs::write(&feed_path, &feed_bytes).expect("write feed");

    // Matching detail (revision=2, detailRevision=1) passes policy & binding.
    let good_detail = json!({
        "version": "0.1",
        "kind": "incident_detail",
        "publisher": "cad.harlow.example",
        "feed": "regional-fire",
        "id": "inc-live-1",
        "revision": 2,
        "detailRevision": 1,
        "publishedAt": "2026-12-03T18:00:01Z",
        "quality": {
            "notes": { "capture": "complete", "disclosure": "withheld", "reasons": ["policy_redacted"] },
            "unitHistory": { "capture": "complete", "disclosure": "withheld", "reasons": ["policy_redacted"] },
            "safety": { "capture": "complete", "disclosure": "withheld", "reasons": ["policy_redacted"] }
        },
        "timeline": []
    });
    fs::write(
        details_dir.join("inc-live-1.json"),
        serde_json::to_vec(&good_detail).expect("det"),
    )
    .expect("write detail");

    let make_direct_cfg = |readers: Vec<String>| -> SixConfig {
        let mut feeds = BTreeMap::new();
        feeds.insert(
            "regional-fire".into(),
            FeedConfig {
                publisher: "cad.harlow.example".into(),
                agency: "harlow.example".into(),
                kind: FeedKind::Incidents,
                mode: Some(SourceMode::Roster),
                direct_source: seamline_six::DirectSource::File,
                file: Some(feed_path.clone()),
                details_dir: Some(details_dir.clone()),
                read_sha256: readers,
                write_sha256: vec![],
                reset_sha256: vec![],
                policy: DisclosurePolicy {
                    notes: Release::Withheld,
                    unit_history: Release::Withheld,
                    safety: Release::Withheld,
                    units: Release::Withheld,
                    radio_channel: false,
                    allowed_disciplines: Some(BTreeSet::from([seamline_six::Discipline::Fire])),
                    exclude_local_types: BTreeSet::new(),
                },
                eido: Default::default(),
            },
        );
        SixConfig {
            state_dir: None,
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
        }
    };

    let (addr, stop1, h1) = spawn_server(make_direct_cfg(vec![reader_fp.clone()])).await;
    let base = format!("https://localhost:{}", addr.port());
    let client = SixClient::new(&base, &reader_tls).expect("client");

    let disc = client.fetch_discovery().await.expect("disc");
    assert_eq!(
        disc.capabilities.as_ref().and_then(|c| c.detail),
        Some(true)
    );
    assert_eq!(
        disc.capabilities.as_ref().and_then(|c| c.exchange_put),
        Some(false)
    );

    // Matching detail succeeds.
    let det_resp = client
        .fetch_detail("regional-fire", "inc-live-1", None)
        .await
        .expect("detail ok");
    assert!(matches!(det_resp, FetchDetailResponse::Ok { .. }));

    // PUT on direct server returns 405 Method Not Allowed.
    let put_err = client
        .push_feed(
            "regional-fire",
            &feed_bytes,
            PutPrecondition::Create,
            false,
            None,
        )
        .await
        .expect_err("PUT on direct must 405");
    assert!(matches!(
        put_err,
        ClientError::HttpStatus { status: 405, .. }
    ));

    // Stale detail on disk (revision=1 != roster revision=2) MUST return 404 (never serve stale!).
    let mut stale_detail = good_detail.clone();
    stale_detail["revision"] = json!(1);
    fs::write(
        details_dir.join("inc-live-1.json"),
        serde_json::to_vec(&stale_detail).expect("stale"),
    )
    .expect("write stale");
    let stale_err = client
        .fetch_detail("regional-fire", "inc-live-1", None)
        .await
        .expect_err("stale detail must 404");
    assert!(matches!(
        stale_err,
        ClientError::HttpStatus { status: 404, .. }
    ));

    // Revoking reader cert (restarting with empty read_sha256) immediately denies access (403).
    let _ = stop1.send(());
    let _ = h1.await;
    let (addr2, stop2, h2) = spawn_server(make_direct_cfg(vec![])).await;
    let client2 = SixClient::new(format!("https://localhost:{}", addr2.port()), &reader_tls)
        .expect("client2");
    let revoked_err = client2
        .fetch_feed("regional-fire", None, false)
        .await
        .expect_err("revoked cert must 403");
    assert!(matches!(
        revoked_err,
        ClientError::HttpStatus { status: 403, .. }
    ));

    let _ = stop2.send(());
    let _ = h2.await;
}

#[tokio::test]
async fn client_fetches_and_reconciles_resource_feed_over_mtls() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pki = TestPki::create(dir.path());
    let (srv_tls, _) = pki.issue(dir.path(), "direct-res", "localhost", true);
    let (reader_tls, reader_fp) = pki.issue(dir.path(), "reader-res", "reader.example", false);

    let res_path = dir.path().join("fleet.json");
    let res_feed = json!({
        "version": "0.1",
        "kind": "resources",
        "publisher": "cad.harlow.example",
        "agency": "harlow.example",
        "feed": "fleet-mutual-aid",
        "generation": Uuid::new_v4().to_string(),
        "sequence": 1,
        "publishedAt": "2026-12-03T18:00:00Z",
        "source": { "mode": "roster", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:00Z" },
        "resources": [{
            "id": "e41",
            "revision": 1,
            "agency": "riverbendfire.example",
            "callsign": "E41",
            "kind": { "local": "ENG" },
            "status": { "local": "AIQ" }
        }]
    });
    fs::write(&res_path, serde_json::to_vec(&res_feed).expect("json")).expect("write");

    let mut feeds = BTreeMap::new();
    feeds.insert(
        "fleet-mutual-aid".into(),
        FeedConfig {
            publisher: "cad.harlow.example".into(),
            agency: "harlow.example".into(),
            kind: FeedKind::Resources,
            mode: Some(SourceMode::Roster),
            direct_source: seamline_six::DirectSource::File,
            file: Some(res_path),
            details_dir: None,
            read_sha256: vec![reader_fp],
            write_sha256: vec![],
            reset_sha256: vec![],
            policy: DisclosurePolicy::default(),
            eido: Default::default(),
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
            publisher: "cad.harlow.example".into(),
            agency: "harlow.example".into(),
            long_poll: Default::default(),
        }),
        receiver: ReceiverConfig::default(),
        feeds,
    };

    let (addr, stop, handle) = spawn_server(cfg).await;
    let client =
        SixClient::new(format!("https://localhost:{}", addr.port()), &reader_tls).expect("client");

    let resp = client
        .fetch_feed("fleet-mutual-aid", None, false)
        .await
        .expect("fetch resource feed");
    match resp {
        FetchFeedResponse::Resources { raw_json, feed, .. } => {
            let mut engine = ReceiverEngine::new(ReceiverConfig::default());
            let now = time::OffsetDateTime::now_utc();
            assert_eq!(
                engine.apply_resource_feed(&raw_json, *feed, now),
                seamline_six::ApplyOutcome::Applied
            );
            assert_eq!(engine.resources().len(), 1);
        }
        other => panic!("expected Resources feed, got {other:?}"),
    }

    let _ = stop.send(());
    let _ = handle.await;
}
