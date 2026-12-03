//! End-to-end conformance and security tests for `seamline-convey` against
//! NENA-STA-024.1.1-2025 over real local mutual-TLS sockets, plus validation
//! of emitted wire frames against NENA's pinned `vendor-nena/sta024-websocket.yaml`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use seamline_check::{Schema, check_bytes};
use seamline_convey::audit::AuditLog;
use seamline_convey::client::{RetrievalClient, SubscribeOptions, Subscriber, SubscriberEvent};
use seamline_convey::protocol::{
    DEFAULT_REQUEST_ACCEPTS, EventNotification, EventResponse, MAX_SUBSCRIBE_BYTES,
    NotifierMessage, RequestSubType, SUBPROTOCOL_V1_1, SubscribeRequest, SubscribeResponse,
    SubscriberMessage, TerminateRequest, TerminateResponse, UnsubscribeRequest,
    UnsubscribeResponse, UnsupportedResponse,
};
use seamline_convey::server::{ConveyServer, ServerConfig};
use seamline_convey::store::{EidoValidator, IncidentStore};
use seamline_convey::tls::{MtlsConfig, ensure_crypto_provider, generate_dev_pki};
use seamline_map::{Mapping, to_eido};
use seamline_sim::scenario;
use serde_json::{Value, json};
use time::macros::datetime;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{Connector, connect_async_tls_with_config};

const HARLOW_MAPPING: &str = include_str!("../../../fixtures/mappings/harlow-county-911.toml");

fn sample_fire_eidos() -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
    let mapping = Mapping::from_toml(HARLOW_MAPPING)?;
    let stages = scenario::structure_fire(1, datetime!(2026-03-14 02:38:12 -5));
    let mut out = Vec::with_capacity(stages.len());
    for stage in &stages {
        let eido = to_eido(stage, &mapping)?;
        out.push(serde_json::to_vec(&eido)?);
    }
    Ok(out)
}

fn sample_overpass_eido() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mapping = Mapping::from_toml(HARLOW_MAPPING)?;
    let stages = scenario::freeway_overpass_crash(1, datetime!(2026-03-14 02:38:12 -5));
    let eido = to_eido(&stages[0], &mapping)?;
    Ok(serde_json::to_vec(&eido)?)
}

fn temp_dir(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("seamline-convey-{label}-{}", uuid::Uuid::new_v4()))
}

async fn start_server(
    cfg: ServerConfig,
    store: IncidentStore,
) -> Result<(SocketAddr, oneshot::Sender<()>), Box<dyn std::error::Error>> {
    let server = ConveyServer::bind(cfg, store).await?;
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .serve(async {
                let _ = rx.await;
            })
            .await;
    });
    Ok((addr, tx))
}

#[tokio::test]
async fn full_mtls_sta024_subscribe_notify_and_retrieval_lifecycle()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("lifecycle");
    let pki = generate_dev_pki(
        &dir,
        "idx.harlowcounty911.example",
        "board.pinecrest911.example",
    )?;
    let audit = AuditLog::in_memory();

    let validator: EidoValidator = Arc::new(|bytes, json| {
        let report = check_bytes(bytes.len(), json, None);
        if report.passed() {
            Ok(())
        } else {
            Err(report.render())
        }
    });
    let store = IncidentStore::new(Some(validator));
    let mut cfg = ServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        pki.server_mtls(),
        "idx.harlowcounty911.example",
    );
    cfg.audit_log = audit.clone();

    let (addr, shutdown) = start_server(cfg, store.clone()).await?;
    let ws_url = format!("wss://localhost:{}/IncidentData/subscribe", addr.port());
    let https_base = format!("https://localhost:{}", addr.port());

    // 1. Connect over mTLS and negotiate emergency-ent1.1.
    let mut sub = Subscriber::connect(&ws_url, &pki.client_mtls()).await?;
    assert_eq!(sub.negotiated_protocol(), SUBPROTOCOL_V1_1);

    // 2. Subscribe to "new" with minRate=1s -> expect 200 OK + immediate empty event + heartbeat.
    let req_id = sub
        .send_subscribe_new(&SubscribeOptions {
            min_rate: Some(1),
            max_rate: None,
            expires: Some(60),
        })
        .await?;
    let new_sub_id = match sub.next_event().await? {
        SubscriberEvent::SubscribeResponse(resp) => {
            assert_eq!(resp.request_id, req_id);
            assert_eq!(resp.status_code, 200);
            assert_eq!(resp.min_rate, Some(1));
            assert_eq!(resp.expires, Some(60));
            resp.subscription_id.ok_or("missing subscriptionId")?
        }
        other => panic!("expected SubscribeResponse, got {other:?}"),
    };

    // Immediate empty notification when no incidents are active (STA-024 3.3.1).
    match sub.next_event().await? {
        SubscriberEvent::Event(ev) => {
            assert_eq!(ev.subscription_id, new_sub_id);
            assert!(ev.eidos.is_empty());
            sub.ack_event(&ev.transaction_id, 200, "OK").await?;
        }
        other => panic!("expected initial empty Event, got {other:?}"),
    }

    // Wait for minRate=1s keep-alive empty notification (STA-024 3.4.1).
    let heartbeat = tokio::time::timeout(Duration::from_secs(3), sub.next_event()).await??;
    match heartbeat {
        SubscriberEvent::Event(ev) => {
            assert_eq!(ev.subscription_id, new_sub_id);
            assert!(ev.eidos.is_empty());
            sub.ack_event(&ev.transaction_id, 200, "OK").await?;
        }
        other => panic!("expected minRate heartbeat Event, got {other:?}"),
    }

    // 3. Publish stage 1 of the structure fire via mTLS POST /publish.
    let rest = RetrievalClient::new(&https_base, &pki.client_mtls())?;
    let stages = sample_fire_eidos()?;
    let pub_resp = rest.publish_eido_bytes(stages[0].clone()).await?;
    let incident_id = pub_resp["incidentId"]
        .as_str()
        .ok_or("missing incidentId")?
        .to_owned();

    // "new" subscription delivers the newly created incident.
    match tokio::time::timeout(Duration::from_secs(2), sub.next_event()).await?? {
        SubscriberEvent::Event(ev) => {
            assert_eq!(ev.subscription_id, new_sub_id);
            assert_eq!(ev.eidos.len(), 1);
            assert_eq!(ev.eidos[0]["$id"], incident_id);
            sub.ack_event(&ev.transaction_id, 200, "OK").await?;
        }
        other => panic!("expected new-incident Event, got {other:?}"),
    }

    // 4. Open a "single" subscription on the SAME WebSocket with maxRate=5s.
    let single_req = sub
        .send_subscribe_single(
            &incident_id,
            &SubscribeOptions {
                min_rate: None,
                max_rate: Some(5),
                expires: Some(60),
            },
        )
        .await?;
    let single_sub_id = match sub.next_event().await? {
        SubscriberEvent::SubscribeResponse(resp) => {
            assert_eq!(resp.request_id, single_req);
            assert_eq!(resp.status_code, 200);
            assert_eq!(resp.max_rate, Some(5));
            resp.subscription_id.ok_or("missing single sub id")?
        }
        other => panic!("expected single SubscribeResponse, got {other:?}"),
    };
    // Immediate current-state EIDO for "single".
    match sub.next_event().await? {
        SubscriberEvent::Event(ev) => {
            assert_eq!(ev.subscription_id, single_sub_id);
            assert_eq!(ev.eidos.len(), 1);
            sub.ack_event(&ev.transaction_id, 200, "OK").await?;
        }
        other => panic!("expected initial single Event, got {other:?}"),
    }

    // Publish stages 2, 3, 4 rapidly (held by maxRate=5s), then immediately publish
    // stage 6 (Closed): STA-024 3.4.2 mandates Close bypasses maxRate, flushes the
    // final EIDO immediately, and sends `terminate`.
    rest.publish_eido_bytes(stages[1].clone()).await?;
    rest.publish_eido_bytes(stages[2].clone()).await?;
    rest.publish_eido_bytes(stages[3].clone()).await?;
    rest.publish_eido_bytes(stages[5].clone()).await?;

    let mut saw_closed_eido = false;
    let mut saw_terminate = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !(saw_closed_eido && saw_terminate) {
        let ev = tokio::time::timeout_at(deadline, sub.next_event()).await??;
        match ev {
            SubscriberEvent::Event(del) if del.subscription_id == single_sub_id => {
                assert_eq!(del.eidos.len(), 1);
                assert_eq!(
                    del.eidos[0]["incidentComponent"]["incidentStatusCommonRegistryText"][0],
                    "Closed"
                );
                sub.ack_event(&del.transaction_id, 200, "OK").await?;
                saw_closed_eido = true;
            }
            SubscriberEvent::Terminated {
                request_id,
                subscription_id,
            } if subscription_id == single_sub_id => {
                sub.ack_terminate(&request_id, &subscription_id, 200, "OK")
                    .await?;
                saw_terminate = true;
            }
            SubscriberEvent::Event(del) => {
                // minRate heartbeat on `new_sub_id` may interleave cleanly.
                sub.ack_event(&del.transaction_id, 200, "OK").await?;
            }
            other => panic!("unexpected message while awaiting close+terminate: {other:?}"),
        }
    }

    // 5. Verify closed incident single-subscription within 5-min grace (STA-024 3.3.1).
    let closed_req = sub
        .send_subscribe_single(&incident_id, &SubscribeOptions::default())
        .await?;
    let mut closed_sub_id = String::new();
    let mut got_final_eido = false;
    let mut got_closed_term = false;
    while !(got_final_eido && got_closed_term) {
        match tokio::time::timeout(Duration::from_secs(2), sub.next_event()).await?? {
            SubscriberEvent::SubscribeResponse(r) if r.request_id == closed_req => {
                assert_eq!(r.status_code, 200);
                closed_sub_id = r.subscription_id.ok_or("missing closed sub id")?;
            }
            SubscriberEvent::Event(ev) if ev.subscription_id == closed_sub_id => {
                assert_eq!(ev.eidos.len(), 1);
                sub.ack_event(&ev.transaction_id, 200, "OK").await?;
                got_final_eido = true;
            }
            SubscriberEvent::Terminated {
                request_id,
                subscription_id,
            } if subscription_id == closed_sub_id => {
                sub.ack_terminate(&request_id, &subscription_id, 200, "OK")
                    .await?;
                got_closed_term = true;
            }
            SubscriberEvent::Event(ev) => {
                sub.ack_event(&ev.transaction_id, 200, "OK").await?;
            }
            other => panic!("unexpected message on closed single sub: {other:?}"),
        }
    }

    // 6. Renew "new" subscription, send unsupported push command (501), send qualFilter (406),
    //    then unsubscribe (200 OK).
    let renew_req = sub.send_renew(&new_sub_id, Some(120)).await?;
    loop {
        match sub.next_event().await? {
            SubscriberEvent::SubscribeResponse(r) if r.request_id == renew_req => {
                assert_eq!(r.status_code, 200);
                assert_eq!(r.expires, Some(120));
                break;
            }
            SubscriberEvent::Event(ev) => {
                sub.ack_event(&ev.transaction_id, 200, "OK").await?;
            }
            other => panic!("unexpected during renew: {other:?}"),
        }
    }

    sub.send_raw_text(r#"{"requestForService":{"requestId":"push-1","eido":{}}}"#)
        .await?;
    loop {
        match sub.next_event().await? {
            SubscriberEvent::UnsupportedResponse(r) => {
                assert_eq!(r.request_id.as_deref(), Some("push-1"));
                assert_eq!(r.status_code, 501);
                break;
            }
            SubscriberEvent::Event(ev) => {
                sub.ack_event(&ev.transaction_id, 200, "OK").await?;
            }
            other => panic!("unexpected during 501 check: {other:?}"),
        }
    }

    sub.send_raw_text(
        r#"{"subscribe":{"requestId":"qf-1","requestType":"EIDO","requestSubType":"new","requestAccepts":"application/emergency.eido+json; version=\"1\"","qualFilter":"define(`x',`1')"}}"#,
    )
    .await?;
    loop {
        match sub.next_event().await? {
            SubscriberEvent::SubscribeResponse(r) if r.request_id == "qf-1" => {
                assert_eq!(r.status_code, 406);
                break;
            }
            SubscriberEvent::Event(ev) => {
                sub.ack_event(&ev.transaction_id, 200, "OK").await?;
            }
            other => panic!("unexpected during qualFilter 406 check: {other:?}"),
        }
    }

    let unsub_req = sub.send_unsubscribe(&new_sub_id).await?;
    loop {
        match sub.next_event().await? {
            SubscriberEvent::UnsubscribeResponse(r) if r.request_id == unsub_req => {
                assert_eq!(r.status_code, 200);
                assert_eq!(r.subscription_id, new_sub_id);
                break;
            }
            SubscriberEvent::Event(ev) => {
                sub.ack_event(&ev.transaction_id, 200, "OK").await?;
            }
            other => panic!("unexpected during unsubscribe: {other:?}"),
        }
    }

    // 7. REST Retrieval Service + Versions API (incidentdata.yaml).
    let versions = rest.versions().await?;
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].major, 1);

    let fetched = rest.get_incident(&incident_id).await?;
    assert_eq!(fetched["$id"], incident_id);

    // Omitted Accept header defaults to v1 (STA-024 3.11).
    let fetched_no_accept = rest.get_incident_with_accept(&incident_id, None).await?;
    assert_eq!(fetched_no_accept["$id"], incident_id);

    // Unsupported major version -> 406 Not Acceptable.
    let err_406 = rest
        .get_incident_with_accept(
            &incident_id,
            Some(r#"application/emergency.eido+json; version="2""#),
        )
        .await;
    assert!(
        matches!(
            err_406,
            Err(seamline_convey::ClientError::HttpStatus { status: 406, .. })
        ),
        "expected 406, got {err_406:?}"
    );

    // Invalid EIDO rejected at /publish with 422 (never crosses the seam).
    let bad_pub = rest
        .publish_eido_bytes(br#"{"$id":"not-a-urn","eidoVersion":"1.0"}"#.to_vec())
        .await;
    assert!(
        matches!(
            bad_pub,
            Err(seamline_convey::ClientError::HttpStatus { status: 422, .. })
        ),
        "expected 422 for invalid EIDO, got {bad_pub:?}"
    );

    // Verify STA-024 audit trail recorded the mTLS peer identity.
    let records = audit.snapshot();
    assert!(
        records
            .iter()
            .any(|r| r.log_event_type == "WebSocketEstablishedLogEvent"
                && r.peer_id == "board.pinecrest911.example"),
        "expected WebSocketEstablishedLogEvent for mTLS peer"
    );
    assert!(
        records.iter().any(|r| r.log_event_type == "EidoLogEvent"
            && r.incident_id.as_deref() == Some(incident_id.as_str())),
        "expected EidoLogEvent"
    );

    let _ = sub.close().await;
    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn security_gates_reject_missing_cert_untrusted_cert_bad_subprotocol_and_oversized_frame()
-> Result<(), Box<dyn std::error::Error>> {
    ensure_crypto_provider();
    let dir = temp_dir("security");
    let pki = generate_dev_pki(
        &dir,
        "idx.harlowcounty911.example",
        "board.pinecrest911.example",
    )?;
    let store = IncidentStore::new(None);
    let cfg = ServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        pki.server_mtls(),
        "idx.harlowcounty911.example",
    );
    let (addr, shutdown) = start_server(cfg, store).await?;
    let ws_url = format!("wss://localhost:{}/IncidentData/subscribe", addr.port());

    // 1. Client with NO client certificate must fail mTLS handshake.
    let ca_bytes = std::fs::read(&pki.ca_cert)?;
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&ca_bytes) {
        roots.add(c?)?;
    }
    let no_cert_tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let mut req = ws_url.as_str().into_client_request()?;
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static("emergency-ent1.1"),
    );
    let no_cert_res =
        connect_async_tls_with_config(req, None, false, Some(Connector::Rustls(no_cert_tls))).await;
    assert!(
        no_cert_res.is_err(),
        "connection without client cert must fail mTLS handshake"
    );

    // 2. Client with self-signed UNTRUSTED cert (wrong CA) must fail mTLS handshake.
    let rogue_dir = dir.join("rogue");
    std::fs::create_dir_all(&rogue_dir)?;
    let rogue_key = KeyPair::generate()?;
    let mut rogue_params = CertificateParams::new(vec!["rogue.example".to_owned()])?;
    rogue_params
        .distinguished_name
        .push(DnType::CommonName, "rogue.example");
    rogue_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    rogue_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let rogue_cert = rogue_params.self_signed(&rogue_key)?;
    let rogue_cert_path = rogue_dir.join("rogue.pem");
    let rogue_key_path = rogue_dir.join("rogue.key");
    std::fs::write(&rogue_cert_path, rogue_cert.pem())?;
    std::fs::write(&rogue_key_path, rogue_key.serialize_pem())?;
    let rogue_mtls = MtlsConfig {
        ca_cert_pem: pki.ca_cert.clone(),
        cert_pem: rogue_cert_path,
        key_pem: rogue_key_path,
    };
    assert!(
        Subscriber::connect(&ws_url, &rogue_mtls).await.is_err(),
        "client cert signed by untrusted CA must fail mTLS handshake"
    );

    // 3. Valid mTLS client WITHOUT Sec-WebSocket-Protocol must be rejected at upgrade (HTTP 400).
    let good_tls = seamline_convey::tls::build_client_tls_config(&pki.client_mtls())?;
    let bare_req = ws_url.as_str().into_client_request()?;
    let no_proto =
        connect_async_tls_with_config(bare_req, None, false, Some(Connector::Rustls(good_tls)))
            .await;
    assert!(
        no_proto.is_err(),
        "WebSocket handshake without emergency-ent1.1/1.0 must fail"
    );

    // 4. Subscription frame > 64 KiB must be rejected pre-parse (closing the socket).
    let mut sub = Subscriber::connect(&ws_url, &pki.client_mtls()).await?;
    let oversized = format!(
        "{{\"subscribe\":{{\"requestId\":\"big\",\"padding\":\"{}\"}}}}",
        "x".repeat(MAX_SUBSCRIBE_BYTES + 1024)
    );
    let _ = sub.send_raw_text(oversized).await;
    let outcome = tokio::time::timeout(Duration::from_secs(2), sub.next_event()).await;
    let rejected = match outcome {
        Ok(Ok(SubscriberEvent::Closed)) | Ok(Err(_)) => true,
        Ok(Ok(SubscriberEvent::UnsupportedResponse(r))) if r.status_code == 413 => true,
        _ => false,
    };
    assert!(rejected, "frame > 64 KiB must be rejected pre-parse");

    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn splits_batched_event_on_413_and_closes_socket_when_last_sub_expires()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("batch413");
    let pki = generate_dev_pki(
        &dir,
        "idx.harlowcounty911.example",
        "board.pinecrest911.example",
    )?;
    let store = IncidentStore::new(None);
    // Pre-populate two active incidents so "new" delivers a 2-EIDO batch.
    let fire = sample_fire_eidos()?;
    let overpass = sample_overpass_eido()?;
    store.publish_bytes(&fire[0])?;
    store.publish_bytes(&overpass)?;

    let cfg = ServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        pki.server_mtls(),
        "idx.harlowcounty911.example",
    );
    let (addr, shutdown) = start_server(cfg, store).await?;
    let ws_url = format!("wss://localhost:{}/IncidentData/subscribe", addr.port());

    let mut sub = Subscriber::connect(&ws_url, &pki.client_mtls()).await?;
    sub.send_subscribe_new(&SubscribeOptions {
        min_rate: None,
        max_rate: None,
        expires: Some(1), // 1-second expiry so we also verify terminate + socket close
    })
    .await?;

    let sub_id = match sub.next_event().await? {
        SubscriberEvent::SubscribeResponse(r) => {
            assert_eq!(r.status_code, 200);
            r.subscription_id.ok_or("missing sub id")?
        }
        other => panic!("expected SubscribeResponse, got {other:?}"),
    };

    // Initial batch carries 2 EIDOs; respond with 413 Payload too large -> server
    // MUST split and re-send one event per EIDO (STA-024 3.3.5.3.1).
    match sub.next_event().await? {
        SubscriberEvent::Event(ev) => {
            assert_eq!(ev.subscription_id, sub_id);
            assert_eq!(ev.eidos.len(), 2);
            sub.ack_event(&ev.transaction_id, 413, "Payload too large")
                .await?;
        }
        other => panic!("expected 2-EIDO batch, got {other:?}"),
    }

    let mut singles_received = 0usize;
    let mut saw_terminate = false;
    let mut saw_closed = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while !(singles_received == 2 && saw_terminate && saw_closed) {
        match tokio::time::timeout_at(deadline, sub.next_event()).await?? {
            SubscriberEvent::Event(ev) => {
                assert_eq!(ev.eidos.len(), 1, "413 retry must send single EIDO");
                sub.ack_event(&ev.transaction_id, 200, "OK").await?;
                singles_received += 1;
            }
            SubscriberEvent::Terminated {
                request_id,
                subscription_id,
            } => {
                assert_eq!(subscription_id, sub_id);
                let _ = sub
                    .ack_terminate(&request_id, &subscription_id, 200, "OK")
                    .await;
                saw_terminate = true;
            }
            SubscriberEvent::Closed => {
                saw_closed = true;
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    let _ = shutdown.send(());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn core_sta024_messages_validate_against_pinned_nena_websocket_schema()
-> Result<(), Box<dyn std::error::Error>> {
    let schema_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vendor-nena/sta024-websocket.yaml");
    if !schema_path.exists() {
        if std::env::var_os("SEAMLINE_SKIP_SCHEMA_TESTS").is_some() {
            return Ok(());
        }
        return Err(format!(
            "missing {}; run scripts/fetch-nena-schema.sh or set SEAMLINE_SKIP_SCHEMA_TESTS=1",
            schema_path.display()
        )
        .into());
    }

    // Confirm EIDO schema also loads cleanly if present (sanity check).
    let _ = Schema::load(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vendor-nena/openapi.yaml"),
    )?;

    let raw = std::fs::read_to_string(&schema_path)?;
    let doc: Value = serde_saphyr::from_str(&raw)?;
    let schemas = doc["components"]["schemas"]
        .as_object()
        .ok_or("missing components.schemas")?;

    let validate_component = |name: &str, instance: &Value| -> Result<(), String> {
        let mut root = schemas
            .get(name)
            .cloned()
            .ok_or_else(|| format!("missing schema component {name}"))?;
        if let Some(obj) = root.as_object_mut() {
            obj.insert(
                "components".to_owned(),
                json!({ "schemas": Value::Object(schemas.clone()) }),
            );
        }
        let validator = jsonschema::draft7::options()
            .should_validate_formats(true)
            .build(&root)
            .map_err(|e| format!("failed to compile {name}: {e}"))?;
        let errors: Vec<String> = validator
            .iter_errors(instance)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!("{name} failed schema validation: {errors:?}"))
        }
    };

    let cases: &[(&str, Value)] = &[
        (
            "subscribeObject",
            serde_json::to_value(SubscriberMessage::Subscribe(SubscribeRequest {
                request_id: "req-1".to_owned(),
                request_type: Some("EIDO".to_owned()),
                request_sub_type: Some(RequestSubType::New),
                request_accepts: Some(DEFAULT_REQUEST_ACCEPTS.to_owned()),
                qual_filter: None,
                qual_filter_eval_period: None,
                min_rate: Some(60),
                max_rate: Some(5),
                subscription_id: None,
                incident_id: None,
                unit_id: None,
                expires: Some(1800),
            }))?,
        ),
        (
            "subscribeResponseObject",
            serde_json::to_value(NotifierMessage::SubscribeResponse(SubscribeResponse {
                request_id: "req-1".to_owned(),
                subscription_id: Some("sub-1".to_owned()),
                qual_filter_eval_period: None,
                min_rate: Some(60),
                max_rate: Some(5),
                expires: Some(1800),
                status_code: 200,
                status_text: "OK".to_owned(),
            }))?,
        ),
        (
            "unsubscribeObject",
            serde_json::to_value(SubscriberMessage::Unsubscribe(UnsubscribeRequest {
                request_id: "req-2".to_owned(),
                subscription_id: "sub-1".to_owned(),
            }))?,
        ),
        (
            "unsubscribeResponseObject",
            serde_json::to_value(NotifierMessage::UnsubscribeResponse(UnsubscribeResponse {
                request_id: "req-2".to_owned(),
                subscription_id: "sub-1".to_owned(),
                status_code: 200,
                status_text: "OK".to_owned(),
            }))?,
        ),
        (
            "eventObject",
            serde_json::to_value(NotifierMessage::Event(EventNotification {
                subscription_id: "sub-1".to_owned(),
                transaction_id: "tx-1@idx.harlowcounty911.example".to_owned(),
                notification: vec![
                    json!({"$id": "urn:emergency:uid:incidentid:1:cad.harlowcounty911.example"}),
                ],
            }))?,
        ),
        (
            "eventResponseObject",
            serde_json::to_value(SubscriberMessage::EventResponse(EventResponse {
                transaction_id: "tx-1@idx.harlowcounty911.example".to_owned(),
                status_code: 200,
                status_text: "OK".to_owned(),
            }))?,
        ),
        (
            "terminateObject",
            serde_json::to_value(NotifierMessage::Terminate(TerminateRequest {
                request_id: "term-1".to_owned(),
                subscription_id: "sub-1".to_owned(),
            }))?,
        ),
        (
            "terminateResponseObject",
            serde_json::to_value(SubscriberMessage::TerminateResponse(TerminateResponse {
                request_id: "term-1".to_owned(),
                subscription_id: "sub-1".to_owned(),
                status_code: 200,
                status_text: "OK".to_owned(),
            }))?,
        ),
        (
            "responseObject",
            serde_json::to_value(NotifierMessage::Response(UnsupportedResponse {
                request_id: Some("bad-1".to_owned()),
                status_code: 501,
                status_text: "Not implemented".to_owned(),
            }))?,
        ),
    ];

    for (schema_name, val) in cases {
        validate_component(schema_name, val)?;
    }

    Ok(())
}
