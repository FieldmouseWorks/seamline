//! End-to-end M3 conformance tests for `seamline-board`:
//! - Two independent mTLS NENA-STA-024 sources with completely different local
//!   codes (Harlow County 911 + Pinecrest Metro 911 ten-codes) converge to one
//!   common plain-English board view while keeping local codes inspectable.
//! - Holding/Pending, Active, and Closed buckets stay cleanly separated and
//!   update live as incidents progress (including recorded snapshot history).
//! - Truncated TicketsCAD narratives carry `[INCOMPLETE NARRATIVE]` over STA-024
//!   and light up `narrative_incomplete == true`.
//! - Strictly view-only: write HTTP methods return `405 Method Not Allowed`.
//! - Stopping one STA-024 source flags ONLY that source's calls as STALE /
//!   DISCONNECTED while preserving its last-known calls on screen; restarting
//!   the source heals it automatically back to LIVE.
//! - Never auto-merges separate CAD incidents across agencies; cross-links only
//!   on exact NENA `incidentTrackingIdentifier` match.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use seamline_board::{BoardConfig, BoardServer, SourceFeedConfig};
use seamline_check::{Status, rules};
use seamline_convey::{
    ConveyServer, IncidentStore, MtlsConfig, RetrievalClient, ServerConfig, generate_dev_pki,
};
use seamline_map::{Mapping, to_eido};
use seamline_sim::scenario;
use seamline_ticketscad::model::{ApiEnvelope, Responder, Ticket, WebhookEnvelope};
use seamline_ticketscad::normalize::{NormalizeConfig, normalize_incident};
use seamline_ticketscad::state::IncidentStore as TicketsCadStore;
use seamline_ticketscad::webhook::parse_webhook_event;
use serde_json::Value;
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const HARLOW_TOML: &str = include_str!("../../../fixtures/mappings/harlow-county-911.toml");
const PINECREST_TOML: &str = include_str!("../../../fixtures/mappings/pinecrest-metro-911.toml");
const TICKETSCAD_TOML: &str = include_str!("../../../fixtures/mappings/ticketscad-demo.toml");

struct TestNotifier {
    addr: SocketAddr,
    stop_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl TestNotifier {
    async fn start(bind: SocketAddr, element_id: &str, mtls: MtlsConfig) -> Self {
        let cfg = ServerConfig::new(bind, mtls, element_id);
        let srv = ConveyServer::bind(cfg, IncidentStore::new(None))
            .await
            .expect("bind test STA-024 notifier");
        let addr = srv.local_addr();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = srv
                .serve(async {
                    let _ = stop_rx.await;
                })
                .await;
        });
        Self {
            addr,
            stop_tx: Some(stop_tx),
            task,
        }
    }

    async fn stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
    }
}

fn temp_pki_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "seamline-m3-{tag}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("create temp pki dir");
    dir
}

async fn wait_for_state<F>(http: &reqwest::Client, url: &str, timeout: Duration, pred: F) -> Value
where
    F: Fn(&Value) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut last = Value::Null;
    while Instant::now() < deadline {
        if let Ok(resp) = http.get(url).send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            if pred(&val) {
                return val;
            }
            last = val;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    panic!("timed out waiting for board state predicate; last state:\n{last:#}");
}

fn build_truncated_ticketscad_eido(mapping: &Mapping, now: OffsetDateTime) -> Value {
    let ts = "2026-12-03 12:45:19";
    let ticket: Ticket = serde_json::from_value::<ApiEnvelope<Ticket>>(serde_json::json!({
        "ok": true,
        "data": {
            "id": 9,
            "in_types_id": 3,
            "street": "902 S Mill St",
            "address_about": "South loading dock",
            "city": "Riverbend",
            "state": "KS",
            "lat": 38.4945,
            "lng": -98.2481,
            "date": ts,
            "problemstart": ts,
            "updated": ts,
            "scope": "902 S Mill St - Smoke odor",
            "description": "Caller reports light smoke near south boiler room.",
            "comments": "",
            "status": 2,
            "severity": 2,
            "_by": 3,
            "org_id": 1,
            "incident_number": "TCAD-26-0099",
            "in_type_name": "Structure Fire"
        }
    }))
    .expect("parse ticket envelope")
    .data
    .expect("ticket data");

    let mut store = TicketsCadStore::new();
    let e41: Responder = serde_json::from_value(serde_json::json!({
        "id": 5, "name": "Engine 41", "callsign": "E41", "handle": "E41",
        "org_id": 1, "type_name": "Engine", "status_name": "On Scene"
    }))
    .expect("responder");
    store.cache_responder(e41);

    let trunc_env: WebhookEnvelope = serde_json::from_value(serde_json::json!({
        "event_type": "incident.note_added",
        "timestamp": "2026-12-03T17:45:25Z",
        "data": {
            "target_id": 21,
            "actor_id": 3,
            "actor_name": "admin",
            "ticket_id": 9,
            "details": {
                "ticket_id": 9,
                "note_preview": "Engine 41 on scene establishing Mill Command; light smoke from south boiler motor housing, building evacuated, checking f"
            }
        }
    }))
    .expect("webhook");
    store.apply_event(&parse_webhook_event(&trunc_env), now);

    let norm = normalize_incident(
        &ticket,
        store.incident(9),
        mapping,
        &NormalizeConfig {
            source_offset: UtcOffset::UTC,
            default_agency: "DEFAULT".to_owned(),
        },
    );
    let eido = serde_json::to_value(to_eido(&norm.incident, mapping).expect("to_eido"))
        .expect("serialize eido");
    for res in rules::check(&eido) {
        assert!(
            !matches!(res.status, Status::Fail | Status::Warn),
            "unexpected check issue: {} {}",
            res.id,
            res.detail
        );
    }
    eido
}

#[tokio::test]
async fn two_sources_converge_to_common_terms_with_holding_active_closed_and_view_only() {
    let pki_dir = temp_pki_dir("converge");
    let pki = generate_dev_pki(&pki_dir, "idx.seamline.example", "board.seamline.example")
        .expect("dev pki");
    let srv_mtls = MtlsConfig {
        ca_cert_pem: pki.ca_cert.clone(),
        cert_pem: pki.server_cert.clone(),
        key_pem: pki.server_key.clone(),
    };
    let cli_mtls = MtlsConfig {
        ca_cert_pem: pki.ca_cert.clone(),
        cert_pem: pki.client_cert.clone(),
        key_pem: pki.client_key.clone(),
    };

    let harlow = TestNotifier::start(
        "127.0.0.1:0".parse().expect("addr"),
        "cad.harlowcounty911.example",
        srv_mtls.clone(),
    )
    .await;
    let pinecrest = TestNotifier::start(
        "127.0.0.1:0".parse().expect("addr"),
        "cad.pinecrest911.example",
        srv_mtls,
    )
    .await;

    let mut f_harlow = SourceFeedConfig::new(
        "harlow",
        "Harlow County 911",
        format!(
            "wss://localhost:{}/IncidentData/subscribe",
            harlow.addr.port()
        ),
        cli_mtls.clone(),
    );
    f_harlow.min_rate_secs = 2;
    f_harlow.stale_after_secs = 30;

    let mut f_pine = SourceFeedConfig::new(
        "pinecrest",
        "Pinecrest Metro 911",
        format!(
            "wss://localhost:{}/IncidentData/subscribe",
            pinecrest.addr.port()
        ),
        cli_mtls.clone(),
    );
    f_pine.min_rate_secs = 2;
    f_pine.stale_after_secs = 30;

    let board = BoardServer::start(BoardConfig::new(
        "127.0.0.1:0".parse().expect("addr"),
        vec![f_harlow, f_pine],
    ))
    .await
    .expect("start board");
    let base = format!("http://{}", board.addr());
    let state_url = format!("{base}/api/state");
    let http = reqwest::Client::new();

    // Wait for both mTLS STA-024 feeds to connect and go LIVE.
    wait_for_state(&http, &state_url, Duration::from_secs(6), |s| {
        s["feeds"]
            .as_array()
            .is_some_and(|feeds| feeds.len() == 2 && feeds.iter().all(|f| f["status"] == "live"))
    })
    .await;

    let harlow_map = Mapping::from_toml(HARLOW_TOML).expect("harlow map");
    let pine_map = Mapping::from_toml(PINECREST_TOML).expect("pinecrest map");
    let tcad_map = Mapping::from_toml(TICKETSCAD_TOML).expect("tcad map");

    let harlow_pub = RetrievalClient::new(
        format!("https://localhost:{}", harlow.addr.port()),
        &cli_mtls,
    )
    .expect("harlow client");
    let pine_pub = RetrievalClient::new(
        format!("https://localhost:{}", pinecrest.addr.port()),
        &cli_mtls,
    )
    .expect("pine client");

    let now = OffsetDateTime::now_utc();
    let harlow_fire = scenario::structure_fire(1, now - time::Duration::minutes(5));
    let (pine_holding, pine_fire) =
        scenario::pinecrest_incidents(1, now - time::Duration::minutes(3));

    // Verify all Pinecrest snapshots pass seamline-check rules cleanly.
    for snap in std::iter::once(&pine_holding).chain(pine_fire.iter()) {
        let eido = serde_json::to_value(to_eido(snap, &pine_map).expect("pine to_eido"))
            .expect("serialize");
        for res in rules::check(&eido) {
            assert!(
                !matches!(res.status, Status::Fail | Status::Warn),
                "pinecrest snapshot failed {}: {}",
                res.id,
                res.detail
            );
        }
    }

    // Publish:
    // - Harlow Holding fire (stage 0 = PND)
    // - Harlow TicketsCAD truncated narrative incident
    // - Pinecrest Holding crash (10-50I / HOLD)
    // - Pinecrest Active fire (SIG-F / ARR / 10-97)
    harlow_pub
        .publish_eido_bytes(
            serde_json::to_vec(&to_eido(&harlow_fire[0], &harlow_map).expect("eido")).expect("vec"),
        )
        .await
        .expect("pub harlow holding");
    let tcad_eido = build_truncated_ticketscad_eido(&tcad_map, now);
    harlow_pub
        .publish_eido_bytes(serde_json::to_vec(&tcad_eido).expect("vec"))
        .await
        .expect("pub tcad");
    pine_pub
        .publish_eido_bytes(
            serde_json::to_vec(&to_eido(&pine_holding, &pine_map).expect("eido")).expect("vec"),
        )
        .await
        .expect("pub pine holding");
    pine_pub
        .publish_eido_bytes(
            serde_json::to_vec(&to_eido(&pine_fire[2], &pine_map).expect("eido")).expect("vec"),
        )
        .await
        .expect("pub pine fire");

    let snap = wait_for_state(&http, &state_url, Duration::from_secs(6), |s| {
        s["incidents"].as_array().is_some_and(|a| a.len() == 4)
    })
    .await;

    let incs = snap["incidents"].as_array().expect("incidents array");
    let by_num = |num: &str| -> &Value {
        incs.iter()
            .find(|i| i["incident_number"] == num)
            .unwrap_or_else(|| panic!("missing incident {num} in {incs:#?}"))
    };

    // Holding vs Active separation & common plain-English convergence:
    let h_hold = by_num(&harlow_fire[0].incident_number);
    assert_eq!(h_hold["bucket"], "holding");
    assert_eq!(h_hold["type_common_label"], "Structure Fire");
    assert_eq!(h_hold["type_local_code"], "STRF");
    assert_eq!(h_hold["beat"], "FD-NORTH");
    assert_eq!(h_hold["location"]["city"], "Riverbend");

    let p_fire = by_num(&pine_fire[2].incident_number);
    assert_eq!(p_fire["bucket"], "active");
    assert_eq!(p_fire["type_common_label"], "Structure Fire"); // same common label as Harlow!
    assert_eq!(p_fire["type_local_code"], "SIG-F"); // distinct Pinecrest local code preserved!
    assert_eq!(p_fire["beat"], "BN-2");
    assert_eq!(p_fire["location"]["city"], "Pinecrest");
    assert_eq!(p_fire["status_label"], "On Scene");

    let p_hold = by_num(&pine_holding.incident_number);
    assert_eq!(p_hold["bucket"], "holding");
    assert_eq!(p_hold["type_common_label"], "Motor Vehicle Crash (Injury)");
    assert_eq!(p_hold["type_local_code"], "10-50I");
    assert_eq!(p_hold["beat"], "P-WEST");
    assert_eq!(p_hold["location"]["city"], "Pinecrest");

    // Incomplete narrative badge (G-30 / G-43):
    let tcad = by_num("TCAD-26-0099");
    assert_eq!(tcad["narrative_incomplete"], true);
    assert!(
        tcad["narrative_warnings"]
            .as_array()
            .is_some_and(|w| !w.is_empty())
    );

    // Promote Harlow Holding fire -> On Scene -> Closed and verify bucket transitions + timeline history.
    harlow_pub
        .publish_eido_bytes(
            serde_json::to_vec(&to_eido(&harlow_fire[3], &harlow_map).expect("eido")).expect("vec"),
        )
        .await
        .expect("pub harlow ons");
    wait_for_state(&http, &state_url, Duration::from_secs(6), |s| {
        s["incidents"].as_array().is_some_and(|arr| {
            arr.iter().any(|i| {
                i["incident_number"] == harlow_fire[0].incident_number
                    && i["bucket"] == "active"
                    && i["history"].as_array().is_some_and(|h| h.len() >= 2)
            })
        })
    })
    .await;

    harlow_pub
        .publish_eido_bytes(
            serde_json::to_vec(&to_eido(&harlow_fire[5], &harlow_map).expect("eido")).expect("vec"),
        )
        .await
        .expect("pub harlow closed");
    wait_for_state(&http, &state_url, Duration::from_secs(6), |s| {
        s["incidents"].as_array().is_some_and(|arr| {
            arr.iter().any(|i| {
                i["incident_number"] == harlow_fire[0].incident_number
                    && i["bucket"] == "closed"
                    && i["history"].as_array().is_some_and(|h| h.len() >= 3)
            })
        })
    })
    .await;

    // Verify HTML UI security headers & view-only marker, raw EIDO endpoint, and 405 on writes!
    let html_resp = http.get(&base).send().await.expect("GET /");
    assert_eq!(html_resp.status(), StatusCode::OK);
    assert!(html_resp.headers().contains_key("content-security-policy"));
    assert_eq!(
        html_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let html = html_resp.text().await.expect("html text");
    assert!(html.contains("VIEW-ONLY"));
    assert!(html.contains("Holding / Pending"));

    let raw_url = format!(
        "{base}/api/incidents/pinecrest/{}/raw",
        p_fire["tracking_id"].as_str().expect("tracking id")
    );
    let raw_resp = http.get(&raw_url).send().await.expect("GET raw");
    assert_eq!(raw_resp.status(), StatusCode::OK);
    let raw_json: Value = raw_resp.json().await.expect("raw json");
    assert_eq!(raw_json["eidoVersion"], "1.0");

    // Strictly view-only (ROADMAP Rule 10): write HTTP verbs MUST be rejected with 405.
    for resp in [
        http.post(&state_url).send().await.expect("POST state"),
        http.delete(&state_url).send().await.expect("DELETE state"),
        http.post(&base).send().await.expect("POST /"),
        http.put(&raw_url).send().await.expect("PUT raw"),
    ] {
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    // Verify SSE /api/events delivers an initial `event: snapshot` frame.
    let mut sse_resp = http
        .get(format!("{base}/api/events"))
        .send()
        .await
        .expect("GET /api/events");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let chunk = tokio::time::timeout(Duration::from_secs(3), sse_resp.chunk())
        .await
        .expect("sse timeout")
        .expect("sse read")
        .expect("sse chunk");
    let sse_text = String::from_utf8_lossy(&chunk);
    assert!(
        sse_text.contains("event: snapshot") && sse_text.contains("Pinecrest Metro 911"),
        "unexpected SSE payload: {sse_text}"
    );

    board.shutdown().await;
    harlow.stop().await;
    pinecrest.stop().await;
    let _ = std::fs::remove_dir_all(&pki_dir);
}

#[tokio::test]
async fn stopping_one_source_marks_only_its_calls_stale_and_restarting_heals_live() {
    let pki_dir = temp_pki_dir("stale");
    let pki = generate_dev_pki(&pki_dir, "idx.seamline.example", "board.seamline.example")
        .expect("dev pki");
    let srv_mtls = MtlsConfig {
        ca_cert_pem: pki.ca_cert.clone(),
        cert_pem: pki.server_cert.clone(),
        key_pem: pki.server_key.clone(),
    };
    let cli_mtls = MtlsConfig {
        ca_cert_pem: pki.ca_cert.clone(),
        cert_pem: pki.client_cert.clone(),
        key_pem: pki.client_key.clone(),
    };

    let harlow = TestNotifier::start(
        "127.0.0.1:0".parse().expect("addr"),
        "cad.harlowcounty911.example",
        srv_mtls.clone(),
    )
    .await;
    let pinecrest = TestNotifier::start(
        "127.0.0.1:0".parse().expect("addr"),
        "cad.pinecrest911.example",
        srv_mtls.clone(),
    )
    .await;
    let pine_addr = pinecrest.addr;

    let mut f_harlow = SourceFeedConfig::new(
        "harlow",
        "Harlow County 911",
        format!(
            "wss://localhost:{}/IncidentData/subscribe",
            harlow.addr.port()
        ),
        cli_mtls.clone(),
    );
    f_harlow.min_rate_secs = 1;
    f_harlow.stale_after_secs = 3;
    f_harlow.reconnect_base_ms = 200;

    let mut f_pine = SourceFeedConfig::new(
        "pinecrest",
        "Pinecrest Metro 911",
        format!(
            "wss://localhost:{}/IncidentData/subscribe",
            pine_addr.port()
        ),
        cli_mtls.clone(),
    );
    f_pine.min_rate_secs = 1;
    f_pine.stale_after_secs = 3;
    f_pine.reconnect_base_ms = 200;

    let mut cfg = BoardConfig::new("127.0.0.1:0".parse().expect("addr"), vec![f_harlow, f_pine]);
    cfg.stale_after_secs = 3;
    let board = BoardServer::start(cfg).await.expect("start board");
    let state_url = format!("http://{}/api/state", board.addr());
    let http = reqwest::Client::new();

    // Publish one call on each source.
    let harlow_map = Mapping::from_toml(HARLOW_TOML).expect("harlow map");
    let pine_map = Mapping::from_toml(PINECREST_TOML).expect("pine map");
    let harlow_pub = RetrievalClient::new(
        format!("https://localhost:{}", harlow.addr.port()),
        &cli_mtls,
    )
    .expect("harlow pub");
    let pine_pub =
        RetrievalClient::new(format!("https://localhost:{}", pine_addr.port()), &cli_mtls)
            .expect("pine pub");

    let now = OffsetDateTime::now_utc();
    let harlow_fire = scenario::structure_fire(1, now - time::Duration::minutes(4));
    let (pine_holding, _) = scenario::pinecrest_incidents(1, now - time::Duration::minutes(2));

    harlow_pub
        .publish_eido_bytes(
            serde_json::to_vec(&to_eido(&harlow_fire[2], &harlow_map).expect("eido")).expect("vec"),
        )
        .await
        .expect("pub harlow");
    pine_pub
        .publish_eido_bytes(
            serde_json::to_vec(&to_eido(&pine_holding, &pine_map).expect("eido")).expect("vec"),
        )
        .await
        .expect("pub pine");

    // Wait for both feeds LIVE, both calls present, AND at least one STA-024 minRate heartbeat pulse.
    wait_for_state(&http, &state_url, Duration::from_secs(6), |s| {
        s["incidents"].as_array().is_some_and(|a| a.len() == 2)
            && s["feeds"].as_array().is_some_and(|feeds| {
                feeds
                    .iter()
                    .all(|f| f["status"] == "live" && f["pulse_count"].as_u64().unwrap_or(0) >= 1)
            })
    })
    .await;

    // Stop ONLY Pinecrest!
    pinecrest.stop().await;

    // Pinecrest must flip to disconnected/stale WHILE keeping its call visible, and Harlow stays LIVE.
    let stale_snap = wait_for_state(&http, &state_url, Duration::from_secs(6), |s| {
        let pine_feed = s["feeds"]
            .as_array()
            .and_then(|fs| fs.iter().find(|f| f["id"] == "pinecrest"));
        let harlow_feed = s["feeds"]
            .as_array()
            .and_then(|fs| fs.iter().find(|f| f["id"] == "harlow"));
        pine_feed.is_some_and(|f| f["status"] == "disconnected" && f["is_stale"] == true)
            && harlow_feed.is_some_and(|f| f["status"] == "live" && f["is_stale"] == false)
    })
    .await;

    let incs = stale_snap["incidents"].as_array().expect("incidents");
    assert_eq!(incs.len(), 2, "stale source calls must NOT be erased");
    let pine_inc = incs
        .iter()
        .find(|i| i["source_id"] == "pinecrest")
        .expect("pinecrest incident still displayed");
    let harlow_inc = incs
        .iter()
        .find(|i| i["source_id"] == "harlow")
        .expect("harlow incident still displayed");
    assert_eq!(pine_inc["feed_stale"], true);
    assert_eq!(pine_inc["feed_status"], "disconnected");
    assert_eq!(harlow_inc["feed_stale"], false);
    assert_eq!(harlow_inc["feed_status"], "live");

    // Restart Pinecrest on the same address -> board must auto-reconnect and heal back to LIVE!
    let pinecrest_restarted =
        TestNotifier::start(pine_addr, "cad.pinecrest911.example", srv_mtls).await;

    wait_for_state(&http, &state_url, Duration::from_secs(8), |s| {
        s["feeds"].as_array().is_some_and(|fs| {
            fs.iter()
                .all(|f| f["status"] == "live" && f["is_stale"] == false)
        })
    })
    .await;

    board.shutdown().await;
    harlow.stop().await;
    pinecrest_restarted.stop().await;
    let _ = std::fs::remove_dir_all(&pki_dir);
}

#[tokio::test]
async fn never_auto_merges_across_cads_and_cross_links_exact_tracking_id() {
    let pki_dir = temp_pki_dir("nomerge");
    let pki = generate_dev_pki(&pki_dir, "idx.seamline.example", "board.seamline.example")
        .expect("dev pki");
    let cli_mtls = MtlsConfig {
        ca_cert_pem: pki.ca_cert.clone(),
        cert_pem: pki.client_cert.clone(),
        key_pem: pki.client_key.clone(),
    };

    let sources = vec![
        SourceFeedConfig::new(
            "harlow",
            "Harlow County 911",
            "wss://localhost:1/IncidentData/subscribe",
            cli_mtls.clone(),
        ),
        SourceFeedConfig::new(
            "pinecrest",
            "Pinecrest Metro 911",
            "wss://localhost:2/IncidentData/subscribe",
            cli_mtls,
        ),
    ];
    let state = seamline_board::BoardState::new(&sources, 30);

    let harlow_map = Mapping::from_toml(HARLOW_TOML).expect("harlow map");
    let now = OffsetDateTime::now_utc();
    let shared_eido = serde_json::to_value(
        to_eido(&scenario::structure_fire(1, now)[2], &harlow_map).expect("eido"),
    )
    .expect("json");

    // Ingest the exact same NENA tracking ID from two feeds: keep 2 rows, cross-link both!
    state
        .ingest_eido("harlow", shared_eido.clone())
        .await
        .expect("ingest harlow");
    state
        .ingest_eido("pinecrest", shared_eido)
        .await
        .expect("ingest pinecrest");

    let snap = state.snapshot().await;
    assert_eq!(snap.incidents.len(), 2);
    let h = snap
        .incidents
        .iter()
        .find(|i| i.source_id == "harlow")
        .expect("harlow row");
    let p = snap
        .incidents
        .iter()
        .find(|i| i.source_id == "pinecrest")
        .expect("pinecrest row");
    assert_eq!(h.shared_with_sources, vec!["Pinecrest Metro 911"]);
    assert_eq!(p.shared_with_sources, vec!["Harlow County 911"]);

    let _ = std::fs::remove_dir_all(&pki_dir);
}
