//! Offline integration tests replaying wire payloads captured verbatim from
//! unmodified TicketsCAD v4 (External API v1 + signed webhooks) through
//! `seamline-ticketscad` -> `seamline-map` -> `seamline-check`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use axum::extract::Path as AxumPath;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use seamline_check::{Status, rules};
use seamline_map::{Mapping, to_eido};
use seamline_ticketscad::client::TicketsCadClient;
use seamline_ticketscad::model::{ApiEnvelope, Responder, Ticket, WebhookEnvelope};
use seamline_ticketscad::normalize::{NormalizeConfig, normalize_incident};
use seamline_ticketscad::server::{EmittedSnapshot, ListenerConfig, router as webhook_router};
use seamline_ticketscad::state::IncidentStore;
use seamline_ticketscad::webhook::{parse_webhook_event, sign_v2, verify_signature_v2};
use serde_json::json;
use time::OffsetDateTime;
use time::macros::offset;
use tokio::sync::Notify;

const MAPPING_TOML: &str = include_str!("../../../fixtures/mappings/ticketscad-demo.toml");

// Wire shapes captured from unmodified TicketsCAD v4 (synthetic Harlow County incident).
const GET_INCIDENT_OPEN_JSON: &str = r#"{
  "ok": true,
  "api_version": "v1",
  "request_id": "7df33a0954355e90",
  "data": {
    "id": 2,
    "in_types_id": 3,
    "org": 0,
    "portal_user": null,
    "contact": "Pat Mercer",
    "street": "418 N Granary St",
    "address_about": "",
    "city": "Riverbend",
    "state": "KS",
    "phone": "555-0142",
    "to_address": "",
    "facility": 0,
    "rec_facility": 0,
    "lat": 38.5012,
    "lng": -98.2507,
    "date": "2026-12-03 12:45:19",
    "problemstart": "2026-12-03 12:45:19",
    "problemend": null,
    "scope": "418 N Granary St - Reported smoke from grain elevator",
    "affected": "",
    "description": "Caller reports heavy grey smoke from upper chute of grain elevator.",
    "comments": "",
    "nine_one_one": "",
    "signal": null,
    "status": 2,
    "owner": 0,
    "severity": 2,
    "updated": "2026-12-03 12:45:19",
    "booked_date": null,
    "_by": 3,
    "deleted_at": null,
    "deleted_by": null,
    "org_id": 1,
    "disposition_id": null,
    "primary_responder_id": null,
    "primary_set_at": null,
    "primary_set_by": null,
    "incident_number": "26-0003",
    "in_type_name": "Structure Fire",
    "primary_responder_name": null
  }
}"#;

const GET_INCIDENT_CLOSED_JSON: &str = r#"{
  "ok": true,
  "api_version": "v1",
  "request_id": "ff76269dea70bc2a",
  "data": {
    "id": 2,
    "in_types_id": 3,
    "contact": "Pat Mercer",
    "street": "418 N Granary St",
    "address_about": "",
    "city": "Riverbend",
    "state": "KS",
    "phone": "555-0142",
    "lat": 38.5012,
    "lng": -98.2507,
    "date": "2026-12-03 12:45:19",
    "problemstart": "2026-12-03 12:45:19",
    "problemend": "2026-12-03 12:45:20",
    "scope": "418 N Granary St - Reported smoke from grain elevator",
    "description": "Caller reports heavy grey smoke from upper chute of grain elevator.",
    "comments": "",
    "status": 1,
    "severity": 2,
    "updated": "2026-12-03 12:45:20",
    "booked_date": null,
    "_by": 3,
    "org_id": 1,
    "disposition_id": 1,
    "incident_number": "26-0003",
    "in_type_name": "Structure Fire",
    "primary_responder_name": null
  }
}"#;

const GET_RESPONDER_E41_JSON: &str = r#"{
  "ok": true,
  "api_version": "v1",
  "request_id": "40aa2ba48b0955a0",
  "data": {
    "id": 5,
    "name": "Engine 41",
    "description": "Riverbend Engine 41",
    "un_status_id": 4,
    "callsign": "E41",
    "handle": "E41",
    "type": 6,
    "org_id": 1,
    "type_name": "Engine",
    "status_name": "Dispatched",
    "status_group": "inserv"
  }
}"#;

const GET_RESPONDER_M12_JSON: &str = r#"{
  "ok": true,
  "api_version": "v1",
  "data": {
    "id": 6,
    "name": "Medic 12",
    "description": "Harlow Medic 12",
    "un_status_id": 4,
    "callsign": "M12",
    "handle": "M12",
    "type": 7,
    "org_id": 1,
    "type_name": "Ambulance",
    "status_name": "Dispatched",
    "status_group": "inserv"
  }
}"#;

fn assert_all_rules_pass(eido_json: &serde_json::Value, label: &str) {
    let failures: Vec<String> = rules::check(eido_json)
        .into_iter()
        .filter(|r| matches!(r.status, Status::Fail | Status::Warn))
        .map(|r| format!("{} ({:?}): {}", r.id, r.status, r.detail))
        .collect();
    assert!(
        failures.is_empty(),
        "stage {label} failed EIDO rules: {failures:?}"
    );
}

#[test]
fn replays_captured_ticketscad_v4_lifecycle_into_valid_eidos()
-> Result<(), Box<dyn std::error::Error>> {
    let mapping = Mapping::from_toml(MAPPING_TOML)?;
    let config = NormalizeConfig {
        source_offset: offset!(-05:00),
        default_agency: "DEFAULT".to_owned(),
    };

    let open_ticket: Ticket = serde_json::from_str::<ApiEnvelope<Ticket>>(GET_INCIDENT_OPEN_JSON)?
        .data
        .ok_or("missing open ticket")?;
    let closed_ticket: Ticket =
        serde_json::from_str::<ApiEnvelope<Ticket>>(GET_INCIDENT_CLOSED_JSON)?
            .data
            .ok_or("missing closed ticket")?;
    let e41: Responder = serde_json::from_str::<ApiEnvelope<Responder>>(GET_RESPONDER_E41_JSON)?
        .data
        .ok_or("missing E41")?;
    let m12: Responder = serde_json::from_str::<ApiEnvelope<Responder>>(GET_RESPONDER_M12_JSON)?
        .data
        .ok_or("missing M12")?;

    let webhooks: &[(&str, &str, bool)] = &[
        (
            "created",
            r#"{"event_type":"incident.created","timestamp":"2026-12-03T17:45:19Z","data":{"category":"incident","activity":"create","target_type":"ticket","target_id":2,"summary":"Created incident #2","details":{"in_types_id":3,"severity":2,"status":2,"incident_number":"26-0003"},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:19Z","ticket_id":2}}"#,
            false,
        ),
        (
            "assign-e41",
            r#"{"event_type":"assign.created","timestamp":"2026-12-03T17:45:20Z","data":{"category":"incident","activity":"assign","target_type":"assigns","target_id":1,"summary":"External API assigned responder #5 to incident #2","details":{"token_id":1,"ticket_id":2,"responder_id":5,"role":"","via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:20Z","ticket_id":2}}"#,
            false,
        ),
        (
            "assign-m12",
            r#"{"event_type":"assign.created","timestamp":"2026-12-03T17:45:20Z","data":{"category":"incident","activity":"assign","target_type":"assigns","target_id":2,"summary":"External API assigned responder #6 to incident #2","details":{"token_id":1,"ticket_id":2,"responder_id":6,"role":"","via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:20Z","ticket_id":2}}"#,
            false,
        ),
        (
            "e41-responding",
            r#"{"event_type":"responder.status_changed","timestamp":"2026-12-03T17:45:20Z","data":{"category":"incident","activity":"update","target_type":"responder","target_id":1,"summary":"External API updated assign #1 status","details":{"token_id":1,"assign_id":1,"new_status":"responding","via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:20Z"}}"#,
            false,
        ),
        (
            "e41-on-scene",
            r#"{"event_type":"responder.status_changed","timestamp":"2026-12-03T17:45:20Z","data":{"category":"incident","activity":"update","target_type":"responder","target_id":1,"summary":"External API updated assign #1 status","details":{"token_id":1,"assign_id":1,"new_status":"on_scene","via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:20Z"}}"#,
            false,
        ),
        (
            "note-added",
            r#"{"event_type":"incident.note_added","timestamp":"2026-12-03T17:45:20Z","data":{"category":"incident","activity":"note_add","target_type":"action","target_id":8,"summary":"External API added note to incident #2","details":{"token_id":1,"ticket_id":2,"note_preview":"Engine 41 on scene establishing Granary Command; overheated belt on north conveyor, power isolated.","via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:20Z","ticket_id":2}}"#,
            false,
        ),
        (
            "e41-clear",
            r#"{"event_type":"responder.status_changed","timestamp":"2026-12-03T17:45:20Z","data":{"category":"incident","activity":"update","target_type":"responder","target_id":1,"summary":"External API updated assign #1 status","details":{"token_id":1,"assign_id":1,"new_status":"clear","via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:20Z"}}"#,
            false,
        ),
        (
            "unassign-m12",
            r#"{"event_type":"assign.removed","timestamp":"2026-12-03T17:45:20Z","data":{"category":"incident","activity":"unassign","target_type":"assigns","target_id":2,"summary":"External API unassigned assign #2","details":{"token_id":1,"assign_id":2,"ticket_id":2,"responder_id":6,"via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:20Z","ticket_id":2}}"#,
            false,
        ),
        (
            "closed",
            r#"{"event_type":"incident.status_changed","timestamp":"2026-12-03T17:45:20Z","data":{"category":"incident","activity":"status_change","target_type":"ticket","target_id":2,"summary":"Status transition on incident 26-0003: Open -> Closed","details":{"ticket_id":2,"incident_number":"26-0003","old_status":2,"new_status":1,"disposition":{"id":1,"code":"resolved","label":"Resolved / Handled"}},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:20Z","ticket_id":2}}"#,
            true,
        ),
    ];

    let mut store = IncidentStore::new();
    let mut last_eido = None;

    for &(label, raw_json, is_closed) in webhooks {
        let env: WebhookEnvelope = serde_json::from_str(raw_json)?;
        let parsed = parse_webhook_event(&env);
        let outcome = store.apply_event(&parsed, OffsetDateTime::now_utc());
        assert_eq!(outcome.affected_tickets, vec![2], "stage {label}");
        assert!(
            outcome.warnings.is_empty(),
            "stage {label}: {:?}",
            outcome.warnings
        );

        if let Some(rid) = outcome.needs_responder {
            match rid {
                5 => store.cache_responder(e41.clone()),
                6 => store.cache_responder(m12.clone()),
                other => panic!("unexpected responder_id {other}"),
            }
        }

        let ticket = if is_closed {
            &closed_ticket
        } else {
            &open_ticket
        };
        let norm = normalize_incident(ticket, store.incident(2), &mapping, &config);
        assert!(
            norm.warnings.is_empty(),
            "stage {label}: {:?}",
            norm.warnings
        );

        let eido = to_eido(&norm.incident, &mapping)?;
        let json = serde_json::to_value(&eido)?;
        assert_all_rules_pass(&json, label);
        last_eido = Some(json);
    }

    let closed = last_eido.ok_or("no closed eido")?;
    assert_eq!(closed["incidentComponent"]["internalIncidentId"], "26-0003");
    assert_eq!(
        closed["incidentComponent"]["incidentTypeCommonRegistryText"],
        "FSTRU"
    );
    assert_eq!(
        closed["incidentComponent"]["incidentStatusCommonRegistryText"][0],
        "Closed"
    );
    assert_eq!(
        closed["incidentComponent"]["dispositionComponent"][0]["dispositionCommonRegistryCode"],
        "01"
    );
    // Initial description note + 1 webhook action note.
    assert_eq!(closed["notesComponent"].as_array().map(Vec::len), Some(2));
    // M12 was unassigned via assign.removed; E41 stayed as Cleared.
    assert_eq!(
        closed["emergencyResourceComponent"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        closed["emergencyResourceComponent"][0]["emergencyResourceName"],
        "E41"
    );
    assert_eq!(
        closed["emergencyResourceComponent"][0]["secondaryUnitStatusRegistryText"][1],
        "Cleared"
    );
    // Numeric `_by: 3` resolved to `admin` learned from webhooks (no duplicate `user-3` agent),
    // and all timestamps share the configured `-05:00` offset uniformly.
    let agent_ids: Vec<&str> = closed["agentComponent"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a["$id"].as_str())
        .collect();
    assert_eq!(
        agent_ids,
        vec![
            "admin@harlowcounty911.example",
            "e41@harlowcounty911.example"
        ]
    );
    assert!(
        closed["emergencyResourceComponent"][0]["lastUpdateTimeStamp"]
            .as_str()
            .is_some_and(|ts| ts.ends_with("-05:00"))
    );

    // Live signature check with exact TicketsCAD v4 captured vector.
    verify_signature_v2(
        br#"{"event_type":"incident.status_changed","timestamp":"2026-12-03T17:44:48Z","data":{"category":"incident","activity":"status_change","target_type":"ticket","target_id":1,"summary":"Status transition on incident 26-0002: Open \u2192 Closed","details":{"ticket_id":1,"incident_number":"26-0002","old_status":2,"new_status":1,"old_status_label":"Open","new_status_label":"Closed","transition":"closed","source":"external_api","actor_type":"api_token","actor_id":3,"actor_name":"admin","problemend":"2026-12-03 12:44:48","disposition":{"id":1,"code":"resolved","label":"Resolved \/ Handled"},"cleared_assigns":0,"reset_responders":0,"token_id":1,"via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:44:48Z","ticket_id":1}}"#,
        "sha256=efe4eee6e5f3a34402387ec252848d46c3a835ec0ed455ddcbfe55929e037739",
        "1796319888",
        "seamline-m1-test-secret-0123456789abcdef",
        300,
        1_796_319_900,
    )?;

    Ok(())
}

#[test]
fn detects_truncated_preview_and_ui_missing_note_warnings() -> Result<(), Box<dyn std::error::Error>>
{
    let mapping = Mapping::from_toml(MAPPING_TOML)?;
    let config = NormalizeConfig {
        source_offset: offset!(-05:00),
        default_agency: "DEFAULT".to_owned(),
    };
    let ticket: Ticket = serde_json::from_str::<ApiEnvelope<Ticket>>(GET_INCIDENT_OPEN_JSON)?
        .data
        .ok_or("missing ticket")?;

    let mut store = IncidentStore::new();
    // 120-byte truncated note_preview from External API v1
    let trunc_env: WebhookEnvelope = serde_json::from_str(
        r#"{"event_type":"incident.note_added","timestamp":"2026-12-03T17:44:48Z","data":{"category":"incident","activity":"note_add","target_type":"action","target_id":2,"details":{"ticket_id":2,"note_preview":"Engine 41 on scene establishing Granary Command; light grey smoke from north conveyor motor housing, workers accounted f"},"actor_name":"admin","event_time":"2026-12-03T17:44:48Z","ticket_id":2}}"#,
    )?;
    store.apply_event(&parse_webhook_event(&trunc_env), OffsetDateTime::now_utc());

    // Web UI note event with no text at all
    let ui_env: WebhookEnvelope = serde_json::from_str(
        r#"{"event_type":"incident.note_added","timestamp":"2026-12-03T17:44:49Z","data":{"category":"incident","activity":"note_add","target_type":"action","target_id":3,"details":{"ticket_id":2},"actor_name":"admin","event_time":"2026-12-03T17:44:49Z","ticket_id":2}}"#,
    )?;
    store.apply_event(&parse_webhook_event(&ui_env), OffsetDateTime::now_utc());

    let norm = normalize_incident(&ticket, store.incident(2), &mapping, &config);
    assert_eq!(norm.warnings.len(), 2, "{:?}", norm.warnings);
    assert!(norm.warnings[0].contains("120 bytes"));
    assert!(norm.warnings[1].contains("Web UI note event"));

    let eido = serde_json::to_value(to_eido(&norm.incident, &mapping)?)?;
    assert_all_rules_pass(&eido, "truncated-and-ui-note");
    let notes = eido["notesComponent"]
        .as_array()
        .ok_or("missing notesComponent")?;
    assert!(
        notes.iter().any(|n| n["notesActionComments"]
            .as_str()
            .is_some_and(|s| s.contains("[INCOMPLETE NARRATIVE]") && s.contains("120-byte"))),
        "expected schema-valid [INCOMPLETE NARRATIVE] advisory note in EIDO: {notes:?}"
    );
    Ok(())
}

#[tokio::test]
async fn overlapping_failed_delivery_preserves_concurrent_state_and_multi_ticket_is_atomic()
-> Result<(), Box<dyn std::error::Error>> {
    struct MockCad {
        ticket1_entered: Notify,
        release_ticket1: Notify,
        fail_ticket1: AtomicBool,
        fail_ticket3: AtomicBool,
    }

    let mock = Arc::new(MockCad {
        ticket1_entered: Notify::new(),
        release_ticket1: Notify::new(),
        fail_ticket1: AtomicBool::new(true),
        fail_ticket3: AtomicBool::new(false),
    });

    let ticket_json = |id: i64, num: &str| {
        json!({
            "ok": true,
            "api_version": "v1",
            "data": {
                "id": id,
                "in_types_id": 3,
                "street": "418 N Granary St",
                "city": "Riverbend",
                "state": "KS",
                "lat": 38.5012,
                "lng": -98.2507,
                "date": "2026-12-03 12:45:19",
                "problemstart": "2026-12-03 12:45:19",
                "updated": "2026-12-03 12:45:19",
                "description": "Synthetic concurrent test incident.",
                "comments": "",
                "status": 2,
                "severity": 2,
                "_by": 3,
                "org_id": 1,
                "incident_number": num,
                "in_type_name": "Structure Fire"
            }
        })
    };

    let mock_for_inc = Arc::clone(&mock);
    let cad_app = Router::new()
        .route(
            "/api/external/v1/incidents/{id}",
            get(move |AxumPath(id): AxumPath<i64>| {
                let mock = Arc::clone(&mock_for_inc);
                async move {
                    if id == 1 && mock.fail_ticket1.load(Ordering::SeqCst) {
                        mock.ticket1_entered.notify_one();
                        mock.release_ticket1.notified().await;
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({ "ok": false, "error": "transient_failure" })),
                        );
                    }
                    if id == 3 && mock.fail_ticket3.load(Ordering::SeqCst) {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({ "ok": false, "error": "partial_ticket_failure" })),
                        );
                    }
                    let num = format!("26-000{id}");
                    (StatusCode::OK, Json(ticket_json(id, &num)))
                }
            }),
        )
        .route(
            "/api/external/v1/responders/{id}",
            get(move |AxumPath(id): AxumPath<i64>| async move {
                (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "data": {
                            "id": id,
                            "name": "Engine 41",
                            "callsign": "E41",
                            "handle": "E41",
                            "org_id": 1,
                            "type_name": "Engine",
                            "status_name": "Dispatched"
                        }
                    })),
                )
            }),
        );

    let cad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let cad_addr = cad_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(cad_listener, cad_app).await;
    });

    let emitted: Arc<StdMutex<Vec<EmittedSnapshot>>> = Arc::new(StdMutex::new(Vec::new()));
    let emitted_cb = Arc::clone(&emitted);
    let secret = "test-concurrent-secret";
    let mut cfg = ListenerConfig::new("127.0.0.1:0".parse()?, secret);
    cfg.normalize.source_offset = offset!(-05:00);

    let wh_app = webhook_router(
        TicketsCadClient::new(format!("http://{cad_addr}"), "tok")?,
        Mapping::from_toml(MAPPING_TOML)?,
        cfg,
        move |snap| {
            emitted_cb.lock().expect("lock emitted").push(snap);
        },
    );
    let wh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let wh_addr = wh_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(wh_listener, wh_app).await;
    });

    let http = reqwest::Client::new();
    let wh_url = format!("http://{wh_addr}/webhook");
    let send_webhook = |uid: &str, body: String| {
        let http = http.clone();
        let wh_url = wh_url.clone();
        let uid = uid.to_owned();
        async move {
            let ts = OffsetDateTime::now_utc().unix_timestamp().to_string();
            let sig = sign_v2(&ts, body.as_bytes(), secret);
            http.post(&wh_url)
                .header("x-webhook-signature-v2", sig)
                .header("x-webhook-timestamp", ts)
                .header("x-webhook-delivery", uid)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await
                .expect("send webhook")
        }
    };

    // 1. Start delivery A for ticket #1 (blocks inside mock REST, then fails with 500).
    let d1_body = r#"{"event_type":"incident.note_added","timestamp":"2026-12-03T17:45:19Z","data":{"target_id":10,"actor_name":"admin","ticket_id":1,"details":{"ticket_id":1,"note_preview":"Ticket 1 note"}}}"#.to_owned();
    let d1_task = tokio::spawn(send_webhook("deliv-t1", d1_body.clone()));
    mock.ticket1_entered.notified().await;

    // 2. While delivery A is in-flight, delivery B succeeds for ticket #2 (assigns responder #5).
    let d2_body = r#"{"event_type":"assign.created","timestamp":"2026-12-03T17:45:20Z","data":{"target_id":11,"actor_name":"admin","ticket_id":2,"details":{"ticket_id":2,"responder_id":5}}}"#.to_owned();
    let d2_resp = send_webhook("deliv-t2-assign", d2_body).await;
    assert_eq!(d2_resp.status(), StatusCode::OK);

    // 3. Release delivery A so it fails with 500.
    mock.release_ticket1.notify_one();
    let d1_resp = d1_task.await?;
    assert_eq!(d1_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // 4. Verify delivery B's assignment on ticket #2 survived delivery A's failure!
    let d2_status = r#"{"event_type":"responder.status_changed","timestamp":"2026-12-03T17:45:21Z","data":{"target_type":"responder","target_id":11,"actor_name":"admin","details":{"assign_id":11,"new_status":"on_scene"}}}"#.to_owned();
    let d2_status_resp = send_webhook("deliv-t2-ons", d2_status).await;
    assert_eq!(d2_status_resp.status(), StatusCode::OK);
    {
        let snaps = emitted.lock().expect("lock");
        let last = snaps.last().expect("t2 status snapshot");
        assert_eq!(last.ticket_id, 2);
        assert_eq!(last.sequence, 2);
        assert_eq!(last.source_incident.units.len(), 1);
        assert_eq!(last.source_incident.units[0].status, "on_scene");
    }

    // 5. Retry delivery A with the EXACT same delivery UID once REST recovers -> succeeds!
    mock.fail_ticket1.store(false, Ordering::SeqCst);
    let d1_retry = send_webhook("deliv-t1", d1_body).await;
    assert_eq!(d1_retry.status(), StatusCode::OK);

    // 6. Multi-ticket responder.status_changed atomicity: assign responder #5 to ticket #3 too,
    //    fail GET incidents/3 while GET incidents/2 succeeds -> MUST return 500 and emit NOTHING.
    let d3_assign = r#"{"event_type":"assign.created","timestamp":"2026-12-03T17:45:22Z","data":{"target_id":12,"actor_name":"admin","ticket_id":3,"details":{"ticket_id":3,"responder_id":5}}}"#.to_owned();
    assert_eq!(
        send_webhook("deliv-t3-assign", d3_assign).await.status(),
        StatusCode::OK
    );
    let count_before_multi = emitted.lock().expect("lock").len();

    mock.fail_ticket3.store(true, Ordering::SeqCst);
    let multi_body = r#"{"event_type":"responder.status_changed","timestamp":"2026-12-03T17:45:23Z","data":{"target_type":"responder","target_id":5,"actor_name":"admin","details":{"new_status":"clear"}}}"#.to_owned();
    let multi_fail = send_webhook("deliv-multi", multi_body.clone()).await;
    assert_eq!(multi_fail.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        emitted.lock().expect("lock").len(),
        count_before_multi,
        "partial multi-ticket failure must not emit or commit"
    );

    // Once ticket #3 recovers, retrying `deliv-multi` updates BOTH ticket #2 and ticket #3 atomically.
    mock.fail_ticket3.store(false, Ordering::SeqCst);
    let multi_ok = send_webhook("deliv-multi", multi_body).await;
    assert_eq!(multi_ok.status(), StatusCode::OK);
    assert_eq!(emitted.lock().expect("lock").len(), count_before_multi + 2);

    // 7. Dependent overlapping deliveries: `assign.created` (#99 on ticket #1) is blocked
    //    inside REST while `responder.status_changed` for assign #99 arrives concurrently.
    //    The dependent status change MUST return retryable 409 (not 200/drop), and retrying
    //    the exact same delivery UID after `assign.created` commits MUST apply `on_scene`.
    mock.fail_ticket1.store(true, Ordering::SeqCst);
    let assign99_body = r#"{"event_type":"assign.created","timestamp":"2026-12-03T17:45:24Z","data":{"target_id":99,"actor_name":"admin","ticket_id":1,"details":{"ticket_id":1,"responder_id":5}}}"#.to_owned();
    let assign99_task = tokio::spawn(send_webhook("deliv-assign-99", assign99_body.clone()));
    mock.ticket1_entered.notified().await;

    let status99_body = r#"{"event_type":"responder.status_changed","timestamp":"2026-12-03T17:45:25Z","data":{"target_type":"responder","target_id":99,"actor_name":"admin","details":{"assign_id":99,"new_status":"on_scene"}}}"#.to_owned();
    let status99_conflict = send_webhook("deliv-status-99", status99_body.clone()).await;
    assert_eq!(
        status99_conflict.status(),
        StatusCode::CONFLICT,
        "dependent status webhook while assign.created is in-flight must return retryable 409"
    );

    // Release assign #99 so it fails transiently with 500.
    mock.release_ticket1.notify_one();
    assert_eq!(
        assign99_task.await?.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );

    // Reverse retry ordering: if status #99 retries BEFORE assign #99 retries,
    // it MUST STILL return retryable 409 (not 200 with zero affected tickets!).
    assert_eq!(
        send_webhook("deliv-status-99", status99_body.clone())
            .await
            .status(),
        StatusCode::CONFLICT,
        "status retry arriving before failed assign.created retries must stay 409"
    );

    // Now ticket #1 recovers, assign #99 commits, and status #99 succeeds cleanly.
    mock.fail_ticket1.store(false, Ordering::SeqCst);
    assert_eq!(
        send_webhook("deliv-assign-99", assign99_body)
            .await
            .status(),
        StatusCode::OK
    );

    // Now retry status #99 with the exact same UID -> succeeds and sets `on_scene`!
    let status99_ok = send_webhook("deliv-status-99", status99_body).await;
    assert_eq!(status99_ok.status(), StatusCode::OK);
    {
        let snaps = emitted.lock().expect("lock");
        let last = snaps.last().expect("ticket 1 status 99 snapshot");
        assert_eq!(last.ticket_id, 1);
        assert!(
            last.source_incident
                .units
                .iter()
                .any(|u| u.status == "on_scene"),
            "retried dependent status update must be applied on ticket #1"
        );
    }

    Ok(())
}
