//! Axum HTTP webhook listener for unmodified TicketsCAD v4.
//!
//! Receives `POST /webhook` deliveries signed with `X-Webhook-Signature-V2`,
//! verifies HMAC-SHA256 and timestamp freshness before parsing JSON,
//! deduplicates by `X-Webhook-Delivery`, updates [`IncidentStore`], fetches
//! authoritative incident/responder state via [`TicketsCadClient`], converts to
//! EIDO via [`seamline_map::to_eido`], and forwards each [`EmittedSnapshot`] to
//! the caller's handler.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use seamline_eido::model::Eido;
use seamline_map::{Mapping, SourceIncident, to_eido};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::Mutex;

use crate::client::TicketsCadClient;
use crate::model::WebhookEnvelope;
use crate::normalize::{NormalizeConfig, normalize_incident};
use crate::state::IncidentStore;
use crate::webhook::{
    DEFAULT_REPLAY_TOLERANCE_SECS, DeliveryClaim, DeliveryDeduper, ParsedEvent,
    parse_webhook_event, verify_signature_v2,
};

/// Hard cap on incoming webhook request bodies (1 MiB, enforced before reading).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("failed to bind webhook listener on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("webhook listener exited with error: {0}")]
    Serve(#[from] std::io::Error),
}

/// Configuration for [`run_listener`].
#[derive(Debug, Clone)]
pub struct ListenerConfig {
    pub bind: SocketAddr,
    pub webhook_secret: String,
    pub replay_tolerance_secs: i64,
    pub normalize: NormalizeConfig,
}

impl ListenerConfig {
    pub fn new(bind: SocketAddr, webhook_secret: impl Into<String>) -> Self {
        Self {
            bind,
            webhook_secret: webhook_secret.into(),
            replay_tolerance_secs: DEFAULT_REPLAY_TOLERANCE_SECS,
            normalize: NormalizeConfig::default(),
        }
    }
}

/// One EIDO snapshot emitted in response to a verified TicketsCAD webhook.
#[derive(Debug, Clone)]
pub struct EmittedSnapshot {
    pub ticket_id: i64,
    pub sequence: u32,
    pub event_type: String,
    pub delivery_uid: Option<String>,
    pub source_incident: SourceIncident,
    pub eido: Eido,
    pub warnings: Vec<String>,
}

type SnapshotCallback = Arc<dyn Fn(EmittedSnapshot) + Send + Sync>;

struct AppState {
    client: TicketsCadClient,
    mapping: Mapping,
    config: ListenerConfig,
    store: Mutex<IncidentStore>,
    deduper: Mutex<DeliveryDeduper>,
    on_snapshot: SnapshotCallback,
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn handle_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let signature = header_str(&headers, "x-webhook-signature-v2");
    let timestamp = header_str(&headers, "x-webhook-timestamp");
    let delivery_uid = header_str(&headers, "x-webhook-delivery").trim().to_owned();
    let now = OffsetDateTime::now_utc();

    if let Err(err) = verify_signature_v2(
        &body,
        signature,
        timestamp,
        &state.config.webhook_secret,
        state.config.replay_tolerance_secs,
        now.unix_timestamp(),
    ) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": err.to_string() })),
        );
    }

    if !delivery_uid.is_empty() {
        let mut dedup = state.deduper.lock().await;
        match dedup.begin_delivery(&delivery_uid) {
            DeliveryClaim::New => {}
            DeliveryClaim::AlreadyDelivered => {
                return (
                    StatusCode::OK,
                    Json(json!({ "ok": true, "duplicate": true, "delivery_uid": delivery_uid })),
                );
            }
            DeliveryClaim::InFlight => {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "ok": false, "in_flight": true, "delivery_uid": delivery_uid })),
                );
            }
        }
    }

    let envelope: WebhookEnvelope = match serde_json::from_slice(&body) {
        Ok(env) => env,
        Err(err) => {
            if !delivery_uid.is_empty() {
                state.deduper.lock().await.abort_delivery(&delivery_uid);
            }
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("invalid JSON payload: {err}") })),
            );
        }
    };

    let parsed = parse_webhook_event(&envelope);
    match &parsed {
        ParsedEvent::TestPing => {
            if !delivery_uid.is_empty() {
                state.deduper.lock().await.commit_delivery(&delivery_uid);
            }
            return (StatusCode::OK, Json(json!({ "ok": true, "event": "test" })));
        }
        ParsedEvent::IgnoredLegacy(ev) => {
            if !delivery_uid.is_empty() {
                state.deduper.lock().await.commit_delivery(&delivery_uid);
            }
            return (
                StatusCode::OK,
                Json(json!({ "ok": true, "ignored": "legacy", "event": ev })),
            );
        }
        ParsedEvent::IgnoredOther(ev) => {
            if !delivery_uid.is_empty() {
                state.deduper.lock().await.commit_delivery(&delivery_uid);
            }
            return (
                StatusCode::OK,
                Json(json!({ "ok": true, "ignored": "other", "event": ev })),
            );
        }
        _ => {}
    }

    // Step 1: Check pending assignment dependencies and plan REST reads without
    // mutating incident state. If an `assign.created` is still in-flight, return
    // retryable 409 Conflict for dependent events so they never commit early
    // with zero affected tickets.
    let pending_assign_id = match &parsed {
        ParsedEvent::AssignCreated {
            assign_id,
            responder_id,
            ..
        } => Some((*assign_id, *responder_id)),
        _ => None,
    };

    let (planned_tickets, needs_responder) = {
        let mut store = state.store.lock().await;
        if store.conflicts_with_pending_assign(&parsed, now, state.config.replay_tolerance_secs) {
            if !delivery_uid.is_empty() {
                state.deduper.lock().await.abort_delivery(&delivery_uid);
            }
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "ok": false,
                    "retryable": true,
                    "error": "dependent assign.created delivery is still pending"
                })),
            );
        }
        if let Some((assign_id, responder_id)) = pending_assign_id {
            store.mark_pending_assign(assign_id, responder_id, now);
        }
        store.plan_event(&parsed)
    };

    // Step 2: Perform all async REST fetches outside the store lock so concurrent
    // deliveries never lose state if this delivery fails transiently.
    let mut pre_warnings = Vec::new();
    let fetched_responder = if let Some(responder_id) = needs_responder {
        match state.client.get_responder(responder_id).await {
            Ok(responder) => Some(responder),
            Err(err) => {
                pre_warnings.push(format!(
                    "failed to fetch responder #{responder_id} via REST: {err}"
                ));
                None
            }
        }
    } else {
        None
    };

    let mut fetched_tickets = BTreeMap::new();
    let mut fetch_errors = Vec::new();
    for ticket_id in planned_tickets {
        match state.client.get_incident(ticket_id).await {
            Ok(ticket) => {
                fetched_tickets.insert(ticket_id, ticket);
            }
            Err(err) => {
                fetch_errors.push(format!("GET incidents/{ticket_id} failed: {err}"));
            }
        }
    }

    // Fail atomically if any affected incident failed to fetch; keep any
    // pending_assign marker active until assign.created retries and commits (or
    // expires) so early dependent status retries still get retryable 409.
    if !fetch_errors.is_empty() {
        if !delivery_uid.is_empty() {
            state.deduper.lock().await.abort_delivery(&delivery_uid);
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "errors": fetch_errors })),
        );
    }

    // Step 3: Stage all state mutations and EIDO conversions synchronously under
    // the store lock (zero `.await` inside) and commit atomically only when
    // every affected ticket succeeds.
    let staged_result: Result<(Vec<EmittedSnapshot>, Vec<String>), Vec<String>> = {
        let mut store = state.store.lock().await;
        let mut candidate = store.clone();
        if let Some((assign_id, _)) = pending_assign_id {
            candidate.clear_pending_assign(assign_id);
        }
        if let Some(responder) = fetched_responder {
            candidate.cache_responder(responder);
        }
        let apply = candidate.apply_event(&parsed, now);
        let mut warnings = pre_warnings;
        warnings.extend(apply.warnings);

        let mut prepared = Vec::with_capacity(apply.affected_tickets.len());
        let mut errors = Vec::new();

        for ticket_id in apply.affected_tickets {
            let Some(ticket) = fetched_tickets.get(&ticket_id) else {
                errors.push(format!(
                    "affected incident #{ticket_id} appeared concurrently and was not fetched; retry required"
                ));
                continue;
            };
            let snapshot_seq = candidate.next_snapshot_seq(ticket_id);
            let norm = normalize_incident(
                ticket,
                candidate.incident(ticket_id),
                &state.mapping,
                &state.config.normalize,
            );
            let mut all_warnings = warnings.clone();
            all_warnings.extend(norm.warnings);

            match to_eido(&norm.incident, &state.mapping) {
                Ok(eido) => {
                    prepared.push(EmittedSnapshot {
                        ticket_id,
                        sequence: snapshot_seq,
                        event_type: envelope.event_type.clone(),
                        delivery_uid: (!delivery_uid.is_empty()).then(|| delivery_uid.clone()),
                        source_incident: norm.incident,
                        eido,
                        warnings: all_warnings,
                    });
                }
                Err(err) => {
                    errors.push(format!("to_eido failed for incident #{ticket_id}: {err}"));
                }
            }
        }

        if errors.is_empty() {
            *store = candidate;
            Ok((prepared, warnings))
        } else {
            Err(errors)
        }
    };

    let (prepared, warnings) = match staged_result {
        Ok(ok) => ok,
        Err(errors) => {
            if !delivery_uid.is_empty() {
                state.deduper.lock().await.abort_delivery(&delivery_uid);
            }
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "errors": errors })),
            );
        }
    };

    if !delivery_uid.is_empty() {
        state.deduper.lock().await.commit_delivery(&delivery_uid);
    }

    let emitted_count = prepared.len();
    for snapshot in prepared {
        (state.on_snapshot)(snapshot);
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "event": envelope.event_type,
            "emitted": emitted_count,
            "warnings": warnings,
            "errors": Vec::<String>::new(),
        })),
    )
}

/// Builds the Axum router for tests or custom embedding.
pub fn router(
    client: TicketsCadClient,
    mapping: Mapping,
    config: ListenerConfig,
    on_snapshot: impl Fn(EmittedSnapshot) + Send + Sync + 'static,
) -> Router {
    let shared = Arc::new(AppState {
        client,
        mapping,
        config,
        store: Mutex::new(IncidentStore::new()),
        deduper: Mutex::new(DeliveryDeduper::default()),
        on_snapshot: Arc::new(on_snapshot),
    });

    Router::new()
        .route("/health", get(health))
        .route("/webhook", post(handle_webhook))
        .layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES))
        .with_state(shared)
}

/// Starts the TicketsCAD webhook HTTP listener until `shutdown` resolves.
pub async fn run_listener(
    client: TicketsCadClient,
    mapping: Mapping,
    config: ListenerConfig,
    on_snapshot: impl Fn(EmittedSnapshot) + Send + Sync + 'static,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), ServerError> {
    let bind = config.bind;
    let app = router(client, mapping, config, on_snapshot);
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|source| ServerError::Bind { addr: bind, source })?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}
