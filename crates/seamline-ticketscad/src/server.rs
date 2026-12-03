//! Axum HTTP webhook listener for unmodified TicketsCAD v4.
//!
//! Receives `POST /webhook` deliveries signed with `X-Webhook-Signature-V2`,
//! verifies HMAC-SHA256 and timestamp freshness before parsing JSON,
//! deduplicates by `X-Webhook-Delivery`, updates [`IncidentStore`], fetches
//! authoritative incident/responder state via [`TicketsCadClient`], converts to
//! EIDO via [`seamline_map::to_eido`], and forwards each [`EmittedSnapshot`] to
//! the caller's handler.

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
    DEFAULT_REPLAY_TOLERANCE_SECS, DeliveryDeduper, ParsedEvent, parse_webhook_event,
    verify_signature_v2,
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
        if !dedup.mark_if_new(&delivery_uid) {
            return (
                StatusCode::OK,
                Json(json!({ "ok": true, "duplicate": true, "delivery_uid": delivery_uid })),
            );
        }
    }

    let envelope: WebhookEnvelope = match serde_json::from_slice(&body) {
        Ok(env) => env,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("invalid JSON payload: {err}") })),
            );
        }
    };

    let parsed = parse_webhook_event(&envelope);
    match &parsed {
        ParsedEvent::TestPing => {
            return (StatusCode::OK, Json(json!({ "ok": true, "event": "test" })));
        }
        ParsedEvent::IgnoredLegacy(ev) => {
            return (
                StatusCode::OK,
                Json(json!({ "ok": true, "ignored": "legacy", "event": ev })),
            );
        }
        ParsedEvent::IgnoredOther(ev) => {
            return (
                StatusCode::OK,
                Json(json!({ "ok": true, "ignored": "other", "event": ev })),
            );
        }
        _ => {}
    }

    let apply = {
        let mut store = state.store.lock().await;
        store.apply_event(&parsed, now)
    };

    let mut warnings = apply.warnings;

    if let Some(responder_id) = apply.needs_responder {
        match state.client.get_responder(responder_id).await {
            Ok(responder) => {
                let mut store = state.store.lock().await;
                store.cache_responder(responder);
            }
            Err(err) => {
                warnings.push(format!(
                    "failed to fetch responder #{responder_id} via REST: {err}"
                ));
            }
        }
    }

    let mut emitted_count = 0usize;
    let mut errors = Vec::new();

    for ticket_id in apply.affected_tickets {
        let ticket = match state.client.get_incident(ticket_id).await {
            Ok(ticket) => ticket,
            Err(err) => {
                errors.push(format!("GET incidents/{ticket_id} failed: {err}"));
                continue;
            }
        };

        let (snapshot_seq, normalized) = {
            let mut store = state.store.lock().await;
            let seq = store.next_snapshot_seq(ticket_id);
            let st = store.incident(ticket_id);
            let norm = normalize_incident(&ticket, st, &state.mapping, &state.config.normalize);
            (seq, norm)
        };

        let mut all_warnings = warnings.clone();
        all_warnings.extend(normalized.warnings);

        match to_eido(&normalized.incident, &state.mapping) {
            Ok(eido) => {
                (state.on_snapshot)(EmittedSnapshot {
                    ticket_id,
                    sequence: snapshot_seq,
                    event_type: envelope.event_type.clone(),
                    delivery_uid: (!delivery_uid.is_empty()).then(|| delivery_uid.clone()),
                    source_incident: normalized.incident,
                    eido,
                    warnings: all_warnings,
                });
                emitted_count += 1;
            }
            Err(err) => {
                errors.push(format!("to_eido failed for incident #{ticket_id}: {err}"));
            }
        }
    }

    if !errors.is_empty() && emitted_count == 0 {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "errors": errors })),
        );
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "event": envelope.event_type,
            "emitted": emitted_count,
            "warnings": warnings,
            "errors": errors,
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
