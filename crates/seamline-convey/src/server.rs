//! Mutual-TLS NENA-STA-024.1.1-2025 server hosting:
//! - WebSocket subscribe/notify (`GET /IncidentData/subscribe`, subprotocol
//!   `emergency-ent1.1` / `emergency-ent1.0`)
//! - EIDO Retrieval Service (`GET /IncidentData/v1/incidents/{incidentID}`)
//! - Versions discovery (`GET /IncidentData/Versions`)
//! - Trusted-peer EIDO publish ingest (`POST /publish`, mTLS-authenticated)

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_rustls::TlsAcceptor;
use tower::Service;
use uuid::Uuid;

use crate::audit::{AuditLog, AuditRecord, Direction};
use crate::protocol::{
    DEFAULT_EXPIRES_SECS, EIDO_MIME_TYPE, EventNotification, IncomingClientFrame, MAX_EIDO_BYTES,
    MAX_EVENT_FRAME_BYTES, MAX_EXPIRES_SECS, MAX_SUBSCRIBE_BYTES, NotifierMessage, RequestSubType,
    SUBPROTOCOL_V1_0, SUBPROTOCOL_V1_1, ServiceVersion, SubscribeRequest, SubscribeResponse,
    SubscriberMessage, TerminateRequest, UnsubscribeResponse, UnsupportedResponse,
    ValidatedSubscribe, check_accepts_v1, parse_client_frame,
};
use crate::store::{IncidentStore, PublishError};
use crate::tls::{MtlsConfig, TlsError, build_server_tls_config, extract_peer_id};

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("failed to bind mTLS server on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

/// Configuration for [`ConveyServer`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    pub mtls: MtlsConfig,
    /// Optional server-side floor on `minRate` (seconds); notifier may return a
    /// longer period than requested, never shorter (section 3.4.1).
    pub min_rate_floor_secs: Option<u64>,
    /// Optional server-side floor on `maxRate` (seconds); notifier may lengthen
    /// the interval to protect itself (section 3.4.2; G-38).
    pub max_rate_floor_secs: Option<u64>,
    /// Maximum subscription duration in seconds (default 1800s per 3.5.1).
    pub max_expires_secs: u64,
    /// Element domain used in generated `transactionId` and `webSocketId` URNs.
    pub element_id: String,
    pub audit_log: AuditLog,
}

impl ServerConfig {
    pub fn new(bind: SocketAddr, mtls: MtlsConfig, element_id: impl Into<String>) -> Self {
        Self {
            bind,
            mtls,
            min_rate_floor_secs: None,
            max_rate_floor_secs: None,
            max_expires_secs: MAX_EXPIRES_SECS,
            element_id: element_id.into(),
            audit_log: AuditLog::noop(),
        }
    }
}

#[derive(Clone)]
struct PeerIdentity(String);

struct SharedState {
    store: IncidentStore,
    config: ServerConfig,
    shutdown_rx: watch::Receiver<bool>,
}

/// Bound, ready-to-serve mTLS STA-024 server handle.
pub struct ConveyServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    tls_acceptor: TlsAcceptor,
    app: Router,
    store: IncidentStore,
    shutdown_tx: watch::Sender<bool>,
}

impl ConveyServer {
    pub async fn bind(config: ServerConfig, store: IncidentStore) -> Result<Self, ServerError> {
        let tls_cfg = build_server_tls_config(&config.mtls)?;
        let tls_acceptor = TlsAcceptor::from(tls_cfg);
        let listener =
            TcpListener::bind(config.bind)
                .await
                .map_err(|source| ServerError::Bind {
                    addr: config.bind,
                    source,
                })?;
        let local_addr = listener.local_addr().map_err(|source| ServerError::Bind {
            addr: config.bind,
            source,
        })?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shared = Arc::new(SharedState {
            store: store.clone(),
            config,
            shutdown_rx,
        });

        let app = Router::new()
            .route("/IncidentData/Versions", get(handle_versions))
            .route(
                "/IncidentData/v1/incidents/{incident_id}",
                get(handle_get_incident),
            )
            .route("/IncidentData/subscribe", get(handle_ws_upgrade))
            .route(
                "/publish",
                post(handle_publish).layer(DefaultBodyLimit::max(MAX_EIDO_BYTES)),
            )
            .with_state(shared);

        Ok(Self {
            listener,
            local_addr,
            tls_acceptor,
            app,
            store,
            shutdown_tx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn store(&self) -> &IncidentStore {
        &self.store
    }

    /// Runs the mTLS accept loop until `shutdown` resolves.
    pub async fn serve(
        self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServerError> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = self.listener.accept() => {
                    let (tcp_stream, _remote_addr) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    };
                    let acceptor = self.tls_acceptor.clone();
                    let router = self.app.clone();
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp_stream).await else {
                            // Unauthenticated or untrusted mTLS peer rejected during handshake.
                            return;
                        };
                        let peer_id = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                            .map(|der| extract_peer_id(der.as_ref()))
                            .unwrap_or_else(|| "unknown-peer".to_owned());

                        let io = TokioIo::new(tls_stream);
                        let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                            let mut router = router.clone();
                            let peer = PeerIdentity(peer_id.clone());
                            req.extensions_mut().insert(peer);
                            async move { router.call(req).await }
                        });

                        let _ = http1::Builder::new()
                            .serve_connection(io, service)
                            .with_upgrades()
                            .await;
                    });
                }
            }
        }
        let _ = self.shutdown_tx.send(true);
        Ok(())
    }
}

async fn handle_versions() -> Json<Vec<ServiceVersion>> {
    Json(vec![ServiceVersion {
        major: 1,
        minor: 0,
        vendor: Some("Seamline".to_owned()),
        service_info: Some("NENA-STA-024.1.1-2025".to_owned()),
    }])
}

async fn handle_get_incident(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerIdentity>,
    Path(incident_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let accept = headers.get(ACCEPT).and_then(|v| v.to_str().ok());
    // Per section 3.11: omitted Accept header defaults to version 1.
    if let Err((code, msg)) = check_accepts_v1(accept, true) {
        let status = StatusCode::from_u16(code).unwrap_or(StatusCode::NOT_ACCEPTABLE);
        let mut rec = AuditRecord::new(
            "EidoTransmissionErrorLogEvent",
            Direction::Outgoing,
            &peer.0,
        );
        rec.incident_id = Some(incident_id);
        rec.status_code = Some(code);
        rec.detail = Some(msg.clone());
        state.config.audit_log.record(rec);
        return (
            status,
            Json(json!({ "statusCode": code, "statusText": msg })),
        )
            .into_response();
    }

    let Some(stored) = state.store.get(&incident_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "statusCode": 404, "statusText": "Incident Not Found" })),
        )
            .into_response();
    };

    let mut rec = AuditRecord::new("EidoLogEvent", Direction::Outgoing, &peer.0);
    rec.incident_id = Some(stored.incident_id.clone());
    rec.status_code = Some(200);
    state.config.audit_log.record(rec);

    let body = serde_json::to_vec(&stored.eido).unwrap_or_default();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(CONTENT_TYPE, HeaderValue::from_static(EIDO_MIME_TYPE));
    (StatusCode::OK, resp_headers, body).into_response()
}

async fn handle_publish(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerIdentity>,
    body: Bytes,
) -> Response {
    match state.store.publish_bytes(&body) {
        Ok(stored) => {
            let mut rec = AuditRecord::new("EidoLogEvent", Direction::Incoming, &peer.0);
            rec.incident_id = Some(stored.incident_id.clone());
            rec.status_code = Some(200);
            state.config.audit_log.record(rec);
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "incidentId": stored.incident_id,
                    "closed": stored.closed,
                    "bytes": stored.raw_bytes,
                })),
            )
                .into_response()
        }
        Err(PublishError::TooLarge { bytes }) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({
                "ok": false,
                "error": format!("EIDO is {bytes} bytes (max {MAX_EIDO_BYTES})"),
            })),
        )
            .into_response(),
        Err(PublishError::ValidationFailed(detail)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "ok": false, "error": detail })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err.to_string() })),
        )
            .into_response(),
    }
}

fn negotiate_subprotocol(headers: &HeaderMap) -> Option<&'static str> {
    let mut offered_1_0 = false;
    for value in headers.get_all("sec-websocket-protocol") {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for proto in raw.split(',').map(str::trim) {
            if proto == SUBPROTOCOL_V1_1 {
                return Some(SUBPROTOCOL_V1_1);
            }
            if proto == SUBPROTOCOL_V1_0 {
                offered_1_0 = true;
            }
        }
    }
    offered_1_0.then_some(SUBPROTOCOL_V1_0)
}

async fn handle_ws_upgrade(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerIdentity>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(chosen_proto) = negotiate_subprotocol(&headers) else {
        let mut rec =
            AuditRecord::new("WebSocketEstablishedLogEvent", Direction::Incoming, &peer.0);
        rec.status_code = Some(400);
        rec.detail = Some(format!(
            "missing required Sec-WebSocket-Protocol ({SUBPROTOCOL_V1_1} or {SUBPROTOCOL_V1_0})"
        ));
        state.config.audit_log.record(rec);
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "statusCode": 400,
                "statusText": format!("Sec-WebSocket-Protocol must offer {SUBPROTOCOL_V1_1} or {SUBPROTOCOL_V1_0}"),
            })),
        )
            .into_response();
    };

    // Enforce the 64 KiB STA-024 subscription ceiling pre-parse at the WebSocket
    // framing layer (`docs/ARCHITECTURE.md`, `docs/GAPS.md` G-42).
    ws.protocols([chosen_proto])
        .max_message_size(MAX_SUBSCRIBE_BYTES)
        .max_frame_size(MAX_SUBSCRIBE_BYTES)
        .on_upgrade(move |socket| handle_ws_session(socket, state, peer.0))
}

#[derive(Debug)]
struct ActiveSub {
    id: String,
    sub_type: RequestSubType,
    incident_id: Option<String>,
    min_rate: Option<Duration>,
    max_rate: Option<Duration>,
    expires_at: Instant,
    last_sent_at: Instant,
    /// Pending EIDOs queued while waiting for `maxRate` to elapse (`incident_id -> latest EIDO`).
    pending_coalesced: BTreeMap<String, Value>,
    /// Incident IDs already delivered on a `"new"` subscription (section 3.5.1).
    delivered_new_ids: BTreeSet<String>,
}

#[derive(Debug)]
struct PendingTx {
    subscription_id: String,
    eidos: Vec<Value>,
    retries: u8,
}

async fn send_notifier_msg(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: &NotifierMessage,
) -> bool {
    let Ok(text) = serde_json::to_string(msg) else {
        return false;
    };
    sender.send(Message::Text(text.into())).await.is_ok()
}

fn new_transaction_id(element_id: &str) -> String {
    format!("{}@{element_id}", Uuid::new_v4().simple())
}

/// Splits a batch of EIDOs into chunks that stay within `MAX_EVENT_FRAME_BYTES`
/// (always sending at least one EIDO per chunk, and preserving an explicit
/// empty heartbeat chunk when `eidos` is empty).
fn split_into_frame_chunks(eidos: Vec<Value>) -> Vec<Vec<Value>> {
    if eidos.is_empty() {
        return vec![Vec::new()];
    }
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 256usize;
    for eido in eidos {
        let size = serde_json::to_vec(&eido).map(|b| b.len()).unwrap_or(0) + 2;
        if !current.is_empty() && current_bytes + size > MAX_EVENT_FRAME_BYTES {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 256;
        }
        current_bytes += size;
        current.push(eido);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

#[allow(clippy::too_many_arguments)]
async fn emit_event_notification(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    pending_txs: &mut BTreeMap<String, PendingTx>,
    state: &SharedState,
    peer_id: &str,
    sub_id: &str,
    eidos: Vec<Value>,
) -> bool {
    for chunk in split_into_frame_chunks(eidos) {
        let tx_id = new_transaction_id(&state.config.element_id);
        let msg = NotifierMessage::Event(EventNotification {
            subscription_id: sub_id.to_owned(),
            transaction_id: tx_id.clone(),
            notification: chunk.clone(),
        });
        if !send_notifier_msg(sender, &msg).await {
            return false;
        }
        for item in &chunk {
            let mut rec = AuditRecord::new("EidoLogEvent", Direction::Outgoing, peer_id);
            rec.subscription_id = Some(sub_id.to_owned());
            rec.query_id = Some(tx_id.clone());
            rec.incident_id = item.get("$id").and_then(Value::as_str).map(str::to_owned);
            state.config.audit_log.record(rec);
        }
        pending_txs.insert(
            tx_id,
            PendingTx {
                subscription_id: sub_id.to_owned(),
                eidos: chunk,
                retries: 0,
            },
        );
    }
    true
}

async fn send_terminate(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    state: &SharedState,
    peer_id: &str,
    sub_id: &str,
    reason: &str,
) -> bool {
    let req_id = Uuid::new_v4().to_string();
    let msg = NotifierMessage::Terminate(TerminateRequest {
        request_id: req_id.clone(),
        subscription_id: sub_id.to_owned(),
    });
    let ok = send_notifier_msg(sender, &msg).await;
    let mut rec = AuditRecord::new(
        "SubscriptionTerminatedLogEvent",
        Direction::Outgoing,
        peer_id,
    );
    rec.query_id = Some(req_id);
    rec.subscription_id = Some(sub_id.to_owned());
    rec.detail = Some(reason.to_owned());
    state.config.audit_log.record(rec);
    ok
}

async fn handle_ws_session(socket: WebSocket, state: Arc<SharedState>, peer_id: String) {
    let ws_id = format!(
        "urn:nena:uid:logEvent:{}:{}",
        Uuid::new_v4().simple(),
        state.config.element_id
    );
    {
        let mut rec = AuditRecord::new(
            "WebSocketEstablishedLogEvent",
            Direction::Incoming,
            &peer_id,
        );
        rec.web_socket_id = Some(ws_id.clone());
        rec.status_code = Some(101);
        state.config.audit_log.record(rec);
    }

    let (mut sender, mut receiver) = socket.split();
    let mut updates = state.store.subscribe_updates();
    let mut shutdown_rx = state.shutdown_rx.clone();
    let mut subs: BTreeMap<String, ActiveSub> = BTreeMap::new();
    let mut pending_txs: BTreeMap<String, PendingTx> = BTreeMap::new();
    let mut had_any_subscription = false;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut close_code: u16 = 1000;
    let mut close_reason = "normal closure".to_owned();

    loop {
        if *shutdown_rx.borrow() {
            close_code = 1001;
            close_reason = "server shutting down".to_owned();
            let _ = sender
                .send(Message::Close(Some(CloseFrame {
                    code: close_code,
                    reason: close_reason.clone().into(),
                })))
                .await;
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    close_code = 1001;
                    close_reason = "server shutting down".to_owned();
                    let _ = sender
                        .send(Message::Close(Some(CloseFrame {
                            code: close_code,
                            reason: close_reason.clone().into(),
                        })))
                        .await;
                    break;
                }
            }
            incoming = receiver.next() => {
                let Some(frame_res) = incoming else {
                    break;
                };
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(err) => {
                        close_code = 1009;
                        close_reason = format!("frame error: {err}");
                        break;
                    }
                };
                match frame {
                    Message::Text(text) => {
                        let raw: &str = text.as_ref();
                        if raw.len() > MAX_SUBSCRIBE_BYTES {
                            let resp = NotifierMessage::Response(UnsupportedResponse {
                                request_id: None,
                                status_code: 413,
                                status_text: "Payload too large".to_owned(),
                            });
                            let _ = send_notifier_msg(&mut sender, &resp).await;
                            continue;
                        }
                        match parse_client_frame(raw) {
                            IncomingClientFrame::Known(SubscriberMessage::Subscribe(req)) => {
                                if !handle_subscribe(
                                    &req,
                                    &state,
                                    &peer_id,
                                    &mut subs,
                                    &mut had_any_subscription,
                                    &mut pending_txs,
                                    &mut sender,
                                ).await {
                                    break;
                                }
                            }
                            IncomingClientFrame::Known(SubscriberMessage::Unsubscribe(req)) => {
                                let existed = subs.remove(&req.subscription_id).is_some();
                                let (code, status_text) = if existed {
                                    (200, "OK")
                                } else {
                                    (481, "Subscription does not exist")
                                };
                                let resp = NotifierMessage::UnsubscribeResponse(UnsubscribeResponse {
                                    request_id: req.request_id.clone(),
                                    subscription_id: req.subscription_id.clone(),
                                    status_code: code,
                                    status_text: status_text.to_owned(),
                                });
                                if !send_notifier_msg(&mut sender, &resp).await {
                                    break;
                                }
                                let mut rec = AuditRecord::new("SubscriptionTerminatedLogEvent", Direction::Incoming, &peer_id);
                                rec.query_id = Some(req.request_id);
                                rec.subscription_id = Some(req.subscription_id);
                                rec.status_code = Some(code);
                                rec.detail = Some("client unsubscribe".to_owned());
                                state.config.audit_log.record(rec);
                            }
                            IncomingClientFrame::Known(SubscriberMessage::EventResponse(ack)) => {
                                if let Some(mut tx) = pending_txs.remove(&ack.transaction_id) {
                                    match ack.status_code {
                                        200 => {}
                                        413 if tx.eidos.len() > 1 => {
                                            // STA-024 section 3.3.5.3.1: split into one event
                                            // per notification object without rate limiting.
                                            for single in tx.eidos {
                                                if !emit_event_notification(
                                                    &mut sender,
                                                    &mut pending_txs,
                                                    &state,
                                                    &peer_id,
                                                    &tx.subscription_id,
                                                    vec![single],
                                                ).await {
                                                    break;
                                                }
                                            }
                                        }
                                        481 => {
                                            // Stop sending notifications for that subscription.
                                            subs.remove(&tx.subscription_id);
                                        }
                                        503 if tx.retries < 2 => {
                                            tx.retries += 1;
                                            let retry_id = new_transaction_id(&state.config.element_id);
                                            let retry_msg = NotifierMessage::Event(EventNotification {
                                                subscription_id: tx.subscription_id.clone(),
                                                transaction_id: retry_id.clone(),
                                                notification: tx.eidos.clone(),
                                            });
                                            if send_notifier_msg(&mut sender, &retry_msg).await {
                                                pending_txs.insert(retry_id, tx);
                                            }
                                        }
                                        other => {
                                            let mut rec = AuditRecord::new(
                                                "EidoTransmissionErrorLogEvent",
                                                Direction::Incoming,
                                                &peer_id,
                                            );
                                            rec.subscription_id = Some(tx.subscription_id);
                                            rec.query_id = Some(ack.transaction_id);
                                            rec.status_code = Some(other);
                                            rec.detail = Some(ack.status_text);
                                            state.config.audit_log.record(rec);
                                        }
                                    }
                                }
                            }
                            IncomingClientFrame::Known(SubscriberMessage::TerminateResponse(ack)) => {
                                let mut rec = AuditRecord::new(
                                    "SubscriptionTerminatedResponseLogEvent",
                                    Direction::Incoming,
                                    &peer_id,
                                );
                                rec.query_id = Some(ack.request_id);
                                rec.subscription_id = Some(ack.subscription_id);
                                rec.status_code = Some(ack.status_code);
                                state.config.audit_log.record(rec);
                            }
                            IncomingClientFrame::UnsupportedMethod { request_id, .. } => {
                                // STA-024 section 3.3.3: 501 Not implemented.
                                let resp = NotifierMessage::Response(UnsupportedResponse {
                                    request_id,
                                    status_code: 501,
                                    status_text: "Not implemented".to_owned(),
                                });
                                if !send_notifier_msg(&mut sender, &resp).await {
                                    break;
                                }
                            }
                            IncomingClientFrame::Malformed(detail) => {
                                let resp = NotifierMessage::Response(UnsupportedResponse {
                                    request_id: None,
                                    status_code: 400,
                                    status_text: detail,
                                });
                                if !send_notifier_msg(&mut sender, &resp).await {
                                    break;
                                }
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = sender.send(Message::Pong(payload)).await;
                    }
                    Message::Pong(_) => {}
                    Message::Binary(_) => {
                        // STA-024 section 3.3.3 mandates UTF-8 text frames.
                        let resp = NotifierMessage::Response(UnsupportedResponse {
                            request_id: None,
                            status_code: 400,
                            status_text: "Bad Request: STA-024 requires UTF-8 text frames".to_owned(),
                        });
                        let _ = send_notifier_msg(&mut sender, &resp).await;
                    }
                    Message::Close(frame) => {
                        if let Some(cf) = frame {
                            close_code = cf.code;
                            close_reason = cf.reason.to_string();
                        }
                        break;
                    }
                }
            }
            update = updates.recv() => {
                let update = match update {
                    Ok(u) => u,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                let now = Instant::now();
                let mut to_terminate = Vec::new();
                let mut immediate_sends: Vec<(String, Vec<Value>)> = Vec::new();

                for sub in subs.values_mut() {
                    match sub.sub_type {
                        RequestSubType::New => {
                            let id = &update.incident.incident_id;
                            let should_deliver = update.notify_new_subscribers
                                || !sub.delivered_new_ids.contains(id);
                            if !should_deliver {
                                continue;
                            }
                            sub.delivered_new_ids.insert(id.clone());
                            let throttled = sub
                                .max_rate
                                .is_some_and(|mr| now.duration_since(sub.last_sent_at) < mr);
                            if throttled {
                                sub.pending_coalesced
                                    .insert(id.clone(), update.incident.eido.clone());
                            } else {
                                sub.last_sent_at = now;
                                immediate_sends
                                    .push((sub.id.clone(), vec![update.incident.eido.clone()]));
                            }
                        }
                        RequestSubType::Single => {
                            if sub.incident_id.as_deref() != Some(update.incident.incident_id.as_str()) {
                                continue;
                            }
                            if update.incident.closed {
                                // STA-024 section 3.4.2: incident close bypasses maxRate,
                                // sends closing EIDO immediately, then terminates subscription.
                                sub.pending_coalesced.clear();
                                sub.last_sent_at = now;
                                immediate_sends
                                    .push((sub.id.clone(), vec![update.incident.eido.clone()]));
                                to_terminate.push((sub.id.clone(), "incident closed".to_owned()));
                            } else {
                                let throttled = sub
                                    .max_rate
                                    .is_some_and(|mr| now.duration_since(sub.last_sent_at) < mr);
                                if throttled {
                                    sub.pending_coalesced.insert(
                                        update.incident.incident_id.clone(),
                                        update.incident.eido.clone(),
                                    );
                                } else {
                                    sub.last_sent_at = now;
                                    immediate_sends
                                        .push((sub.id.clone(), vec![update.incident.eido.clone()]));
                                }
                            }
                        }
                        RequestSubType::Resource => {}
                    }
                }

                for (sub_id, eidos) in immediate_sends {
                    if !emit_event_notification(&mut sender, &mut pending_txs, &state, &peer_id, &sub_id, eidos).await {
                        break;
                    }
                }
                for (sub_id, reason) in to_terminate {
                    subs.remove(&sub_id);
                    if !send_terminate(&mut sender, &state, &peer_id, &sub_id, &reason).await {
                        break;
                    }
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                let mut expired = Vec::new();
                let mut ready_sends: Vec<(String, Vec<Value>)> = Vec::new();

                for sub in subs.values_mut() {
                    if now >= sub.expires_at {
                        expired.push(sub.id.clone());
                        continue;
                    }
                    // Flush coalesced maxRate updates once maxRate elapses.
                    if !sub.pending_coalesced.is_empty()
                        && sub
                            .max_rate
                            .is_none_or(|mr| now.duration_since(sub.last_sent_at) >= mr)
                    {
                        let batch: Vec<Value> = std::mem::take(&mut sub.pending_coalesced)
                            .into_values()
                            .collect();
                        sub.last_sent_at = now;
                        ready_sends.push((sub.id.clone(), batch));
                        continue;
                    }
                    // Send empty minRate heartbeat if silence exceeded minRate (section 3.4.1).
                    if let Some(min_rate) = sub.min_rate
                        && now.duration_since(sub.last_sent_at) >= min_rate
                    {
                        sub.last_sent_at = now;
                        ready_sends.push((sub.id.clone(), Vec::new()));
                    }
                }

                for (sub_id, eidos) in ready_sends {
                    if !emit_event_notification(&mut sender, &mut pending_txs, &state, &peer_id, &sub_id, eidos).await {
                        break;
                    }
                }

                let mut expired_any = false;
                for sub_id in expired {
                    expired_any = true;
                    subs.remove(&sub_id);
                    let _ = send_terminate(&mut sender, &state, &peer_id, &sub_id, "subscription expired").await;
                }
                // STA-024 section 3.3.1: upon expiration of the last active subscription,
                // the notifier closes the WebSocket.
                if expired_any && had_any_subscription && subs.is_empty() {
                    close_code = 1000;
                    close_reason = "last subscription expired".to_owned();
                    let _ = sender
                        .send(Message::Close(Some(CloseFrame {
                            code: close_code,
                            reason: close_reason.clone().into(),
                        })))
                        .await;
                    break;
                }
            }
        }
    }

    // Section 3.3.1: flush all subscriptions on WebSocket close without notifying.
    subs.clear();
    let mut rec = AuditRecord::new("WebSocketTerminatedLogEvent", Direction::Incoming, &peer_id);
    rec.web_socket_id = Some(ws_id);
    rec.status_code = Some(close_code);
    rec.detail = Some(close_reason);
    state.config.audit_log.record(rec);
}

async fn handle_subscribe(
    req: &SubscribeRequest,
    state: &SharedState,
    peer_id: &str,
    subs: &mut BTreeMap<String, ActiveSub>,
    had_any_subscription: &mut bool,
    pending_txs: &mut BTreeMap<String, PendingTx>,
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
) -> bool {
    {
        let mut rec = AuditRecord::new(
            "SubscriptionRequestedLogEvent",
            Direction::Incoming,
            peer_id,
        );
        rec.query_id = Some(req.request_id.clone());
        rec.subscription_id = req.subscription_id.clone();
        rec.incident_id = req.incident_id.clone();
        state.config.audit_log.record(rec);
    }

    let validated = match req.validate() {
        Ok(v) => v,
        Err((code, msg)) => {
            return send_subscribe_error(sender, state, peer_id, &req.request_id, code, msg).await;
        }
    };

    let now = Instant::now();

    match validated {
        ValidatedSubscribe::Renew {
            request_id,
            subscription_id,
            expires,
        } => {
            let Some(sub) = subs.get_mut(&subscription_id) else {
                return send_subscribe_error(
                    sender,
                    state,
                    peer_id,
                    &request_id,
                    481,
                    "Subscription does not exist".to_owned(),
                )
                .await;
            };
            let granted_expires = expires
                .unwrap_or(DEFAULT_EXPIRES_SECS)
                .min(state.config.max_expires_secs);
            sub.expires_at = now + Duration::from_secs(granted_expires);
            let resp = SubscribeResponse {
                request_id: request_id.clone(),
                subscription_id: Some(subscription_id.clone()),
                qual_filter_eval_period: None,
                min_rate: sub.min_rate.map(|d| d.as_secs()),
                max_rate: sub.max_rate.map(|d| d.as_secs()),
                expires: Some(granted_expires),
                status_code: 200,
                status_text: "OK".to_owned(),
            };
            record_sub_response(state, peer_id, &resp);
            send_notifier_msg(sender, &NotifierMessage::SubscribeResponse(resp)).await
        }
        ValidatedSubscribe::New {
            request_id,
            sub_type,
            incident_id,
            unit_id: _,
            min_rate,
            max_rate,
            expires,
        } => {
            // Check resource/incident existence before allocating a subscription.
            let initial_payload: Option<Vec<Value>> = match sub_type {
                RequestSubType::New => {
                    let active = state.store.active_incidents();
                    Some(active.into_iter().map(|s| s.eido).collect())
                }
                RequestSubType::Single => {
                    let id = incident_id.as_deref().unwrap_or("");
                    match state.store.get_for_single_subscribe(id) {
                        Some(inc) => Some(vec![inc.eido]),
                        None => {
                            return send_subscribe_error(
                                sender,
                                state,
                                peer_id,
                                &request_id,
                                404,
                                "Incident Does Not Exist".to_owned(),
                            )
                            .await;
                        }
                    }
                }
                RequestSubType::Resource => {
                    // Standalone off-incident resource tracking is outside M2's
                    // incident-scoped profile (`docs/GAPS.md`, G-36).
                    return send_subscribe_error(
                        sender,
                        state,
                        peer_id,
                        &request_id,
                        404,
                        "Unit Does Not Exist (resource subscriptions outside current profile)"
                            .to_owned(),
                    )
                    .await;
                }
            };

            let negotiated_min = min_rate.map(|req_min| {
                state
                    .config
                    .min_rate_floor_secs
                    .map_or(req_min, |floor| req_min.max(floor))
            });
            // G-38: notifier may lengthen maxRate period to protect itself (section 3.4.2).
            let negotiated_max = max_rate.map(|req_max| {
                state
                    .config
                    .max_rate_floor_secs
                    .map_or(req_max, |floor| req_max.max(floor))
            });
            let granted_expires = expires
                .unwrap_or(DEFAULT_EXPIRES_SECS)
                .min(state.config.max_expires_secs);

            let sub_id = format!("sub-{}", Uuid::new_v4().simple());
            let resp = SubscribeResponse {
                request_id: request_id.clone(),
                subscription_id: Some(sub_id.clone()),
                qual_filter_eval_period: None,
                min_rate: negotiated_min,
                max_rate: negotiated_max,
                expires: Some(granted_expires),
                status_code: 200,
                status_text: "OK".to_owned(),
            };
            record_sub_response(state, peer_id, &resp);
            if !send_notifier_msg(sender, &NotifierMessage::SubscribeResponse(resp)).await {
                return false;
            }

            let eidos = initial_payload.unwrap_or_default();
            let is_single_already_closed = sub_type == RequestSubType::Single
                && incident_id
                    .as_deref()
                    .and_then(|id| state.store.get(id))
                    .is_some_and(|s| s.closed);

            let mut delivered_new_ids = BTreeSet::new();
            if sub_type == RequestSubType::New {
                for item in &eidos {
                    if let Some(id) = item.get("$id").and_then(Value::as_str) {
                        delivered_new_ids.insert(id.to_owned());
                    }
                }
            }

            // Per section 3.3.1: send immediate notification right after 200 OK
            // (all active incidents or empty [] for "new"; single EIDO for "single").
            if !emit_event_notification(sender, pending_txs, state, peer_id, &sub_id, eidos).await {
                return false;
            }

            // Per section 3.3.1: closed single-incident subscription sends the one
            // final EIDO and makes no further notifications.
            if is_single_already_closed {
                return send_terminate(sender, state, peer_id, &sub_id, "incident already closed")
                    .await;
            }

            *had_any_subscription = true;
            subs.insert(
                sub_id.clone(),
                ActiveSub {
                    id: sub_id,
                    sub_type,
                    incident_id,
                    min_rate: negotiated_min.map(Duration::from_secs),
                    max_rate: negotiated_max.map(Duration::from_secs),
                    expires_at: now + Duration::from_secs(granted_expires),
                    last_sent_at: now,
                    pending_coalesced: BTreeMap::new(),
                    delivered_new_ids,
                },
            );
            true
        }
    }
}

fn record_sub_response(state: &SharedState, peer_id: &str, resp: &SubscribeResponse) {
    let mut rec = AuditRecord::new(
        "SubscriptionRequestedResponseLogEvent",
        Direction::Outgoing,
        peer_id,
    );
    rec.query_id = Some(resp.request_id.clone());
    rec.subscription_id = resp.subscription_id.clone();
    rec.status_code = Some(resp.status_code);
    rec.detail = Some(resp.status_text.clone());
    state.config.audit_log.record(rec);
}

async fn send_subscribe_error(
    sender: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    state: &SharedState,
    peer_id: &str,
    request_id: &str,
    code: u16,
    msg: String,
) -> bool {
    let resp = SubscribeResponse {
        request_id: request_id.to_owned(),
        subscription_id: None,
        qual_filter_eval_period: None,
        min_rate: None,
        max_rate: None,
        expires: None,
        status_code: code,
        status_text: msg,
    };
    record_sub_response(state, peer_id, &resp);
    send_notifier_msg(sender, &NotifierMessage::SubscribeResponse(resp)).await
}
