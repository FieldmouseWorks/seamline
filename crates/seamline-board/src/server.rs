//! Strictly view-only HTTP + SSE server for `seamline-board`.
//!
//! Exposes ONLY `GET` endpoints (`/`, `/api/state`, `/api/events`,
//! `/api/incidents/{source_id}/{tracking_id}/raw`, `/healthz`). Any write
//! method (`POST`, `PUT`, `PATCH`, `DELETE`) is automatically rejected with
//! `405 Method Not Allowed`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::get;
use futures_util::stream::{self, Stream};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::feed::{
    DEFAULT_STALE_AFTER_SECS, SourceFeedConfig, run_feed_supervisor, run_staleness_watchdog,
};
use crate::state::{BoardState, FeedStatus};
use crate::ui::BOARD_HTML;

#[derive(Debug, thiserror::Error)]
pub enum BoardError {
    #[error("failed to bind board listener on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("board requires at least one configured STA-024 source feed")]
    NoSources,
}

#[derive(Debug, Clone)]
pub struct BoardConfig {
    pub bind: SocketAddr,
    pub stale_after_secs: u64,
    pub sources: Vec<SourceFeedConfig>,
}

impl BoardConfig {
    pub fn new(bind: SocketAddr, sources: Vec<SourceFeedConfig>) -> Self {
        Self {
            bind,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            sources,
        }
    }
}

/// Running view-only board instance (HTTP UI + SSE + mTLS STA-024 feed supervisors).
pub struct BoardServer {
    addr: SocketAddr,
    state: BoardState,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl BoardServer {
    pub async fn start(config: BoardConfig) -> Result<Self, BoardError> {
        if config.sources.is_empty() {
            return Err(BoardError::NoSources);
        }

        let listener = TcpListener::bind(config.bind)
            .await
            .map_err(|source| BoardError::Bind {
                addr: config.bind,
                source,
            })?;
        let addr = listener.local_addr().map_err(|source| BoardError::Bind {
            addr: config.bind,
            source,
        })?;

        let state = BoardState::new(&config.sources, config.stale_after_secs);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        // Spawn one supervised STA-024 mTLS subscriber per configured agency feed.
        for src in config.sources {
            let st = state.clone();
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_feed_supervisor(src, st, rx).await;
            }));
        }

        // Spawn staleness watchdog.
        {
            let st = state.clone();
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_staleness_watchdog(st, rx).await;
            }));
        }

        // Spawn strictly read-only Axum HTTP server.
        let router = build_router_with_shutdown(state.clone(), shutdown_rx.clone());
        let mut http_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    while !*http_shutdown.borrow() {
                        if http_shutdown.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        }));

        Ok(Self {
            addr,
            state,
            shutdown_tx,
            tasks,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn state(&self) -> &BoardState {
        &self.state
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

#[derive(Clone)]
struct RouterState {
    board: BoardState,
    shutdown: watch::Receiver<bool>,
}

/// Builds the view-only Axum router (exposed for testing).
pub fn build_router(state: BoardState) -> Router {
    let (_tx, rx) = watch::channel(false);
    build_router_with_shutdown(state, rx)
}

fn build_router_with_shutdown(state: BoardState, shutdown: watch::Receiver<bool>) -> Router {
    Router::new()
        .route("/", get(get_index))
        .route("/api/state", get(get_state))
        .route("/api/events", get(get_events))
        .route(
            "/api/incidents/{source_id}/{tracking_id}/raw",
            get(get_raw_eido),
        )
        .route("/healthz", get(get_healthz))
        .with_state(RouterState {
            board: state,
            shutdown,
        })
}

async fn get_index() -> Response {
    let mut resp = Html(BOARD_HTML).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    resp
}

async fn get_state(State(rs): State<RouterState>) -> Response {
    let snap = rs.board.snapshot().await;
    let mut resp = Json(snap).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    resp
}

async fn get_raw_eido(
    State(rs): State<RouterState>,
    Path((source_id, tracking_id)): Path<(String, String)>,
) -> Response {
    match rs.board.raw_eido(&source_id, &tracking_id).await {
        Some(eido) => {
            let mut resp = Json(eido).into_response();
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, max-age=0"),
            );
            resp
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "incident not found on board" })),
        )
            .into_response(),
    }
}

async fn get_healthz(State(rs): State<RouterState>) -> impl IntoResponse {
    let snap = rs.board.snapshot().await;
    let live = snap
        .feeds
        .iter()
        .filter(|f| f.status == FeedStatus::Live)
        .count();
    let stale = snap
        .feeds
        .iter()
        .filter(|f| f.status == FeedStatus::Stale)
        .count();
    let disconnected = snap
        .feeds
        .iter()
        .filter(|f| f.status == FeedStatus::Disconnected)
        .count();
    Json(json!({
        "ok": true,
        "view_only": true,
        "feeds_total": snap.feeds.len(),
        "feeds_live": live,
        "feeds_stale": stale,
        "feeds_disconnected": disconnected,
        "incidents_total": snap.incidents.len(),
    }))
}

async fn get_events(
    State(rs): State<RouterState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = rs.board.subscribe_changes();
    let shutdown = rs.shutdown;
    // Push an immediate initial snapshot, then push a fresh snapshot on every state change,
    // ending cleanly when the server shuts down so open browser tabs never stall shutdown.
    let stream = stream::unfold(
        (rs.board, rx, shutdown, true),
        |(state, mut rx, mut shutdown, first)| async move {
            if *shutdown.borrow() {
                return None;
            }
            if first {
                let snap = state.snapshot().await;
                let payload = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned());
                return Some((
                    Ok(Event::default().event("snapshot").data(payload)),
                    (state, rx, shutdown, false),
                ));
            }

            tokio::select! {
                _ = shutdown.changed() => None,
                msg = rx.recv() => match msg {
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let snap = state.snapshot().await;
                        let payload = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned());
                        Some((
                            Ok(Event::default().event("snapshot").data(payload)),
                            (state, rx, shutdown, false),
                        ))
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
                }
            }
        },
    );

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}
