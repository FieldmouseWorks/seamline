//! Explicit TLS 1.3 mTLS `SIX` v0.1 HTTP server supporting both
//! [`ServerMode::Direct`] (atomic file feeds + optional verified details) and
//! [`ServerMode::Exchange`] (durable conditional `PUT /six/v1/feeds/{feed}`).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH,
    IF_NONE_MATCH, VARY,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use seamline_check::six::{SixDocumentKind, check_expected};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::config::{ConfigError, FeedConfig, ServerMode, SixConfig};
use crate::http::codec::{
    BoundedBodyError, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_DETAIL_BYTES,
    MAX_DECOMPRESSED_FEED_BYTES, SelectedEncoding, gzip_deterministic, gzip_etag, identity_etag,
    negotiate_encoding, parse_content_encoding, parse_etag_list, problem_response,
    read_bounded_stream,
};
use crate::http::exchange::{ExchangeError, ExchangeStore, PutOutcome};
use crate::http::tls::{TlsError, build_tls13_server_config, leaf_fingerprint_sha256};
use crate::model::{
    Capabilities, Discovery, FeedKind, FeedSummary, IncidentDetail, IncidentFeed, Limits, Role,
};
use crate::storage::{StorageError, read_bounded_file};

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("failed to bind SIX HTTPS server on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

/// Maximum time a client has to complete TLS 1.3 mTLS negotiation before the
/// server closes the socket.
const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Verified full leaf certificate DER SHA-256 hex fingerprint attached to every
/// incoming TLS 1.3 connection.
#[derive(Clone, Debug)]
struct PeerFingerprint(String);

struct SharedState {
    config: SixConfig,
    mode: ServerMode,
    server_publisher: String,
    server_agency: String,
    exchange: Option<ExchangeStore>,
}

/// Running `SIX` v0.1 explicit TLS 1.3 mTLS HTTP server.
pub struct SixServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    tls_acceptor: TlsAcceptor,
    app: Router,
}

impl SixServer {
    /// Binds the TCP socket, builds the TLS 1.3 mTLS acceptor, and (in exchange
    /// mode) opens the durable locked [`ExchangeStore`].
    pub async fn bind(config: SixConfig) -> Result<Self, ServerError> {
        let srv = config.require_server()?.clone();
        let tls_cfg = config.require_tls()?.clone();
        let rustls_cfg = build_tls13_server_config(&tls_cfg)?;
        let tls_acceptor = TlsAcceptor::from(rustls_cfg);

        let exchange = match srv.mode {
            ServerMode::Direct => None,
            ServerMode::Exchange => {
                let state_dir = config.require_state_dir()?;
                Some(ExchangeStore::open(state_dir, &config)?)
            }
        };

        let listener = TcpListener::bind(srv.listen)
            .await
            .map_err(|source| ServerError::Bind {
                addr: srv.listen,
                source,
            })?;
        let local_addr = listener.local_addr().map_err(|source| ServerError::Bind {
            addr: srv.listen,
            source,
        })?;

        let shared = Arc::new(SharedState {
            config,
            mode: srv.mode,
            server_publisher: srv.publisher,
            server_agency: srv.agency,
            exchange,
        });

        let app = Router::new()
            .route("/six/v1", get(handle_discovery))
            .route(
                "/six/v1/feeds/{feed}",
                get(handle_get_feed).put(handle_put_feed),
            )
            .route(
                "/six/v1/feeds/{feed}/incidents/{id}",
                get(handle_get_detail),
            )
            .with_state(shared);

        Ok(Self {
            listener,
            local_addr,
            tls_acceptor,
            app,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Runs the TLS 1.3 accept loop until `shutdown` resolves, then gracefully
    /// shuts down active HTTP/1.1 keep-alive connections and waits for all
    /// connection tasks to release shared state (including the exchange lock)
    /// before returning.
    pub async fn serve(
        self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServerError> {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let mut connections = tokio::task::JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = connections.join_next(), if !connections.is_empty() => {}
                accepted = self.listener.accept() => {
                    let (tcp_stream, _) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    };
                    let acceptor = self.tls_acceptor.clone();
                    let router = self.app.clone();
                    let mut conn_shutdown = shutdown_rx.clone();
                    connections.spawn(async move {
                        let tls_stream = tokio::select! {
                            _ = conn_shutdown.changed() => return,
                            res = tokio::time::timeout(
                                TLS_HANDSHAKE_TIMEOUT,
                                acceptor.accept(tcp_stream),
                            ) => match res {
                                Ok(Ok(stream)) => stream,
                                _ => return,
                            },
                        };
                        let Some(leaf_der) = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                        else {
                            // Never process a connection without a verified leaf cert.
                            return;
                        };
                        let fp = leaf_fingerprint_sha256(leaf_der.as_ref());

                        let io = TokioIo::new(tls_stream);
                        let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                            let mut router = router.clone();
                            req.extensions_mut().insert(PeerFingerprint(fp.clone()));
                            async move { router.call(req).await }
                        });

                        let conn = http1::Builder::new().serve_connection(io, service);
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = &mut conn => {}
                            _ = conn_shutdown.changed() => {
                                conn.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_secs(2),
                                    &mut conn,
                                )
                                .await;
                            }
                        }
                    });
                }
            }
        }
        let _ = shutdown_tx.send(true);
        while connections.join_next().await.is_some() {}
        Ok(())
    }
}

fn can_read(feed_cfg: &FeedConfig, peer_fp: &str) -> bool {
    feed_cfg.read_sha256.iter().any(|fp| fp == peer_fp)
}

async fn handle_discovery(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerFingerprint>,
    headers: HeaderMap,
) -> Response {
    let selected = match negotiate_encoding(&headers) {
        Ok(enc) => enc,
        Err(msg) => {
            return problem_response(
                StatusCode::NOT_ACCEPTABLE,
                "not-acceptable",
                "Not Acceptable",
                msg,
            );
        }
    };

    let mut feeds = Vec::new();
    let mut any_detail = false;
    let mut any_fleet = false;
    let mut has_roster = false;
    let mut has_obs = false;

    for (slug, cfg) in &state.config.feeds {
        if !can_read(cfg, &peer.0) {
            continue;
        }
        if state.mode == ServerMode::Direct && cfg.details_dir.is_some() {
            any_detail = true;
        }
        if cfg.kind == FeedKind::Resources {
            any_fleet = true;
        }
        match cfg.mode {
            Some(crate::model::SourceMode::Roster) => has_roster = true,
            Some(crate::model::SourceMode::Observations) => has_obs = true,
            None => {}
        }
        feeds.push(FeedSummary {
            id: slug.clone(),
            kind: cfg.kind,
            mode: cfg.mode,
            href: format!("/six/v1/feeds/{slug}"),
        });
    }

    let roles = match state.mode {
        ServerMode::Exchange => vec![Role::Exchange],
        ServerMode::Direct => {
            let mut r = Vec::new();
            if has_roster {
                r.push(Role::RosterPublisher);
            }
            if has_obs || r.is_empty() {
                r.push(Role::ObservationExporter);
            }
            r
        }
    };

    let discovery = Discovery {
        versions: vec!["0.1".into()],
        publisher: state.server_publisher.clone(),
        agency: state.server_agency.clone(),
        roles,
        capabilities: Some(Capabilities {
            detail: Some(state.mode == ServerMode::Direct && any_detail),
            long_poll: Some(false),
            max_wait_seconds: None,
            gzip: Some(true),
            eido_export: Some(false),
            fleet_feeds: Some(any_fleet),
            exchange_put: Some(state.mode == ServerMode::Exchange),
        }),
        limits: Some(Limits {
            max_compressed_bytes: Some(MAX_COMPRESSED_BYTES),
            max_decompressed_bytes: Some(MAX_DECOMPRESSED_FEED_BYTES),
            recommended_poll_seconds: Some(state.config.receiver.poll_seconds),
        }),
        registries: Default::default(),
        extensions: vec![],
        feeds,
        extensions_data: Default::default(),
    };

    let identity_bytes = match serde_json::to_vec(&discovery) {
        Ok(b) => b,
        Err(err) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "Internal Server Error",
                err.to_string(),
            );
        }
    };
    serve_negotiated_representation(&headers, selected, &identity_bytes)
}

async fn handle_get_feed(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerFingerprint>,
    AxumPath(slug): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(feed_cfg) = state.config.feeds.get(&slug) else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "feed-not-found",
            "Feed Not Found",
            format!("feed {slug:?} is not available"),
        );
    };
    if !can_read(feed_cfg, &peer.0) {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            format!("client certificate is not authorized to read feed {slug:?}"),
        );
    }

    let selected = match negotiate_encoding(&headers) {
        Ok(enc) => enc,
        Err(msg) => {
            return problem_response(
                StatusCode::NOT_ACCEPTABLE,
                "not-acceptable",
                "Not Acceptable",
                msg,
            );
        }
    };

    match state.mode {
        ServerMode::Exchange => {
            let Some(exchange) = &state.exchange else {
                return problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal-error",
                    "Internal Server Error",
                    "exchange store unavailable",
                );
            };
            let Some(stored) = exchange.get(&slug) else {
                return problem_response(
                    StatusCode::NOT_FOUND,
                    "feed-not-initialized",
                    "Feed Not Found",
                    format!("feed {slug:?} has not been published yet"),
                );
            };
            let precomputed = match selected {
                SelectedEncoding::Identity => {
                    (&stored.identity_bytes[..], stored.identity_etag.as_str())
                }
                SelectedEncoding::Gzip => (&stored.gzip_bytes[..], stored.gzip_etag.as_str()),
            };
            serve_precomputed(&headers, selected, precomputed.0, precomputed.1)
        }
        ServerMode::Direct => {
            let Some(path) = feed_cfg.file.as_deref() else {
                return problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "misconfigured-feed",
                    "Internal Server Error",
                    "direct feed has no file path configured",
                );
            };
            let raw_bytes = match read_bounded_file(path, MAX_DECOMPRESSED_FEED_BYTES) {
                Ok(b) => b,
                Err(StorageError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    return problem_response(
                        StatusCode::NOT_FOUND,
                        "feed-not-initialized",
                        "Feed Not Found",
                        format!("feed {slug:?} has not been published yet"),
                    );
                }
                Err(err) => {
                    return problem_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "feed-read-failed",
                        "Internal Server Error",
                        err.to_string(),
                    );
                }
            };
            if let Err(resp) = validate_direct_feed_bytes(&raw_bytes, &slug, feed_cfg) {
                return resp;
            }
            serve_negotiated_representation(&headers, selected, &raw_bytes)
        }
    }
}

async fn handle_get_detail(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerFingerprint>,
    AxumPath((slug, incident_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if state.mode == ServerMode::Exchange {
        return problem_response(
            StatusCode::NOT_FOUND,
            "detail-unsupported",
            "Not Found",
            "hosted exchange does not serve separate incident detail documents",
        );
    }

    let Some(feed_cfg) = state.config.feeds.get(&slug) else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "feed-not-found",
            "Feed Not Found",
            format!("feed {slug:?} is not available"),
        );
    };
    if !can_read(feed_cfg, &peer.0) {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            format!("client certificate is not authorized to read feed {slug:?}"),
        );
    }
    let Some(details_dir) = feed_cfg.details_dir.as_deref() else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "detail-unsupported",
            "Not Found",
            format!("detail endpoint is not enabled for feed {slug:?}"),
        );
    };
    if !is_safe_path_segment(&incident_id) {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "invalid-incident-id",
            "Bad Request",
            "invalid incident identifier",
        );
    }

    let selected = match negotiate_encoding(&headers) {
        Ok(enc) => enc,
        Err(msg) => {
            return problem_response(
                StatusCode::NOT_ACCEPTABLE,
                "not-acceptable",
                "Not Acceptable",
                msg,
            );
        }
    };

    // Always verify against the current authorized roster FIRST so vanished or
    // superseded details can never be served from disk.
    let Some(feed_path) = feed_cfg.file.as_deref() else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "misconfigured-feed",
            "Internal Server Error",
            "direct feed has no file path configured",
        );
    };
    let feed_bytes = match read_bounded_file(feed_path, MAX_DECOMPRESSED_FEED_BYTES) {
        Ok(b) => b,
        Err(_) => {
            return problem_response(
                StatusCode::NOT_FOUND,
                "incident-not-found",
                "Not Found",
                "current feed roster is unavailable",
            );
        }
    };
    let roster_feed = match parse_and_verify_direct_incident_feed(&feed_bytes, &slug, feed_cfg) {
        Ok(f) => f,
        Err(resp) => return resp,
    };
    let Some(roster_inc) = roster_feed.incidents.iter().find(|i| i.id == incident_id) else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "incident-not-found",
            "Not Found",
            format!("incident {incident_id:?} is not present in current feed {slug:?}"),
        );
    };

    let detail_path = details_dir.join(format!("{incident_id}.json"));
    let detail_bytes = match read_bounded_file(&detail_path, MAX_DECOMPRESSED_DETAIL_BYTES) {
        Ok(b) => b,
        Err(StorageError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return problem_response(
                StatusCode::NOT_FOUND,
                "detail-not-found",
                "Not Found",
                format!("no detail document available for incident {incident_id:?}"),
            );
        }
        Err(err) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "detail-read-failed",
                "Internal Server Error",
                err.to_string(),
            );
        }
    };

    let raw_val: serde_json::Value = match serde_json::from_slice(&detail_bytes) {
        Ok(v) => v,
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid-detail",
                "Internal Server Error",
                "detail document on disk is not valid JSON",
            );
        }
    };
    let report = check_expected(
        SixDocumentKind::IncidentDetail,
        Some(detail_bytes.len()),
        &raw_val,
    );
    if !report.passed() {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-detail",
            "Internal Server Error",
            "detail document on disk failed SIX validation",
        );
    }
    let detail: IncidentDetail = match serde_json::from_value(raw_val) {
        Ok(d) => d,
        Err(_) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid-detail",
                "Internal Server Error",
                "detail document on disk failed typed decode",
            );
        }
    };
    if let Err(err) = feed_cfg.policy.verify_detail(&detail) {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "policy-mismatch",
            "Internal Server Error",
            err.to_string(),
        );
    }

    // Enforce exact roster identity and revision binding so stale detail files
    // are never served for a newer roster revision.
    let binding_ok = detail.publisher == roster_feed.publisher
        && detail.feed == slug
        && detail.id == incident_id
        && detail.revision == roster_inc.revision
        && roster_inc
            .detail_revision
            .is_none_or(|dr| detail.detail_revision == dr);
    if !binding_ok {
        return problem_response(
            StatusCode::NOT_FOUND,
            "detail-superseded",
            "Not Found",
            "detail document does not match current authorized roster revision",
        );
    }

    serve_negotiated_representation(&headers, selected, &detail_bytes)
}

async fn handle_put_feed(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerFingerprint>,
    AxumPath(slug): AxumPath<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if state.mode == ServerMode::Direct {
        let mut resp = problem_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "method-not-allowed",
            "Method Not Allowed",
            "PUT is only enabled in exchange server mode",
        );
        resp.headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET"));
        return resp;
    }

    let Some(exchange) = &state.exchange else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal Server Error",
            "exchange store unavailable",
        );
    };
    let Some(feed_cfg) = state.config.feeds.get(&slug) else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "feed-not-found",
            "Feed Not Found",
            format!("feed {slug:?} is not configured on this exchange"),
        );
    };

    // Identity-only PUT (RFC 9110 §9.3.4: preserve exact submitted bytes).
    match parse_content_encoding(&headers) {
        Ok(SelectedEncoding::Identity) => {}
        Ok(SelectedEncoding::Gzip) => {
            return problem_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported-content-encoding",
                "Unsupported Media Type",
                "PUT requires uncompressed identity-coded JSON",
            );
        }
        Err(err) => {
            return problem_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported-content-encoding",
                "Unsupported Media Type",
                err.to_string(),
            );
        }
    }

    if !is_json_content_type(&headers) {
        return problem_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported-media-type",
            "Unsupported Media Type",
            "PUT requires Content-Type: application/json",
        );
    }

    let if_none_match = match parse_etag_list(&headers, &IF_NONE_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-precondition",
                "Bad Request",
                msg,
            );
        }
    };
    let if_match = match parse_etag_list(&headers, &IF_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-precondition",
                "Bad Request",
                msg,
            );
        }
    };

    let declared_len = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let raw_bytes = match read_bounded_stream(
        body.into_data_stream(),
        SelectedEncoding::Identity,
        declared_len,
        MAX_COMPRESSED_BYTES,
        MAX_DECOMPRESSED_FEED_BYTES,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(BoundedBodyError::DecompressedTooLarge { limit })
        | Err(BoundedBodyError::CompressedTooLarge { limit }) => {
            return problem_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload-too-large",
                "Payload Too Large",
                format!("PUT payload exceeds {limit} byte ceiling"),
            );
        }
        Err(err) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "body-read-error",
                "Bad Request",
                err.to_string(),
            );
        }
    };

    match exchange
        .put_feed(&slug, feed_cfg, &peer.0, raw_bytes, if_none_match, if_match)
        .await
    {
        Ok(PutOutcome::Created { etag }) => put_success_response(StatusCode::CREATED, &etag),
        Ok(PutOutcome::Replaced { etag }) => put_success_response(StatusCode::OK, &etag),
        Err(ExchangeError::DegradedNeedsRecovery) => problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "recovery-required",
            "Service Unavailable",
            "exchange store requires operator recovery after directory fsync failure",
        ),
        Err(ExchangeError::UnknownFeed(msg)) => {
            problem_response(StatusCode::NOT_FOUND, "feed-not-found", "Not Found", msg)
        }
        Err(ExchangeError::Forbidden(msg)) => {
            problem_response(StatusCode::FORBIDDEN, "forbidden", "Forbidden", msg)
        }
        Err(ExchangeError::PreconditionRequired(msg)) => problem_response(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition-required",
            "Precondition Required",
            msg,
        ),
        Err(ExchangeError::BadRequest(msg)) => {
            problem_response(StatusCode::BAD_REQUEST, "bad-request", "Bad Request", msg)
        }
        Err(ExchangeError::PreconditionFailed(msg)) => problem_response(
            StatusCode::PRECONDITION_FAILED,
            "precondition-failed",
            "Precondition Failed",
            msg,
        ),
        Err(ExchangeError::Conflict(msg)) => {
            problem_response(StatusCode::CONFLICT, "conflict", "Conflict", msg)
        }
        Err(ExchangeError::Unprocessable(msg)) => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation-failed",
            "Unprocessable Entity",
            msg,
        ),
        Err(ExchangeError::Storage(err)) => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage-error",
            "Internal Server Error",
            err.to_string(),
        ),
    }
}

fn put_success_response(status: StatusCode, etag: &str) -> Response {
    let mut headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(etag) {
        headers.insert(ETAG, hv);
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    (status, headers).into_response()
}

fn serve_negotiated_representation(
    req_headers: &HeaderMap,
    selected: SelectedEncoding,
    identity_bytes: &[u8],
) -> Response {
    match selected {
        SelectedEncoding::Identity => {
            let etag = identity_etag(identity_bytes);
            serve_precomputed(
                req_headers,
                SelectedEncoding::Identity,
                identity_bytes,
                &etag,
            )
        }
        SelectedEncoding::Gzip => {
            let gz_bytes = match gzip_deterministic(identity_bytes) {
                Ok(b) => b,
                Err(err) => {
                    return problem_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "compression-failed",
                        "Internal Server Error",
                        err.to_string(),
                    );
                }
            };
            let etag = gzip_etag(&gz_bytes);
            serve_precomputed(req_headers, SelectedEncoding::Gzip, &gz_bytes, &etag)
        }
    }
}

fn serve_precomputed(
    req_headers: &HeaderMap,
    selected: SelectedEncoding,
    body_bytes: &[u8],
    strong_etag: &str,
) -> Response {
    // RFC 9110 §13.1.1 & §13.2.2: evaluate strong If-Match BEFORE weak If-None-Match.
    let im = match parse_etag_list(req_headers, &IF_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-if-match",
                "Bad Request",
                msg,
            );
        }
    };
    if let Some(cond) = im
        && !cond.matches_strong(strong_etag)
    {
        return problem_response(
            StatusCode::PRECONDITION_FAILED,
            "precondition-failed",
            "Precondition Failed",
            "If-Match does not strongly match current representation ETag",
        );
    }

    let inm = match parse_etag_list(req_headers, &IF_NONE_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-if-none-match",
                "Bad Request",
                msg,
            );
        }
    };

    let mut resp_headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(strong_etag) {
        resp_headers.insert(ETAG, hv);
    }
    resp_headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));

    if let Some(cond) = inm
        && cond.matches_weak(strong_etag)
    {
        return (StatusCode::NOT_MODIFIED, resp_headers).into_response();
    }

    resp_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    if selected == SelectedEncoding::Gzip {
        resp_headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    (StatusCode::OK, resp_headers, body_bytes.to_vec()).into_response()
}

fn validate_direct_feed_bytes(
    raw_bytes: &[u8],
    slug: &str,
    feed_cfg: &FeedConfig,
) -> Result<(), Response> {
    match feed_cfg.kind {
        FeedKind::Incidents => {
            let _ = parse_and_verify_direct_incident_feed(raw_bytes, slug, feed_cfg)?;
            Ok(())
        }
        FeedKind::Resources => {
            let raw_val: serde_json::Value = serde_json::from_slice(raw_bytes).map_err(|_| {
                problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid-feed",
                    "Internal Server Error",
                    "resource feed file on disk is not valid JSON",
                )
            })?;
            let report = check_expected(
                SixDocumentKind::ResourceFeed,
                Some(raw_bytes.len()),
                &raw_val,
            );
            if !report.passed() {
                return Err(problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid-feed",
                    "Internal Server Error",
                    "resource feed file on disk failed SIX validation",
                ));
            }
            if raw_val["publisher"].as_str() != Some(feed_cfg.publisher.as_str())
                || raw_val["agency"].as_str() != Some(feed_cfg.agency.as_str())
                || raw_val["feed"].as_str() != Some(slug)
            {
                return Err(problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "feed-identity-mismatch",
                    "Internal Server Error",
                    "resource feed identity on disk does not match configuration",
                ));
            }
            Ok(())
        }
    }
}

fn parse_and_verify_direct_incident_feed(
    raw_bytes: &[u8],
    slug: &str,
    feed_cfg: &FeedConfig,
) -> Result<IncidentFeed, Response> {
    let raw_val: serde_json::Value = serde_json::from_slice(raw_bytes).map_err(|_| {
        problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-feed",
            "Internal Server Error",
            "feed file on disk is not valid JSON",
        )
    })?;
    let report = check_expected(
        SixDocumentKind::IncidentFeed,
        Some(raw_bytes.len()),
        &raw_val,
    );
    if !report.passed() {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-feed",
            "Internal Server Error",
            "feed file on disk failed SIX validation",
        ));
    }
    let typed: IncidentFeed = serde_json::from_value(raw_val).map_err(|_| {
        problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-feed",
            "Internal Server Error",
            "feed file on disk failed typed decode",
        )
    })?;
    if typed.publisher != feed_cfg.publisher
        || typed.agency != feed_cfg.agency
        || typed.feed != slug
    {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "feed-identity-mismatch",
            "Internal Server Error",
            "feed identity on disk does not match configured publisher/agency/feed",
        ));
    }
    if let Err(err) = feed_cfg.policy.verify_feed(&typed) {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "policy-mismatch",
            "Internal Server Error",
            err.to_string(),
        ));
    }
    Ok(typed)
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

fn is_safe_path_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains('\0')
        && !Path::new(seg).is_absolute()
}
