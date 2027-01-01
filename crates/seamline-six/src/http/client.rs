//! Explicit TLS 1.3 mTLS `SIX` v0.1 HTTPS client (`pull`, `Prefer: wait`,
//! conditional `push`, optional Direct `/eido`, and injectable PKI reload).

use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::http::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH,
    IF_NONE_MATCH,
};
use axum::http::{HeaderMap, HeaderValue};
use futures_util::stream;
use reqwest::StatusCode;
use seamline_check::six::{SixDocumentKind, check_expected};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::watch;
use uuid::Uuid;

use crate::config::TlsConfig;
use crate::http::codec::{
    BoundedBodyError, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_DETAIL_BYTES,
    MAX_DECOMPRESSED_FEED_BYTES, parse_content_encoding, read_bounded_stream,
};
use crate::http::tls::{
    ClientCredentials, ReloadError, TlsError, build_tls13_reqwest_client_from_credentials,
};
use crate::model::{
    Discovery, IncidentDetail, IncidentFeed, ResourceFeed, SixParseError, parse_discovery,
    parse_incident_detail, parse_incident_feed, parse_resource_feed,
};
use crate::policy::{DisclosurePolicy, PolicyViolation};

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const WAIT_TIMEOUT_MARGIN: Duration = Duration::from_secs(15);

#[derive(Debug, Error)]
pub enum ClientError {
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("remote URL {0:?} must use https://")]
    InsecureUrl(String),
    #[error("client credentials are required")]
    MissingCredentials,
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("bounded body read/decode error: {0}")]
    Body(#[from] BoundedBodyError),
    #[error(transparent)]
    Parse(#[from] SixParseError),
    #[error(transparent)]
    Policy(#[from] PolicyViolation),
    #[error("invalid push preconditions: {0}")]
    InvalidPush(String),
    #[error("response identity mismatch: {0}")]
    IdentityMismatch(String),
    #[error("client TLS credentials or trust roots were reloaded while request was in flight")]
    CredentialsReloaded,
    #[error("server returned HTTP {status}: {detail}")]
    HttpStatus { status: u16, detail: String },
}

/// Conditional precondition for `PUT /six/v1/feeds/{feed}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutPrecondition {
    /// Initial feed creation (`If-None-Match: *`).
    Create,
    /// Conditional replacement (`If-Match: "<strong-identity-etag>"`).
    IfMatch(String),
}

/// Options for [`SixClient::fetch_feed_with_options`].
#[derive(Debug, Clone, Default)]
pub struct FetchFeedOptions<'a> {
    pub if_none_match: Option<&'a str>,
    pub prefer_identity: bool,
    /// Optional RFC 7240 `Prefer: wait=<seconds>` long-poll wait request.
    pub prefer_wait_seconds: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum FetchFeedResponse {
    NotModified {
        etag: Option<String>,
        preference_applied: Option<String>,
    },
    Incidents {
        etag: Option<String>,
        preference_applied: Option<String>,
        raw_bytes: Vec<u8>,
        raw_json: Value,
        feed: Box<IncidentFeed>,
    },
    Resources {
        etag: Option<String>,
        preference_applied: Option<String>,
        raw_bytes: Vec<u8>,
        raw_json: Value,
        feed: Box<ResourceFeed>,
    },
}

impl FetchFeedResponse {
    pub fn preference_applied(&self) -> Option<&str> {
        match self {
            Self::NotModified {
                preference_applied, ..
            }
            | Self::Incidents {
                preference_applied, ..
            }
            | Self::Resources {
                preference_applied, ..
            } => preference_applied.as_deref(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum FetchDetailResponse {
    NotModified {
        etag: Option<String>,
    },
    Ok {
        etag: Option<String>,
        raw_bytes: Vec<u8>,
        raw_json: Value,
        detail: Box<IncidentDetail>,
    },
}

#[derive(Debug, Clone)]
pub enum FetchEidoResponse {
    NotModified {
        etag: Option<String>,
    },
    Ok {
        etag: Option<String>,
        content_type: Option<String>,
        raw_bytes: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushResult {
    pub created: bool,
    pub etag: String,
}

/// Atomic credential/trust-store reload handle for a running [`SixClient`].
/// Replacing credentials builds a fresh TLS 1.3 `reqwest::Client` first,
/// swaps it atomically, and notifies any in-flight requests so long-polls
/// running under withdrawn trust are cancelled immediately.
#[derive(Clone)]
pub struct ClientReloadHandle {
    http: Arc<RwLock<Arc<reqwest::Client>>>,
    epoch_tx: Arc<watch::Sender<u64>>,
}

impl ClientReloadHandle {
    pub fn epoch(&self) -> u64 {
        *self.epoch_tx.borrow()
    }

    /// Validates and atomically installs replacement [`ClientCredentials`],
    /// returning the new monotonic client credential epoch and cancelling any
    /// outstanding requests running under the previous trust roots. Failed
    /// reloads leave the previous valid client untouched.
    pub fn reload(&self, creds: ClientCredentials) -> Result<u64, ReloadError> {
        let next_client =
            build_tls13_reqwest_client_from_credentials(&creds, None).map_err(|err| match err {
                TlsError::EmptyRoots => ReloadError::InvalidTrustStore,
                _ => ReloadError::InvalidCredentials,
            })?;
        let mut guard = self.http.write().map_err(|_| ReloadError::Unavailable)?;
        *guard = Arc::new(next_client);
        let next_epoch = (*self.epoch_tx.borrow()).saturating_add(1);
        self.epoch_tx.send_replace(next_epoch);
        Ok(next_epoch)
    }

    /// Convenience PEM-based atomic reload.
    pub fn reload_pem(&self, tls: &TlsConfig) -> Result<u64, ReloadError> {
        let creds = ClientCredentials::from_pem(tls).map_err(|err| match err {
            TlsError::EmptyRoots => ReloadError::InvalidTrustStore,
            _ => ReloadError::InvalidCredentials,
        })?;
        self.reload(creds)
    }
}

/// Builder for [`SixClient`] supporting injected [`ClientCredentials`].
pub struct SixClientBuilder {
    base_url: String,
    credentials: Option<ClientCredentials>,
}

impl SixClientBuilder {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            credentials: None,
        }
    }

    pub fn with_credentials(mut self, credentials: ClientCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    pub fn with_pem_tls(mut self, tls: &TlsConfig) -> Result<Self, ClientError> {
        self.credentials = Some(ClientCredentials::from_pem(tls)?);
        Ok(self)
    }

    pub fn build(self) -> Result<SixClient, ClientError> {
        let trimmed = self.base_url.trim_end_matches('/').to_owned();
        if !trimmed.starts_with("https://") {
            return Err(ClientError::InsecureUrl(trimmed));
        }
        let creds = self.credentials.ok_or(ClientError::MissingCredentials)?;
        // Per-request timeouts are set explicitly on each request so long-poll
        // waits are not truncated by a static 15s client-level timeout.
        let client = build_tls13_reqwest_client_from_credentials(&creds, None)?;
        let (epoch_tx, _) = watch::channel(1u64);
        Ok(SixClient {
            base_url: trimmed,
            http: Arc::new(RwLock::new(Arc::new(client))),
            epoch_tx: Arc::new(epoch_tx),
        })
    }
}

/// Strict TLS 1.3 mTLS HTTP client for `SIX` v0.1 (`GET`, `Prefer: wait`,
/// optional Direct `/eido`, and conditional `PUT`).
pub struct SixClient {
    base_url: String,
    http: Arc<RwLock<Arc<reqwest::Client>>>,
    epoch_tx: Arc<watch::Sender<u64>>,
}

impl SixClient {
    /// Starts a builder accepting injected [`ClientCredentials`].
    pub fn builder(base_url: impl Into<String>) -> SixClientBuilder {
        SixClientBuilder::new(base_url)
    }

    /// PEM-based convenience constructor preserving Phase 2 call sites.
    pub fn new(base_url: impl Into<String>, tls: &TlsConfig) -> Result<Self, ClientError> {
        Self::builder(base_url).with_pem_tls(tls)?.build()
    }

    /// Returns a cloneable [`ClientReloadHandle`] for atomic credential/trust rotation.
    pub fn reload_handle(&self) -> ClientReloadHandle {
        ClientReloadHandle {
            http: self.http.clone(),
            epoch_tx: self.epoch_tx.clone(),
        }
    }

    fn current_http(&self) -> Arc<reqwest::Client> {
        self.http
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    /// Executes an async HTTP request bound to the current credential/trust
    /// epoch. If [`ClientReloadHandle::reload`] rotates trust roots while the
    /// request (including a suspended `Prefer: wait` long-poll) is in flight,
    /// the request is cancelled immediately and never returns a response
    /// accepted under withdrawn trust.
    async fn run_under_epoch<T, F, Fut>(&self, f: F) -> Result<T, ClientError>
    where
        F: FnOnce(Arc<reqwest::Client>) -> Fut,
        Fut: std::future::Future<Output = Result<T, ClientError>>,
    {
        let mut epoch_rx = self.epoch_tx.subscribe();
        let start_epoch = *epoch_rx.borrow_and_update();
        let http = self.current_http();
        let fut = f(http);
        tokio::pin!(fut);
        let result = tokio::select! {
            biased;
            _ = epoch_rx.changed() => {
                return Err(ClientError::CredentialsReloaded);
            }
            res = &mut fut => res?,
        };
        if *self.epoch_tx.borrow() != start_epoch {
            return Err(ClientError::CredentialsReloaded);
        }
        Ok(result)
    }

    /// Fetches and validates `GET /six/v1`.
    pub async fn fetch_discovery(&self) -> Result<Discovery, ClientError> {
        let url = format!("{}/six/v1", self.base_url);
        self.run_under_epoch(|http| async move {
            let resp = http
                .get(&url)
                .timeout(DEFAULT_REQUEST_TIMEOUT)
                .header(ACCEPT, "application/json")
                .header(ACCEPT_ENCODING, "gzip, identity")
                .send()
                .await?;
            let bytes =
                read_reqwest_bounded(resp, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_DETAIL_BYTES)
                    .await?;
            let (_, disc) = parse_discovery(&bytes)?;
            Ok(disc)
        })
        .await
    }

    /// Fetches `GET /six/v1/feeds/{feed}` with optional `If-None-Match` and
    /// identity-vs-gzip preference (preserving Phase 2 convenience signature).
    pub async fn fetch_feed(
        &self,
        feed: &str,
        if_none_match: Option<&str>,
        prefer_identity: bool,
    ) -> Result<FetchFeedResponse, ClientError> {
        self.fetch_feed_with_options(
            feed,
            FetchFeedOptions {
                if_none_match,
                prefer_identity,
                prefer_wait_seconds: None,
            },
        )
        .await
    }

    /// Fetches `GET /six/v1/feeds/{feed}` with full conditional, encoding, and
    /// RFC 7240 `Prefer: wait` long-poll options. Uses a request-specific
    /// timeout covering `wait + transport margin` so long-poll requests are
    /// never truncated by the ordinary 15s timeout, and cancels immediately if
    /// [`ClientReloadHandle::reload`] rotates client trust roots mid-wait.
    pub async fn fetch_feed_with_options(
        &self,
        feed: &str,
        opts: FetchFeedOptions<'_>,
    ) -> Result<FetchFeedResponse, ClientError> {
        let url = format!("{}/six/v1/feeds/{feed}", self.base_url);
        let feed_owned = feed.to_owned();
        let inm_owned = opts.if_none_match.map(str::to_owned);
        let prefer_identity = opts.prefer_identity;
        let prefer_wait_seconds = opts.prefer_wait_seconds;
        let req_timeout = match prefer_wait_seconds {
            Some(wait) if wait > 0 => Duration::from_secs(wait).saturating_add(WAIT_TIMEOUT_MARGIN),
            _ => DEFAULT_REQUEST_TIMEOUT,
        };

        self.run_under_epoch(|http| async move {
            let mut req = http
                .get(&url)
                .timeout(req_timeout)
                .header(ACCEPT, "application/json")
                .header(
                    ACCEPT_ENCODING,
                    if prefer_identity {
                        "identity"
                    } else {
                        "gzip, identity"
                    },
                );
            if let Some(etag) = inm_owned.as_deref() {
                req = req.header(IF_NONE_MATCH, etag);
            }
            if let Some(wait) = prefer_wait_seconds
                && wait > 0
            {
                req = req.header("prefer", format!("wait={wait}"));
            }

            let resp = req.send().await?;
            let status = resp.status();
            let etag = header_string(resp.headers(), ETAG.as_str());
            let preference_applied = header_string(resp.headers(), "preference-applied");

            if status == StatusCode::NOT_MODIFIED {
                return Ok(FetchFeedResponse::NotModified {
                    etag,
                    preference_applied,
                });
            }
            let raw_bytes =
                read_reqwest_bounded(resp, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_FEED_BYTES)
                    .await?;
            let probe: Value = serde_json::from_slice(&raw_bytes).map_err(SixParseError::Json)?;
            match seamline_check::six::detect_kind(&probe) {
                Some(SixDocumentKind::IncidentFeed) => {
                    let (raw_json, parsed) = parse_incident_feed(&raw_bytes)?;
                    if parsed.feed != feed_owned {
                        return Err(ClientError::IdentityMismatch(format!(
                            "requested feed {feed_owned:?}, server returned incident feed {:?}",
                            parsed.feed
                        )));
                    }
                    Ok(FetchFeedResponse::Incidents {
                        etag,
                        preference_applied,
                        raw_bytes,
                        raw_json,
                        feed: Box::new(parsed),
                    })
                }
                Some(SixDocumentKind::ResourceFeed) => {
                    let (raw_json, parsed) = parse_resource_feed(&raw_bytes)?;
                    if parsed.feed != feed_owned {
                        return Err(ClientError::IdentityMismatch(format!(
                            "requested feed {feed_owned:?}, server returned resource feed {:?}",
                            parsed.feed
                        )));
                    }
                    Ok(FetchFeedResponse::Resources {
                        etag,
                        preference_applied,
                        raw_bytes,
                        raw_json,
                        feed: Box::new(parsed),
                    })
                }
                other => {
                    let report = seamline_check::six::check_bytes(raw_bytes.len(), &probe);
                    Err(ClientError::Parse(SixParseError::Validation {
                        summary: format!(
                            "expected incident or resource feed for {feed_owned:?}, found {other:?}"
                        ),
                        report: Box::new(report),
                    }))
                }
            }
        })
        .await
    }

    /// Fetches `GET /six/v1/feeds/{feed}/incidents/{incident_id}` with bounded
    /// `1 MiB` compressed / `1 MiB` decompressed caps.
    pub async fn fetch_detail(
        &self,
        feed: &str,
        incident_id: &str,
        if_none_match: Option<&str>,
    ) -> Result<FetchDetailResponse, ClientError> {
        let url = format!(
            "{}/six/v1/feeds/{feed}/incidents/{incident_id}",
            self.base_url
        );
        let feed_owned = feed.to_owned();
        let inc_owned = incident_id.to_owned();
        let inm_owned = if_none_match.map(str::to_owned);
        self.run_under_epoch(|http| async move {
            let mut req = http
                .get(&url)
                .timeout(DEFAULT_REQUEST_TIMEOUT)
                .header(ACCEPT, "application/json")
                .header(ACCEPT_ENCODING, "gzip, identity");
            if let Some(etag) = inm_owned.as_deref() {
                req = req.header(IF_NONE_MATCH, etag);
            }
            let resp = req.send().await?;
            let status = resp.status();
            let etag = header_string(resp.headers(), ETAG.as_str());
            if status == StatusCode::NOT_MODIFIED {
                return Ok(FetchDetailResponse::NotModified { etag });
            }
            let raw_bytes =
                read_reqwest_bounded(resp, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_DETAIL_BYTES)
                    .await?;
            let (raw_json, detail) = parse_incident_detail(&raw_bytes)?;
            if detail.feed != feed_owned || detail.id != inc_owned {
                return Err(ClientError::IdentityMismatch(format!(
                    "requested detail {feed_owned:?}/{inc_owned:?}, server returned {:?}/{:?}",
                    detail.feed, detail.id
                )));
            }
            Ok(FetchDetailResponse::Ok {
                etag,
                raw_bytes,
                raw_json,
                detail: Box::new(detail),
            })
        })
        .await
    }

    /// Fetches optional Direct-mode `GET /six/v1/feeds/{feed}/incidents/{incident_id}/eido`.
    pub async fn fetch_eido(
        &self,
        feed: &str,
        incident_id: &str,
        if_none_match: Option<&str>,
    ) -> Result<FetchEidoResponse, ClientError> {
        let url = format!(
            "{}/six/v1/feeds/{feed}/incidents/{incident_id}/eido",
            self.base_url
        );
        let inm_owned = if_none_match.map(str::to_owned);
        self.run_under_epoch(|http| async move {
            let mut req = http
                .get(&url)
                .timeout(DEFAULT_REQUEST_TIMEOUT)
                .header(ACCEPT, "application/emergency.eido+json; version=\"1\"")
                .header(ACCEPT_ENCODING, "gzip, identity");
            if let Some(etag) = inm_owned.as_deref() {
                req = req.header(IF_NONE_MATCH, etag);
            }
            let resp = req.send().await?;
            let status = resp.status();
            let etag = header_string(resp.headers(), ETAG.as_str());
            let content_type = header_string(resp.headers(), CONTENT_TYPE.as_str());
            if status == StatusCode::NOT_MODIFIED {
                return Ok(FetchEidoResponse::NotModified { etag });
            }
            let raw_bytes =
                read_reqwest_bounded(resp, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_DETAIL_BYTES)
                    .await?;
            Ok(FetchEidoResponse::Ok {
                etag,
                content_type,
                raw_bytes,
            })
        })
        .await
    }

    /// Validates `raw_bytes` locally (including optional `policy`) and performs
    /// a single conditional `PUT /six/v1/feeds/{feed}` with exact unmodified
    /// bytes. Never automatically fetches a newer head and retries after `412`.
    pub async fn push_feed(
        &self,
        feed: &str,
        raw_bytes: &[u8],
        precondition: PutPrecondition,
        reset_generation: bool,
        policy: Option<&DisclosurePolicy>,
    ) -> Result<PushResult, ClientError> {
        if raw_bytes.len() > MAX_DECOMPRESSED_FEED_BYTES {
            return Err(ClientError::Body(BoundedBodyError::DecompressedTooLarge {
                limit: MAX_DECOMPRESSED_FEED_BYTES,
            }));
        }

        let raw_val: Value = serde_json::from_slice(raw_bytes).map_err(SixParseError::Json)?;
        let expected_kind = match raw_val.get("kind").and_then(Value::as_str) {
            Some("resources") => SixDocumentKind::ResourceFeed,
            _ => SixDocumentKind::IncidentFeed,
        };
        let report = check_expected(expected_kind, Some(raw_bytes.len()), &raw_val);
        if !report.passed() {
            let mut parts = Vec::new();
            parts.extend(report.schema_errors.iter().cloned());
            parts.extend(report.registry_errors.iter().cloned());
            return Err(ClientError::Parse(SixParseError::Validation {
                summary: parts.join("; "),
                report: Box::new(report),
            }));
        }
        if raw_val["feed"].as_str() != Some(feed) {
            return Err(ClientError::InvalidPush(format!(
                "document feed {:?} does not match target feed {feed:?}",
                raw_val["feed"].as_str().unwrap_or("")
            )));
        }

        if let (Some(pol), SixDocumentKind::IncidentFeed) = (policy, expected_kind) {
            let typed: IncidentFeed =
                serde_json::from_value(raw_val.clone()).map_err(SixParseError::Decode)?;
            pol.verify_feed(&typed)?;
        }

        let seq = raw_val["sequence"].as_u64();
        if reset_generation {
            if !matches!(precondition, PutPrecondition::IfMatch(_)) {
                return Err(ClientError::InvalidPush(
                    "--reset-generation requires --if-match and cannot combine with --create"
                        .into(),
                ));
            }
            let generation = raw_val["generation"].as_str().unwrap_or("");
            if seq != Some(0) {
                return Err(ClientError::InvalidPush(format!(
                    "--reset-generation requires a staged sequence-0 document (found sequence={seq:?})"
                )));
            }
            if Uuid::parse_str(generation).is_err() {
                return Err(ClientError::InvalidPush(format!(
                    "--reset-generation requires a valid UUID generation (found {generation:?})"
                )));
            }
        } else if matches!(precondition, PutPrecondition::IfMatch(_)) && seq == Some(0) {
            return Err(ClientError::InvalidPush(
                "sequence-0 replacement requires explicit --reset-generation confirmation (or --create for initial creation)"
                    .into(),
            ));
        }

        let url = format!("{}/six/v1/feeds/{feed}", self.base_url);
        let body_vec = raw_bytes.to_vec();
        self.run_under_epoch(|http| async move {
            let mut req = http
                .put(&url)
                .timeout(DEFAULT_REQUEST_TIMEOUT)
                .header(CONTENT_TYPE, "application/json; charset=utf-8")
                .body(body_vec);

            req = match precondition {
                PutPrecondition::Create => req.header(IF_NONE_MATCH, "*"),
                PutPrecondition::IfMatch(tag) => req.header(IF_MATCH, tag),
            };

            let resp = req.send().await?;
            let status = resp.status();
            let etag = header_string(resp.headers(), ETAG.as_str());
            if status == StatusCode::CREATED || status == StatusCode::OK {
                let etag = etag.ok_or_else(|| ClientError::HttpStatus {
                    status: status.as_u16(),
                    detail: "server succeeded on PUT without returning an ETag".into(),
                })?;
                return Ok(PushResult {
                    created: status == StatusCode::CREATED,
                    etag,
                });
            }

            let err_detail = read_error_detail(resp).await;
            Err(ClientError::HttpStatus {
                status: status.as_u16(),
                detail: err_detail,
            })
        })
        .await
    }
}

async fn read_reqwest_bounded(
    resp: reqwest::Response,
    max_compressed_bytes: usize,
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, ClientError> {
    let status = resp.status();
    if !status.is_success() {
        let detail = read_error_detail(resp).await;
        return Err(ClientError::HttpStatus {
            status: status.as_u16(),
            detail,
        });
    }

    let mut hdrs = HeaderMap::new();
    for val in resp.headers().get_all(CONTENT_ENCODING.as_str()) {
        if let Ok(hv) = HeaderValue::from_bytes(val.as_bytes()) {
            hdrs.append(CONTENT_ENCODING, hv);
        }
    }
    let encoding = parse_content_encoding(&hdrs)?;
    let declared_len = resp
        .headers()
        .get(CONTENT_LENGTH.as_str())
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    let chunk_stream = Box::pin(stream::try_unfold(resp, |mut r| async move {
        match r.chunk().await {
            Ok(Some(chunk)) => Ok(Some((chunk, r))),
            Ok(None) => Ok(None),
            Err(err) => Err(err),
        }
    }));

    let decoded = read_bounded_stream(
        chunk_stream,
        encoding,
        declared_len,
        max_compressed_bytes,
        max_decompressed_bytes,
    )
    .await?;
    Ok(decoded)
}

async fn read_error_detail(mut resp: reqwest::Response) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = 16 * 1024usize.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
    }
    if let Ok(val) = serde_json::from_slice::<Value>(&buf)
        && let Some(detail) = val.get("detail").and_then(Value::as_str)
    {
        return detail.to_owned();
    }
    String::from_utf8_lossy(&buf).trim().to_owned()
}

fn header_string(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}
