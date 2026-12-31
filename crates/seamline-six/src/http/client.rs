//! Explicit TLS 1.3 mTLS `SIX` v0.1 HTTPS client (`pull` and conditional `push`).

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
use uuid::Uuid;

use crate::config::TlsConfig;
use crate::http::codec::{
    BoundedBodyError, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_DETAIL_BYTES,
    MAX_DECOMPRESSED_FEED_BYTES, parse_content_encoding, read_bounded_stream,
};
use crate::http::tls::{TlsError, build_tls13_reqwest_client};
use crate::model::{
    Discovery, IncidentDetail, IncidentFeed, ResourceFeed, SixParseError, parse_discovery,
    parse_incident_detail, parse_incident_feed, parse_resource_feed,
};
use crate::policy::{DisclosurePolicy, PolicyViolation};

#[derive(Debug, Error)]
pub enum ClientError {
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("remote URL {0:?} must use https://")]
    InsecureUrl(String),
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

#[derive(Debug, Clone)]
pub enum FetchFeedResponse {
    NotModified {
        etag: Option<String>,
    },
    Incidents {
        etag: Option<String>,
        raw_bytes: Vec<u8>,
        raw_json: Value,
        feed: Box<IncidentFeed>,
    },
    Resources {
        etag: Option<String>,
        raw_bytes: Vec<u8>,
        raw_json: Value,
        feed: Box<ResourceFeed>,
    },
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushResult {
    pub created: bool,
    pub etag: String,
}

/// Strict TLS 1.3 mTLS HTTP client for `SIX` v0.1 (`GET` and conditional `PUT`).
pub struct SixClient {
    base_url: String,
    http: reqwest::Client,
}

impl SixClient {
    pub fn new(base_url: impl Into<String>, tls: &TlsConfig) -> Result<Self, ClientError> {
        let raw = base_url.into();
        let trimmed = raw.trim_end_matches('/').to_owned();
        if !trimmed.starts_with("https://") {
            return Err(ClientError::InsecureUrl(trimmed));
        }
        let http = build_tls13_reqwest_client(tls)?;
        Ok(Self {
            base_url: trimmed,
            http,
        })
    }

    /// Fetches and validates `GET /six/v1`.
    pub async fn fetch_discovery(&self) -> Result<Discovery, ClientError> {
        let url = format!("{}/six/v1", self.base_url);
        let resp = self
            .http
            .get(&url)
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "gzip, identity")
            .send()
            .await?;
        let bytes =
            read_reqwest_bounded(resp, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_DETAIL_BYTES).await?;
        let (_, disc) = parse_discovery(&bytes)?;
        Ok(disc)
    }

    /// Fetches `GET /six/v1/feeds/{feed}` with optional `If-None-Match` and
    /// identity-vs-gzip preference (`prefer_identity = true` requests
    /// `Accept-Encoding: identity` to recover the strong identity `ETag`).
    pub async fn fetch_feed(
        &self,
        feed: &str,
        if_none_match: Option<&str>,
        prefer_identity: bool,
    ) -> Result<FetchFeedResponse, ClientError> {
        let url = format!("{}/six/v1/feeds/{feed}", self.base_url);
        let mut req = self
            .http
            .get(&url)
            .header(ACCEPT, "application/json")
            .header(
                ACCEPT_ENCODING,
                if prefer_identity {
                    "identity"
                } else {
                    "gzip, identity"
                },
            );
        if let Some(etag) = if_none_match {
            req = req.header(IF_NONE_MATCH, etag);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let etag = header_string(resp.headers(), ETAG.as_str());
        if status == StatusCode::NOT_MODIFIED {
            return Ok(FetchFeedResponse::NotModified { etag });
        }
        let raw_bytes =
            read_reqwest_bounded(resp, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_FEED_BYTES).await?;
        let probe: Value = serde_json::from_slice(&raw_bytes).map_err(SixParseError::Json)?;
        match seamline_check::six::detect_kind(&probe) {
            Some(SixDocumentKind::IncidentFeed) => {
                let (raw_json, parsed) = parse_incident_feed(&raw_bytes)?;
                if parsed.feed != feed {
                    return Err(ClientError::IdentityMismatch(format!(
                        "requested feed {feed:?}, server returned incident feed {:?}",
                        parsed.feed
                    )));
                }
                Ok(FetchFeedResponse::Incidents {
                    etag,
                    raw_bytes,
                    raw_json,
                    feed: Box::new(parsed),
                })
            }
            Some(SixDocumentKind::ResourceFeed) => {
                let (raw_json, parsed) = parse_resource_feed(&raw_bytes)?;
                if parsed.feed != feed {
                    return Err(ClientError::IdentityMismatch(format!(
                        "requested feed {feed:?}, server returned resource feed {:?}",
                        parsed.feed
                    )));
                }
                Ok(FetchFeedResponse::Resources {
                    etag,
                    raw_bytes,
                    raw_json,
                    feed: Box::new(parsed),
                })
            }
            other => {
                let report = seamline_check::six::check_bytes(raw_bytes.len(), &probe);
                Err(ClientError::Parse(SixParseError::Validation {
                    summary: format!(
                        "expected incident or resource feed for {feed:?}, found {other:?}"
                    ),
                    report: Box::new(report),
                }))
            }
        }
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
        let mut req = self
            .http
            .get(&url)
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "gzip, identity");
        if let Some(etag) = if_none_match {
            req = req.header(IF_NONE_MATCH, etag);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let etag = header_string(resp.headers(), ETAG.as_str());
        if status == StatusCode::NOT_MODIFIED {
            return Ok(FetchDetailResponse::NotModified { etag });
        }
        let raw_bytes =
            read_reqwest_bounded(resp, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_DETAIL_BYTES).await?;
        let (raw_json, detail) = parse_incident_detail(&raw_bytes)?;
        if detail.feed != feed || detail.id != incident_id {
            return Err(ClientError::IdentityMismatch(format!(
                "requested detail {feed:?}/{incident_id:?}, server returned {:?}/{:?}",
                detail.feed, detail.id
            )));
        }
        Ok(FetchDetailResponse::Ok {
            etag,
            raw_bytes,
            raw_json,
            detail: Box::new(detail),
        })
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

        // Validate locally before sending over the network.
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

        // Local operator safeguard for generation resets (no custom HTTP header):
        // - --reset-generation requires --if-match, sequence 0, and a UUID generation.
        // - Ordinary --if-match MUST NOT send sequence 0 without explicit --reset-generation.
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
        let mut req = self
            .http
            .put(&url)
            .header(CONTENT_TYPE, "application/json; charset=utf-8")
            .body(raw_bytes.to_vec());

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
