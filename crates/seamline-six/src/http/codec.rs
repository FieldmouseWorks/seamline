//! HTTP wire helpers for `SIX` v0.1 (`spec/http.md`):
//! - Deterministic gzip encoding + distinct strong `ETag`s (`RFC 9110 §8.8.3.3`);
//! - `Accept-Encoding` quality/wildcard/exclusion negotiation (`RFC 9110 §12.5.3`);
//! - Full RFC 9110 entity-tag list parsing (`If-None-Match` weak & `If-Match` strong);
//! - Bounded streaming body reader & gzip bomb guard (`MultiGzDecoder` + `Read::take`);
//! - Sanitized RFC 9457 `application/problem+json` error responses.

use std::io::{self, Cursor, Read, Write};

use axum::body::Bytes;
use axum::http::header::{ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_TYPE, HeaderName};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use flate2::bufread::MultiGzDecoder;
use flate2::{Compression, GzBuilder};
use futures_util::{Stream, StreamExt};
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Default wire compressed cap (`1 MiB`, `spec/http.md §2`).
pub const MAX_COMPRESSED_BYTES: usize = 1024 * 1024;
/// Default decoded roster/resource feed cap (`10 MiB`, `spec/http.md §2`).
pub const MAX_DECOMPRESSED_FEED_BYTES: usize = 10 * 1024 * 1024;
/// Default decoded detail/discovery cap (`1 MiB`, `spec/http.md §2`).
pub const MAX_DECOMPRESSED_DETAIL_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedEncoding {
    Identity,
    Gzip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityTag {
    pub weak: bool,
    /// Quoted opaque tag value including surrounding `"..."`.
    pub opaque: String,
}

impl EntityTag {
    /// RFC 9110 §8.8.3.2 weak comparison (used by `If-None-Match`).
    pub fn weak_eq(&self, strong_current: &str) -> bool {
        self.opaque == strong_current
    }

    /// RFC 9110 §8.8.3.2 strong comparison (used by `If-Match`): neither tag
    /// may be weak and opaque values must match byte-for-byte.
    pub fn strong_eq(&self, strong_current: &str) -> bool {
        !self.weak && self.opaque == strong_current
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityTagCondition {
    Any,
    Tags(Vec<EntityTag>),
}

impl EntityTagCondition {
    pub fn matches_weak(&self, strong_current: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => tags.iter().any(|t| t.weak_eq(strong_current)),
        }
    }

    pub fn matches_strong(&self, strong_current: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => tags.iter().any(|t| t.strong_eq(strong_current)),
        }
    }
}

#[derive(Debug, Error)]
pub enum BoundedBodyError {
    #[error("unsupported or stacked Content-Encoding: {0:?}")]
    UnsupportedEncoding(String),
    #[error("compressed payload exceeds {limit} byte ceiling")]
    CompressedTooLarge { limit: usize },
    #[error("decompressed payload exceeds {limit} byte ceiling")]
    DecompressedTooLarge { limit: usize },
    #[error("corrupt or truncated gzip stream: {0}")]
    CorruptGzip(String),
    #[error("transport stream read error: {0}")]
    Stream(String),
}

/// Computes the strong `ETag` for an uncompressed (`identity`) representation.
pub fn identity_etag(identity_bytes: &[u8]) -> String {
    format!("\"six-i-{}\"", hex::encode(Sha256::digest(identity_bytes)))
}

/// Computes the strong `ETag` for a `gzip`-compressed representation.
pub fn gzip_etag(gzip_bytes: &[u8]) -> String {
    format!("\"six-g-{}\"", hex::encode(Sha256::digest(gzip_bytes)))
}

/// Produces deterministic gzip bytes (zeroed mtime, OS=255) so identical input
/// bytes always yield identical gzip bytes and a stable strong `ETag`.
pub fn gzip_deterministic(identity_bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::default());
    encoder.write_all(identity_bytes)?;
    encoder.finish()
}

/// Builds a sanitized RFC 9457 `application/problem+json` response with
/// `Cache-Control: private, no-store`.
pub fn problem_response(
    status: StatusCode,
    kind: &str,
    title: &str,
    detail: impl Into<String>,
) -> Response {
    let body = json!({
        "type": format!("https://seamline.example/problems/six/{kind}"),
        "title": title,
        "status": status.as_u16(),
        "detail": detail.into(),
    });
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    (status, headers, bytes).into_response()
}

/// Negotiates `Accept-Encoding` per RFC 9110 §12.5.3 across repeated header
/// fields, quality values (`q=0..=1`), wildcards (`*`), and exclusions (`q=0`).
/// Returns `Err(msg)` when neither `gzip` nor `identity` is acceptable (`406`).
pub fn negotiate_encoding(headers: &HeaderMap) -> Result<SelectedEncoding, String> {
    let mut has_header = false;
    let mut q_gzip: Option<u16> = None;
    let mut q_identity: Option<u16> = None;
    let mut q_star: Option<u16> = None;

    for val in headers.get_all(ACCEPT_ENCODING) {
        has_header = true;
        let Ok(s) = val.to_str() else {
            return Err("invalid non-ASCII Accept-Encoding header".into());
        };
        for item in s.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let mut q: u16 = 1000;
            for param in parts {
                let param = param.trim();
                if let Some(qval) = param
                    .strip_prefix("q=")
                    .or_else(|| param.strip_prefix("Q="))
                {
                    q = parse_qvalue(qval.trim())
                        .ok_or_else(|| format!("invalid Accept-Encoding quality value {qval:?}"))?;
                }
            }
            match coding.as_str() {
                "gzip" | "x-gzip" => q_gzip = Some(q),
                "identity" => q_identity = Some(q),
                "*" => q_star = Some(q),
                _ => {}
            }
        }
    }

    if !has_header {
        return Ok(SelectedEncoding::Identity);
    }

    // Per RFC 9110 §12.5.3: explicit coding wins over `*`; absent `identity`
    // defaults to acceptable unless `*;q=0` was specified.
    let eff_gzip = q_gzip.or(q_star).unwrap_or(0);
    let eff_identity = q_identity.or(q_star).unwrap_or(1000);

    if eff_gzip == 0 && eff_identity == 0 {
        return Err("neither gzip nor identity encoding is acceptable".into());
    }
    if eff_gzip >= eff_identity && eff_gzip > 0 {
        Ok(SelectedEncoding::Gzip)
    } else {
        Ok(SelectedEncoding::Identity)
    }
}

/// Parses RFC 9110 qvalue (`0`..`1` with up to 3 decimal digits) as `0..=1000`.
fn parse_qvalue(raw: &str) -> Option<u16> {
    if raw == "1" || raw == "1.0" || raw == "1.00" || raw == "1.000" {
        return Some(1000);
    }
    if raw == "0" {
        return Some(0);
    }
    let frac = raw.strip_prefix("0.")?;
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut scaled = frac.parse::<u16>().ok()?;
    for _ in frac.len()..3 {
        scaled *= 10;
    }
    Some(scaled)
}

/// Parses RFC 7240 `Prefer: wait=<seconds>` header values across repeated
/// `Prefer` headers.
///
/// Per RFC 7240 §2, if `wait` appears more than once only the FIRST occurrence
/// is considered. Returns `Some(secs)` only for a strictly positive integer
/// wait preference (`secs >= 1`); malformed, zero, or absent preferences return
/// `None` so servers fall back cleanly to ordinary conditional responses.
pub fn parse_prefer_wait(headers: &HeaderMap) -> Option<u64> {
    let prefer_name = HeaderName::from_static("prefer");

    for hv in headers.get_all(&prefer_name) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for token in split_outside_quotes(raw, ',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            // Preference syntax: token [ "=" word ] *( OWS ";" OWS parameter )
            let head = split_outside_quotes(token, ';').next().unwrap_or("").trim();
            let Some((name, val)) = head.split_once('=') else {
                continue;
            };
            if name.trim().eq_ignore_ascii_case("wait") {
                let trimmed = val.trim();
                let unquoted = trimmed
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(trimmed);
                if !unquoted.is_empty()
                    && unquoted.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(secs) = unquoted.parse::<u64>()
                    && secs > 0
                {
                    return Some(secs);
                }
                // First `wait` token was invalid or zero -> ignore per RFC 7240 §2.
                return None;
            }
        }
    }
    None
}

fn split_outside_quotes(input: &str, delim: char) -> impl Iterator<Item = &str> {
    let bytes = input.as_bytes();
    let delim_b = delim as u8;
    let mut start = 0usize;
    let mut idx = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut parts = Vec::new();
    while idx < bytes.len() {
        let b = bytes[idx];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == delim_b {
            parts.push(&input[start..idx]);
            start = idx + 1;
        }
        idx += 1;
    }
    parts.push(&input[start..]);
    parts.into_iter()
}

/// Parses one or more RFC 9110 `If-None-Match` or `If-Match` headers into an
/// [`EntityTagCondition`], properly handling commas inside quoted tags and weak
/// (`W/"..."`) prefixes. Returns `Ok(None)` if the header is absent.
pub fn parse_etag_list(
    headers: &HeaderMap,
    name: &HeaderName,
) -> Result<Option<EntityTagCondition>, String> {
    let values: Vec<&HeaderValue> = headers.get_all(name).iter().collect();
    if values.is_empty() {
        return Ok(None);
    }

    let mut saw_star = false;
    let mut tags = Vec::new();

    for hv in values {
        let s = hv
            .to_str()
            .map_err(|_| format!("non-ASCII {} header", name.as_str()))?
            .trim();
        if s.is_empty() {
            return Err(format!("empty {} header", name.as_str()));
        }
        let bytes = s.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'*' {
                i += 1;
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] != b',' {
                    return Err(format!("invalid wildcard syntax in {}", name.as_str()));
                }
                saw_star = true;
                continue;
            }

            let mut weak = false;
            if bytes[i..].starts_with(b"W/\"") {
                weak = true;
                i += 2;
            }
            if i >= bytes.len() || bytes[i] != b'"' {
                return Err(format!("malformed entity-tag in {}", name.as_str()));
            }
            let start = i;
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                // RFC 9110 §8.8.3 etagc = %x21 / %x23-7E / obs-text
                if b < 0x21 || b == 0x7f {
                    return Err(format!(
                        "invalid character in entity-tag in {}",
                        name.as_str()
                    ));
                }
                i += 1;
            }
            if !closed {
                return Err(format!(
                    "unterminated entity-tag quote in {}",
                    name.as_str()
                ));
            }
            let opaque = s[start..i].to_owned();
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] != b',' {
                return Err(format!(
                    "missing comma between entity-tags in {}",
                    name.as_str()
                ));
            }
            tags.push(EntityTag { weak, opaque });
        }
    }

    if saw_star {
        if !tags.is_empty() {
            return Err(format!(
                "{} cannot combine '*' with explicit entity-tags",
                name.as_str()
            ));
        }
        return Ok(Some(EntityTagCondition::Any));
    }
    if tags.is_empty() {
        return Err(format!("no valid entity-tags in {}", name.as_str()));
    }
    Ok(Some(EntityTagCondition::Tags(tags)))
}

/// Inspects `Content-Encoding` headers, rejecting stacked or unsupported codings.
pub fn parse_content_encoding(headers: &HeaderMap) -> Result<SelectedEncoding, BoundedBodyError> {
    let mut encodings: Vec<String> = Vec::new();
    for hv in headers.get_all(axum::http::header::CONTENT_ENCODING) {
        let s = hv
            .to_str()
            .map_err(|_| BoundedBodyError::UnsupportedEncoding("<non-ascii>".into()))?;
        for part in s.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                encodings.push(trimmed);
            }
        }
    }
    match encodings.as_slice() {
        [] => Ok(SelectedEncoding::Identity),
        [one] if one == "identity" => Ok(SelectedEncoding::Identity),
        [one] if one == "gzip" || one == "x-gzip" => Ok(SelectedEncoding::Gzip),
        other => Err(BoundedBodyError::UnsupportedEncoding(other.join(", "))),
    }
}

/// Streams a byte stream (`axum::body::Body::into_data_stream()` or `reqwest`
/// chunk stream) enforcing `max_wire_bytes` BEFORE decoding, then decodes gzip
/// through [`MultiGzDecoder`] with a `Read::take(max_decoded_bytes + 1)` guard
/// so gzip bombs, corrupt trailers, and oversized chunked transfers fail cleanly
/// before JSON parsing.
pub async fn read_bounded_stream<S, E>(
    mut stream: S,
    encoding: SelectedEncoding,
    declared_content_length: Option<u64>,
    max_compressed_bytes: usize,
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, BoundedBodyError>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    let wire_limit = match encoding {
        SelectedEncoding::Identity => max_decompressed_bytes,
        SelectedEncoding::Gzip => max_compressed_bytes,
    };

    if let Some(len) = declared_content_length
        && len > wire_limit as u64
    {
        return Err(match encoding {
            SelectedEncoding::Identity => BoundedBodyError::DecompressedTooLarge {
                limit: max_decompressed_bytes,
            },
            SelectedEncoding::Gzip => BoundedBodyError::CompressedTooLarge {
                limit: max_compressed_bytes,
            },
        });
    }

    let mut wire = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| BoundedBodyError::Stream(e.to_string()))?;
        let next_len = wire
            .len()
            .checked_add(chunk.len())
            .ok_or(BoundedBodyError::DecompressedTooLarge { limit: wire_limit })?;
        if next_len > wire_limit {
            return Err(match encoding {
                SelectedEncoding::Identity => BoundedBodyError::DecompressedTooLarge {
                    limit: max_decompressed_bytes,
                },
                SelectedEncoding::Gzip => BoundedBodyError::CompressedTooLarge {
                    limit: max_compressed_bytes,
                },
            });
        }
        wire.extend_from_slice(&chunk);
    }

    match encoding {
        SelectedEncoding::Identity => Ok(wire),
        SelectedEncoding::Gzip => decode_bounded_gzip(&wire, max_decompressed_bytes),
    }
}

/// Decodes a single- or multi-member gzip buffer via [`MultiGzDecoder`] with a
/// hard `max_decompressed_bytes` ceiling, rejecting zip bombs, truncated streams,
/// corrupt CRCs/trailers, and trailing garbage bytes.
pub fn decode_bounded_gzip(
    compressed: &[u8],
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, BoundedBodyError> {
    if compressed.is_empty() {
        return Err(BoundedBodyError::CorruptGzip("empty gzip body".into()));
    }
    let mut decoder = MultiGzDecoder::new(Cursor::new(compressed));
    let mut out = Vec::new();
    let cap = (max_decompressed_bytes as u64).saturating_add(1);
    decoder
        .by_ref()
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| BoundedBodyError::CorruptGzip(e.to_string()))?;
    if out.len() > max_decompressed_bytes {
        return Err(BoundedBodyError::DecompressedTooLarge {
            limit: max_decompressed_bytes,
        });
    }
    // Verify the entire input buffer was consumed cleanly (no corrupt trailing garbage).
    let pos = decoder.into_inner().position() as usize;
    if pos != compressed.len() {
        return Err(BoundedBodyError::CorruptGzip(format!(
            "trailing unparsed bytes after gzip stream ({} of {} bytes consumed)",
            pos,
            compressed.len()
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{IF_MATCH, IF_NONE_MATCH};

    #[test]
    fn gzip_bomb_concatenated_members_and_corrupt_trailer_handled_safely() {
        // 1. High-expansion gzip bomb (2 MiB of zeros -> ~2 KiB compressed) caught at 1024 B limit!
        let bomb_raw = vec![0u8; 2 * 1024 * 1024];
        let bomb_gz = gzip_deterministic(&bomb_raw).expect("compress bomb");
        assert!(bomb_gz.len() < 16 * 1024, "bomb compresses tiny");
        let err = decode_bounded_gzip(&bomb_gz, 1024).expect_err("must reject bomb");
        assert!(matches!(
            err,
            BoundedBodyError::DecompressedTooLarge { limit: 1024 }
        ));

        // 2. Exact limit passes; limit + 1 fails.
        let exact = vec![b'a'; 1024];
        let exact_gz = gzip_deterministic(&exact).expect("compress");
        assert_eq!(decode_bounded_gzip(&exact_gz, 1024).expect("exact"), exact);
        assert!(decode_bounded_gzip(&exact_gz, 1023).is_err());

        // 3. Concatenated gzip members decode cleanly.
        let mut concat = gzip_deterministic(b"hello ").expect("m1");
        concat.extend_from_slice(&gzip_deterministic(b"world").expect("m2"));
        assert_eq!(
            decode_bounded_gzip(&concat, 1024).expect("concat"),
            b"hello world"
        );

        // 4. Corrupt trailer CRC fails.
        let mut bad = exact_gz;
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(matches!(
            decode_bounded_gzip(&bad, 2048),
            Err(BoundedBodyError::CorruptGzip(_))
        ));
    }

    #[test]
    fn accept_encoding_negotiation_and_etag_list_parsing() {
        let mut h = HeaderMap::new();
        h.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0, identity;q=0"),
        );
        assert!(negotiate_encoding(&h).is_err());

        let mut h2 = HeaderMap::new();
        h2.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("identity;q=0.5, gzip;q=0.9"),
        );
        assert_eq!(
            negotiate_encoding(&h2).expect("neg"),
            SelectedEncoding::Gzip
        );

        let mut h3 = HeaderMap::new();
        h3.append(
            IF_NONE_MATCH,
            HeaderValue::from_static("W/\"a,b\", \"six-i-123\""),
        );
        let cond = parse_etag_list(&h3, &IF_NONE_MATCH)
            .expect("parse")
            .expect("some");
        assert!(cond.matches_weak("\"a,b\""));
        assert!(!cond.matches_strong("\"a,b\""));
        assert!(cond.matches_strong("\"six-i-123\""));

        let mut h4 = HeaderMap::new();
        h4.insert(IF_MATCH, HeaderValue::from_static("*, \"abc\""));
        assert!(parse_etag_list(&h4, &IF_MATCH).is_err());

        // RFC 7240 Prefer: wait parsing
        let prefer = HeaderName::from_static("prefer");
        let mut h5 = HeaderMap::new();
        h5.append(
            &prefer,
            HeaderValue::from_static("respond-async, wait=25; foo=bar, wait=5"),
        );
        assert_eq!(parse_prefer_wait(&h5), Some(25));

        let mut h6 = HeaderMap::new();
        h6.append(&prefer, HeaderValue::from_static("wait=0, wait=15"));
        assert_eq!(parse_prefer_wait(&h6), None);

        let mut h7 = HeaderMap::new();
        h7.append(&prefer, HeaderValue::from_static("wait=\"12\""));
        assert_eq!(parse_prefer_wait(&h7), Some(12));
    }
}
