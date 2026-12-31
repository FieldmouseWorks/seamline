//! Cryptographic verification (`X-Webhook-Signature-V2`), replay protection,
//! delivery deduplication (`X-Webhook-Delivery`), and event parsing for
//! unmodified TicketsCAD v4 webhooks (`inc/webhooks.php`).

use std::collections::{HashSet, VecDeque};

use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::model::{AuditWebhookData, WebhookEnvelope, parse_i64_value};

type HmacSha256 = Hmac<Sha256>;

/// Default replay freshness window matching TicketsCAD's `webhook_replay_tolerance_sec`.
pub const DEFAULT_REPLAY_TOLERANCE_SECS: i64 = 300;

/// Failure reasons from [`verify_signature_v2`], mirroring `webhook_verify_signature()`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("missing X-Webhook-Signature-V2 header")]
    MissingSignature,
    #[error("missing X-Webhook-Timestamp header")]
    MissingTimestamp,
    #[error("X-Webhook-Timestamp must be ASCII unix epoch seconds")]
    BadTimestamp,
    #[error("webhook timestamp {timestamp} is outside the {tolerance_secs}s replay window")]
    Stale { timestamp: i64, tolerance_secs: i64 },
    #[error("malformed hex signature")]
    BadSignatureFormat,
    #[error("signature verification failed")]
    BadSignature,
}

/// Computes TicketsCAD's canonical `X-Webhook-Signature-V2` header value:
/// `sha256=HMAC-SHA256(secret, "<timestamp>.<raw_body>")`.
pub fn sign_v2(timestamp: &str, raw_body: &[u8], secret: &str) -> String {
    let digest = compute_hmac(timestamp, raw_body, secret);
    format!("sha256={}", hex::encode(digest))
}

fn compute_hmac(timestamp: &str, raw_body: &[u8], secret: &str) -> [u8; 32] {
    // HMAC accepts any key length; `new_from_slice` cannot fail for Hmac<Sha256>.
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(mac) => mac,
        Err(_) => unreachable!("HMAC-SHA256 accepts keys of any length"),
    };
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Verifies `X-Webhook-Signature-V2` and `X-Webhook-Timestamp` against `raw_body`.
///
/// Mirrors `webhook_verify_signature()` in TicketsCAD's `inc/webhooks.php`:
/// - rejects empty/non-numeric timestamps;
/// - checks `|now_unix - timestamp| <= tolerance_secs` before comparing MACs;
/// - accepts the signature with or without a case-insensitive `sha256=` prefix;
/// - compares the decoded 32-byte digest in constant time.
pub fn verify_signature_v2(
    raw_body: &[u8],
    signature_header: &str,
    timestamp_header: &str,
    secret: &str,
    tolerance_secs: i64,
    now_unix: i64,
) -> Result<(), VerifyError> {
    let sig_trimmed = signature_header.trim();
    let ts_trimmed = timestamp_header.trim();

    if sig_trimmed.is_empty() {
        return Err(VerifyError::MissingSignature);
    }
    if ts_trimmed.is_empty() {
        return Err(VerifyError::MissingTimestamp);
    }
    if !ts_trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VerifyError::BadTimestamp);
    }
    let ts: i64 = ts_trimmed.parse().map_err(|_| VerifyError::BadTimestamp)?;

    let drift = now_unix.saturating_sub(ts).saturating_abs();
    if drift > tolerance_secs {
        return Err(VerifyError::Stale {
            timestamp: ts,
            tolerance_secs,
        });
    }

    let hex_part = sig_trimmed
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("sha256="))
        .map_or(sig_trimmed, |_| &sig_trimmed[7..]);

    let provided = hex::decode(hex_part).map_err(|_| VerifyError::BadSignatureFormat)?;
    if provided.len() != 32 {
        return Err(VerifyError::BadSignatureFormat);
    }

    let expected = compute_hmac(ts_trimmed, raw_body, secret);
    if bool::from(expected.ct_eq(provided.as_slice())) {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

/// Result of claiming an incoming `X-Webhook-Delivery` UUID prior to processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryClaim {
    /// First time seeing this delivery UID; now marked in-flight until
    /// [`DeliveryDeduper::commit_delivery`] or [`DeliveryDeduper::abort_delivery`].
    New,
    /// Already processed and committed successfully.
    AlreadyDelivered,
    /// Currently being processed by another in-flight request.
    InFlight,
}

/// Bounded in-memory deduplicator keyed by `X-Webhook-Delivery` UUID.
///
/// TicketsCAD reuses the same `delivery_uid` across automatic retries and admin
/// replays (`inc/webhooks.php:156`). Callers should claim a delivery via
/// [`DeliveryDeduper::begin_delivery`], call [`DeliveryDeduper::commit_delivery`]
/// only once downstream fetch/conversion succeeds, and call
/// [`DeliveryDeduper::abort_delivery`] on transient failure so retries are never
/// silently dropped as duplicates.
#[derive(Debug, Clone)]
pub struct DeliveryDeduper {
    capacity: usize,
    order: VecDeque<String>,
    seen: HashSet<String>,
    in_flight: HashSet<String>,
}

impl DeliveryDeduper {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            order: VecDeque::with_capacity(cap),
            seen: HashSet::with_capacity(cap),
            in_flight: HashSet::new(),
        }
    }

    /// Claims `uid` before processing without permanently marking it delivered.
    pub fn begin_delivery(&mut self, uid: &str) -> DeliveryClaim {
        let trimmed = uid.trim();
        if trimmed.is_empty() {
            return DeliveryClaim::New;
        }
        if self.seen.contains(trimmed) {
            return DeliveryClaim::AlreadyDelivered;
        }
        if !self.in_flight.insert(trimmed.to_owned()) {
            return DeliveryClaim::InFlight;
        }
        DeliveryClaim::New
    }

    /// Commits a successfully processed delivery UID so future retries deduplicate.
    pub fn commit_delivery(&mut self, uid: &str) {
        let trimmed = uid.trim();
        if trimmed.is_empty() {
            return;
        }
        self.in_flight.remove(trimmed);
        if self.seen.contains(trimmed) {
            return;
        }
        if self.order.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        let owned = trimmed.to_owned();
        self.seen.insert(owned.clone());
        self.order.push_back(owned);
    }

    /// Releases an in-flight delivery UID after transient failure so retries proceed.
    pub fn abort_delivery(&mut self, uid: &str) {
        let trimmed = uid.trim();
        if !trimmed.is_empty() {
            self.in_flight.remove(trimmed);
        }
    }
}

impl Default for DeliveryDeduper {
    fn default() -> Self {
        Self::new(4096)
    }
}

/// Canonical domain event extracted from a verified [`WebhookEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedEvent {
    IncidentChanged {
        event_type: String,
        ticket_id: i64,
        actor_id: Option<i64>,
        actor: Option<String>,
        event_time: Option<OffsetDateTime>,
        disposition_code: Option<String>,
    },
    NoteAdded {
        ticket_id: i64,
        action_id: Option<i64>,
        text: Option<String>,
        /// True when the text came from TicketsCAD's 120-byte `note_preview`
        /// field and reached the 120-byte truncation boundary.
        likely_truncated: bool,
        actor_id: Option<i64>,
        actor: Option<String>,
        event_time: Option<OffsetDateTime>,
    },
    AssignCreated {
        assign_id: i64,
        ticket_id: i64,
        responder_id: i64,
        actor_id: Option<i64>,
        actor: Option<String>,
        event_time: Option<OffsetDateTime>,
    },
    AssignRemoved {
        assign_id: i64,
        ticket_id: Option<i64>,
        responder_id: Option<i64>,
        actor_id: Option<i64>,
        actor: Option<String>,
        event_time: Option<OffsetDateTime>,
    },
    AssignStatusChanged {
        assign_id: i64,
        new_status: String,
        actor_id: Option<i64>,
        actor: Option<String>,
        event_time: Option<OffsetDateTime>,
    },
    ResponderStatusChanged {
        responder_id: i64,
        new_status: Option<String>,
        actor_id: Option<i64>,
        actor: Option<String>,
        event_time: Option<OffsetDateTime>,
    },
    TestPing,
    /// Legacy browser-refresh event (`incident.close`, `incident.update`,
    /// `incident.note`, `incident.new`, `responder.assign`) emitted alongside
    /// canonical audit events when a subscription uses wildcards.
    IgnoredLegacy(String),
    /// Event unrelated to incident EIDO generation (e.g. member/facility updates).
    IgnoredOther(String),
}

fn detail_i64(details: Option<&Value>, key: &str) -> Option<i64> {
    details.and_then(|d| d.get(key)).and_then(parse_i64_value)
}

fn detail_str<'a>(details: Option<&'a Value>, key: &str) -> Option<&'a str> {
    details
        .and_then(|d| d.get(key))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_rfc3339_opt(raw: Option<&str>) -> Option<OffsetDateTime> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
}

/// Translates a verified [`WebhookEnvelope`] into a typed [`ParsedEvent`].
pub fn parse_webhook_event(envelope: &WebhookEnvelope) -> ParsedEvent {
    let event_type = envelope.event_type.trim();
    if event_type == "test" {
        return ParsedEvent::TestPing;
    }

    // Legacy SSE/browser-refresh aliases that duplicate canonical audit events.
    if matches!(
        event_type,
        "incident.new"
            | "incident.update"
            | "incident.close"
            | "incident.note"
            | "responder.assign"
    ) {
        return ParsedEvent::IgnoredLegacy(event_type.to_owned());
    }

    let audit: AuditWebhookData = match serde_json::from_value(envelope.data.clone()) {
        Ok(data) => data,
        Err(_) => return ParsedEvent::IgnoredOther(event_type.to_owned()),
    };
    let details = audit.details.as_ref();
    let event_time = parse_rfc3339_opt(audit.event_time.as_deref())
        .or_else(|| parse_rfc3339_opt(Some(envelope.timestamp.as_str())));
    let actor_id = audit.actor_id;
    let actor = audit
        .actor_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let ticket_id_from_audit = audit
        .ticket_id
        .or_else(|| detail_i64(details, "ticket_id"))
        .or_else(|| {
            (audit.target_type.as_deref() == Some("ticket"))
                .then_some(audit.target_id)
                .flatten()
        });

    match event_type {
        "incident.created"
        | "incident.updated"
        | "incident.status_changed"
        | "incident.closed"
        | "incident.reopened"
        | "incident.primary_changed" => {
            let Some(ticket_id) = ticket_id_from_audit else {
                return ParsedEvent::IgnoredOther(event_type.to_owned());
            };
            let disposition_code = details
                .and_then(|d| d.get("disposition"))
                .and_then(|disp| disp.get("code"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            ParsedEvent::IncidentChanged {
                event_type: event_type.to_owned(),
                ticket_id,
                actor_id,
                actor,
                event_time,
                disposition_code,
            }
        }
        "incident.note_added" => {
            let Some(ticket_id) = ticket_id_from_audit else {
                return ParsedEvent::IgnoredOther(event_type.to_owned());
            };
            let (text, likely_truncated) = if let Some(full) =
                detail_str(details, "note").or_else(|| detail_str(details, "text"))
            {
                (Some(full.to_owned()), false)
            } else if let Some(preview) = detail_str(details, "note_preview") {
                // TicketsCAD's `api/external/v1/incident-actions.php:104` uses
                // `substr($note, 0, 120)` (bytes).
                (Some(preview.to_owned()), preview.len() >= 120)
            } else {
                // Web UI `api/incident-update.php:149` omits note text completely.
                (None, false)
            };
            ParsedEvent::NoteAdded {
                ticket_id,
                action_id: audit.target_id,
                text,
                likely_truncated,
                actor_id,
                actor,
                event_time,
            }
        }
        "assign.created" => {
            let assign_id = detail_i64(details, "assign_id").or(audit.target_id);
            let responder_id = detail_i64(details, "responder_id");
            match (assign_id, ticket_id_from_audit, responder_id) {
                (Some(assign_id), Some(ticket_id), Some(responder_id)) => {
                    ParsedEvent::AssignCreated {
                        assign_id,
                        ticket_id,
                        responder_id,
                        actor_id,
                        actor,
                        event_time,
                    }
                }
                _ => ParsedEvent::IgnoredOther(event_type.to_owned()),
            }
        }
        "assign.removed" => {
            let Some(assign_id) = detail_i64(details, "assign_id").or(audit.target_id) else {
                return ParsedEvent::IgnoredOther(event_type.to_owned());
            };
            ParsedEvent::AssignRemoved {
                assign_id,
                ticket_id: ticket_id_from_audit,
                responder_id: detail_i64(details, "responder_id"),
                actor_id,
                actor,
                event_time,
            }
        }
        "responder.status_changed" => {
            // Assignment status PATCH emits `category=incident, activity=update,
            // target_type=responder, target_id=<assign_id>, details.assign_id=<assign_id>`.
            if let Some(assign_id) = detail_i64(details, "assign_id") {
                let new_status = detail_str(details, "new_status")
                    .or_else(|| detail_str(details, "status"))
                    .unwrap_or("dispatched")
                    .to_owned();
                return ParsedEvent::AssignStatusChanged {
                    assign_id,
                    new_status,
                    actor_id,
                    actor,
                    event_time,
                };
            }
            // Direct responder status PATCH emits `category=asset, activity=status_change,
            // target_type=responder, target_id=<responder_id>`.
            if let Some(responder_id) = detail_i64(details, "responder_id").or(audit.target_id) {
                let new_status = detail_str(details, "new_status")
                    .or_else(|| detail_str(details, "status_name"))
                    .map(str::to_owned);
                return ParsedEvent::ResponderStatusChanged {
                    responder_id,
                    new_status,
                    actor_id,
                    actor,
                    event_time,
                };
            }
            ParsedEvent::IgnoredOther(event_type.to_owned())
        }
        other => ParsedEvent::IgnoredOther(other.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_real_ticketscad_signature_vector() {
        // Captured verbatim from live unmodified TicketsCAD v4 (webhook_01.json).
        let secret = "seamline-m1-test-secret-0123456789abcdef";
        let ts = "1796319888";
        let body = br#"{"event_type":"incident.created","timestamp":"2026-12-03T17:44:48Z","data":{"category":"incident","activity":"create","target_type":"ticket","target_id":1,"summary":"Created incident #1: 418 N Granary St - Reported smoke from grain elevator roof","details":{"in_types_id":3,"severity":2,"status":2,"signal":null,"patient_count":0,"assigned_count":0,"incident_number":"26-0002"},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:44:48Z","ticket_id":1}}"#;
        let live_sig = "sha256=08e025fe734a2a74c3fe5850d63f544dbf6d52a61af5043f42c343e5a23f662c";

        assert_eq!(sign_v2(ts, body, secret), live_sig);
        assert_eq!(
            verify_signature_v2(body, live_sig, ts, secret, 300, 1_796_319_900),
            Ok(())
        );
        // Without sha256= prefix also accepted (matches inc/webhooks.php:249).
        assert_eq!(
            verify_signature_v2(body, &live_sig[7..], ts, secret, 300, 1_796_319_900),
            Ok(())
        );
    }

    #[test]
    fn rejects_tampered_stale_future_and_missing_signatures() {
        let secret = "test-secret";
        let body = br#"{"event_type":"test"}"#;
        let ts = "1700000000";
        let sig = sign_v2(ts, body, secret);

        assert_eq!(
            verify_signature_v2(body, "", ts, secret, 300, 1_700_000_010),
            Err(VerifyError::MissingSignature)
        );
        assert_eq!(
            verify_signature_v2(body, &sig, "", secret, 300, 1_700_000_010),
            Err(VerifyError::MissingTimestamp)
        );
        assert_eq!(
            verify_signature_v2(body, &sig, "not-a-num", secret, 300, 1_700_000_010),
            Err(VerifyError::BadTimestamp)
        );
        assert!(matches!(
            verify_signature_v2(body, &sig, ts, secret, 300, 1_700_000_500),
            Err(VerifyError::Stale { .. })
        ));
        assert!(matches!(
            verify_signature_v2(body, &sig, ts, secret, 300, 1_699_999_500),
            Err(VerifyError::Stale { .. })
        ));
        assert_eq!(
            verify_signature_v2(
                br#"{"event_type":"tampered"}"#,
                &sig,
                ts,
                secret,
                300,
                1_700_000_010
            ),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify_signature_v2(body, &sig, ts, "wrong-secret", 300, 1_700_000_010),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify_signature_v2(body, "sha256=zzzz", ts, secret, 300, 1_700_000_010),
            Err(VerifyError::BadSignatureFormat)
        );
    }

    #[test]
    fn aborted_delivery_is_retryable_committed_deduplicates_and_evicts_at_capacity() {
        let mut dedup = DeliveryDeduper::new(2);
        assert_eq!(dedup.begin_delivery("deliv-1"), DeliveryClaim::New);
        assert_eq!(dedup.begin_delivery("deliv-1"), DeliveryClaim::InFlight);

        // Simulated transient REST failure: abort releases the claim so retry succeeds.
        dedup.abort_delivery("deliv-1");
        assert_eq!(dedup.begin_delivery("deliv-1"), DeliveryClaim::New);

        // Once downstream processing succeeds, commit makes future replays idempotent.
        dedup.commit_delivery("deliv-1");
        assert_eq!(
            dedup.begin_delivery("deliv-1"),
            DeliveryClaim::AlreadyDelivered
        );

        // Capacity eviction drops the oldest committed entry.
        assert_eq!(dedup.begin_delivery("deliv-2"), DeliveryClaim::New);
        dedup.commit_delivery("deliv-2");
        assert_eq!(dedup.begin_delivery("deliv-3"), DeliveryClaim::New);
        dedup.commit_delivery("deliv-3");
        assert_eq!(
            dedup.begin_delivery("deliv-2"),
            DeliveryClaim::AlreadyDelivered
        );
        assert_eq!(dedup.begin_delivery("deliv-1"), DeliveryClaim::New);
    }

    #[test]
    fn parses_assign_status_and_note_truncation_from_live_shapes() -> Result<(), serde_json::Error>
    {
        let note_env: WebhookEnvelope = serde_json::from_str(
            r#"{"event_type":"incident.note_added","timestamp":"2026-12-03T17:44:48Z","data":{"category":"incident","activity":"note_add","target_type":"action","target_id":2,"summary":"External API added note to incident #1","details":{"token_id":1,"ticket_id":1,"note_preview":"Engine 41 on scene establishing Granary Command; light grey smoke from north conveyor motor housing, workers accounted f","via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:44:48Z","ticket_id":1}}"#,
        )?;
        match parse_webhook_event(&note_env) {
            ParsedEvent::NoteAdded {
                ticket_id,
                action_id,
                text,
                likely_truncated,
                ..
            } => {
                assert_eq!(ticket_id, 1);
                assert_eq!(action_id, Some(2));
                assert!(text.is_some());
                assert!(likely_truncated);
            }
            other => panic!("unexpected parsed event: {other:?}"),
        }

        let assign_status: WebhookEnvelope = serde_json::from_str(
            r#"{"event_type":"responder.status_changed","timestamp":"2026-12-03T17:45:20Z","data":{"category":"incident","activity":"update","target_type":"responder","target_id":1,"summary":"External API updated assign #1 status","details":{"token_id":1,"assign_id":1,"new_status":"on_scene","via_external_api":true},"actor_id":3,"actor_name":"admin","event_time":"2026-12-03T17:45:20Z"}}"#,
        )?;
        assert!(matches!(
            parse_webhook_event(&assign_status),
            ParsedEvent::AssignStatusChanged {
                assign_id: 1,
                ref new_status,
                ..
            } if new_status == "on_scene"
        ));
        Ok(())
    }
}
