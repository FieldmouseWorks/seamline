//! Exact wire objects, framing limits, and validation rules for
//! **NENA-STA-024.1.1-2025** (`WebSocket-Subscribe-Notify` v1.1 and
//! `EIDO-Conveyance-Incident-Data-API` v1.0.1).
//!
//! Discrepancies between the prose and published YAML schemas are documented in
//! `docs/GAPS.md` (`G-37`–`G-42`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// WebSocket subprotocol identifiers negotiated via `Sec-WebSocket-Protocol`
/// (STA-024.1.1-2025 section 3.2.1.1.2 and section 4.1).
pub const SUBPROTOCOL_V1_1: &str = "emergency-ent1.1";
pub const SUBPROTOCOL_V1_0: &str = "emergency-ent1.0";

/// Registered MIME type for NENA EIDO JSON (section 3.3.4.1.1 & 3.10.1).
pub const EIDO_MIME_TYPE: &str = "application/emergency.eido+json";

/// Mandatory interoperability ceiling for a single EIDO (section 3): 10 MiB.
pub const MAX_EIDO_BYTES: usize = 10_485_760;

/// Mandatory interoperability ceiling for a subscription request (section 3.3.1): 64 KiB.
pub const MAX_SUBSCRIBE_BYTES: usize = 65_536;

/// Pre-parse ceiling on notifier->subscriber WebSocket `event` frames:
/// one maximum-sized 10 MiB EIDO plus 64 KiB envelope headroom (`G-42`).
pub const MAX_EVENT_FRAME_BYTES: usize = MAX_EIDO_BYTES + MAX_SUBSCRIBE_BYTES;

/// Grace window during which a `"single"` subscription MUST be accepted for a
/// closed incident (section 3.3.1): 5 minutes.
pub const CLOSED_INCIDENT_GRACE_SECS: u64 = 300;

/// Default subscription lifetime in seconds (section 3.5.1 recommends 15–30 min).
pub const DEFAULT_EXPIRES_SECS: u64 = 1800;

/// Maximum subscription lifetime granted by the notifier (30 minutes per section 3.5.1).
pub const MAX_EXPIRES_SECS: u64 = 1800;

/// Default `requestAccepts` / `Accept` header value for EIDO major version 1.
pub const DEFAULT_REQUEST_ACCEPTS: &str = r#"application/emergency.eido+json; version="1""#;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcceptError {
    #[error("empty Accept / requestAccepts header")]
    Empty,
    #[error("unsupported media type {0:?}; expected {EIDO_MIME_TYPE}")]
    UnsupportedMediaType(String),
    #[error("missing required `version` parameter on {EIDO_MIME_TYPE}")]
    MissingVersion,
    #[error("unsupported extension parameter {0:?}; only `version` is permitted")]
    UnsupportedParameter(String),
    #[error("invalid major version {0:?}; expected positive integer")]
    InvalidVersion(String),
}

/// Parses an STA-024 `requestAccepts` or HTTP `Accept` value such as
/// `application/emergency.eido+json; version="1"` or `version="1,2,3"`.
///
/// Enforces section 3.3.4.1.1 and 3.10.1: the MIME type must be
/// `application/emergency.eido+json`, `version` is required, and no other
/// extension parameter is permitted.
pub fn parse_eido_accept(raw: &str) -> Result<Vec<u32>, AcceptError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AcceptError::Empty);
    }
    let mut parts = trimmed.split(';');
    let media = parts.next().unwrap_or("").trim();
    if !media.eq_ignore_ascii_case(EIDO_MIME_TYPE) {
        return Err(AcceptError::UnsupportedMediaType(media.to_owned()));
    }

    let mut versions: Option<Vec<u32>> = None;
    for param in parts {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let Some((name, val)) = param.split_once('=') else {
            return Err(AcceptError::UnsupportedParameter(param.to_owned()));
        };
        let name = name.trim();
        if !name.eq_ignore_ascii_case("version") {
            return Err(AcceptError::UnsupportedParameter(name.to_owned()));
        }
        let val = val.trim();
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(val);
        let mut parsed = Vec::new();
        for item in unquoted.split(',') {
            let item = item.trim();
            if item.is_empty() {
                return Err(AcceptError::InvalidVersion(item.to_owned()));
            }
            let major: u32 = item
                .parse()
                .map_err(|_| AcceptError::InvalidVersion(item.to_owned()))?;
            if major == 0 {
                return Err(AcceptError::InvalidVersion(item.to_owned()));
            }
            parsed.push(major);
        }
        if parsed.is_empty() {
            return Err(AcceptError::MissingVersion);
        }
        versions = Some(parsed);
    }

    versions.ok_or(AcceptError::MissingVersion)
}

/// Checks whether an `Accept` header accepts EIDO major version 1.
///
/// Per section 3.11, on REST retrieval an omitted `Accept` header MUST be
/// treated as requesting version 1 (`allow_omitted = true`). On WebSocket
/// `subscribe`, `requestAccepts` is required (`allow_omitted = false`).
pub fn check_accepts_v1(raw: Option<&str>, allow_omitted: bool) -> Result<(), (u16, String)> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return if allow_omitted {
            Ok(())
        } else {
            Err((
                400,
                "requestAccepts is required for a new subscription".to_owned(),
            ))
        };
    };

    // Standard HTTP clients (curl, reqwest) send `Accept: */*` by default when
    // the caller omits an explicit Accept header; honor section 3.11's v1 default.
    if allow_omitted && raw == "*/*" {
        return Ok(());
    }

    // HTTP clients may send comma-separated media ranges (e.g. "*/*" or
    // "application/emergency.eido+json; version=\"1\", application/json").
    // For STA-024 we parse the exact EIDO media range if present.
    match parse_eido_accept(raw) {
        Ok(majors) if majors.contains(&1) => Ok(()),
        Ok(majors) => Err((
            406,
            format!(
                "Not Acceptable: unsupported EIDO major version(s) {majors:?}; only major version 1 is supported"
            ),
        )),
        Err(AcceptError::UnsupportedMediaType(media)) => Err((
            406,
            format!("Not Acceptable: unsupported media type {media:?}; expected {EIDO_MIME_TYPE}"),
        )),
        Err(err) => Err((400, format!("Bad Request: {err}"))),
    }
}

/// EIDO subscription subtype (`requestSubType` in section 3.3.4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestSubType {
    New,
    Single,
    Resource,
}

/// Payload of `{"subscribe": { ... }}` (section 3.3.4.1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubscribeRequest {
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_sub_type: Option<RequestSubType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_accepts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qual_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qual_filter_eval_period: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rate: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_rate: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
}

/// Result of validating a [`SubscribeRequest`] against STA-024 section 3.3.4.1.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedSubscribe {
    New {
        request_id: String,
        sub_type: RequestSubType,
        incident_id: Option<String>,
        unit_id: Option<String>,
        min_rate: Option<u64>,
        max_rate: Option<u64>,
        expires: Option<u64>,
    },
    Renew {
        request_id: String,
        subscription_id: String,
        expires: Option<u64>,
    },
}

impl SubscribeRequest {
    /// Enforces all conditional presence rules from STA-024 section 3.3.4.1.1,
    /// returning `(statusCode, statusText)` on refusal.
    pub fn validate(&self) -> Result<ValidatedSubscribe, (u16, String)> {
        if self.request_id.trim().is_empty() {
            return Err((400, "Bad Request: requestId must not be empty".to_owned()));
        }

        if let Some(exp) = self.expires
            && exp <= 0
        {
            return Err((
                400,
                "Bad Request: expires must be a positive integer".to_owned(),
            ));
        }

        // Renewal path: subscriptionId provided (section 3.3.1 & 3.3.4.1.1; G-38).
        if let Some(sub_id) = &self.subscription_id {
            if sub_id.trim().is_empty() {
                return Err((
                    400,
                    "Bad Request: subscriptionId must not be empty".to_owned(),
                ));
            }
            if self.request_type.is_some()
                || self.request_sub_type.is_some()
                || self.request_accepts.is_some()
                || self.qual_filter.is_some()
                || self.qual_filter_eval_period.is_some()
                || self.min_rate.is_some()
                || self.max_rate.is_some()
                || self.incident_id.is_some()
                || self.unit_id.is_some()
            {
                return Err((
                    400,
                    "Bad Request: subscription renewal with subscriptionId may only reset expires \
                     (create a new subscription and unsubscribe the old one to change parameters)"
                        .to_owned(),
                ));
            }
            return Ok(ValidatedSubscribe::Renew {
                request_id: self.request_id.clone(),
                subscription_id: sub_id.clone(),
                expires: self.expires.map(|e| e as u64),
            });
        }

        // New subscription path.
        match self.request_type.as_deref() {
            Some("EIDO") => {}
            Some(other) => {
                return Err((
                    400,
                    format!("Bad Request: unsupported requestType {other:?}; expected \"EIDO\""),
                ));
            }
            None => {
                return Err((
                    400,
                    "Bad Request: requestType is required for a new subscription".to_owned(),
                ));
            }
        }

        let Some(sub_type) = self.request_sub_type else {
            return Err((
                400,
                "Bad Request: requestSubType is required when requestType is \"EIDO\"".to_owned(),
            ));
        };

        check_accepts_v1(self.request_accepts.as_deref(), false)?;

        if self.qual_filter.is_some() {
            if self.incident_id.is_some() || self.unit_id.is_some() {
                return Err((
                    400,
                    "Bad Request: qualFilter must not be specified with incidentId or unitId"
                        .to_owned(),
                ));
            }
            // G-39: refuse remote m4/expr execution cleanly with 406.
            return Err((
                406,
                "Not Acceptable: qualFilter (m4/expr) is disabled for security (docs/GAPS.md, G-39)"
                    .to_owned(),
            ));
        }

        if self.qual_filter_eval_period.is_some() {
            return Err((
                400,
                "Bad Request: qualFilterEvalPeriod requires qualFilter".to_owned(),
            ));
        }

        if let Some(min) = self.min_rate
            && min <= 0
        {
            return Err((
                400,
                "Bad Request: minRate must be greater than 0".to_owned(),
            ));
        }
        if let Some(max) = self.max_rate
            && max < 0
        {
            return Err((400, "Bad Request: maxRate must not be negative".to_owned()));
        }
        if let (Some(min), Some(max)) = (self.min_rate, self.max_rate)
            && max > 0
            && max > min
        {
            return Err((
                400,
                "Bad Request: maxRate interval must not exceed minRate interval".to_owned(),
            ));
        }

        match sub_type {
            RequestSubType::New => {
                if self.incident_id.is_some() || self.unit_id.is_some() {
                    return Err((
                        400,
                        "Bad Request: incidentId and unitId must be omitted for requestSubType \"new\""
                            .to_owned(),
                    ));
                }
            }
            RequestSubType::Single => {
                if self
                    .incident_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                {
                    return Err((
                        400,
                        "Bad Request: incidentId is required for requestSubType \"single\""
                            .to_owned(),
                    ));
                }
                if self.unit_id.is_some() {
                    return Err((
                        400,
                        "Bad Request: unitId must not be present for requestSubType \"single\""
                            .to_owned(),
                    ));
                }
            }
            RequestSubType::Resource => {
                if self.unit_id.as_deref().is_none_or(|s| s.trim().is_empty()) {
                    return Err((
                        400,
                        "Bad Request: unitId is required for requestSubType \"resource\""
                            .to_owned(),
                    ));
                }
                if self.incident_id.is_some() {
                    return Err((
                        400,
                        "Bad Request: incidentId must not be present for requestSubType \"resource\""
                            .to_owned(),
                    ));
                }
            }
        }

        Ok(ValidatedSubscribe::New {
            request_id: self.request_id.clone(),
            sub_type,
            incident_id: self.incident_id.clone(),
            unit_id: self.unit_id.clone(),
            min_rate: self.min_rate.map(|v| v as u64),
            max_rate: self.max_rate.filter(|&v| v > 0).map(|v| v as u64),
            expires: self.expires.map(|v| v as u64),
        })
    }
}

/// Payload of `{"subscribeResponse": { ... }}` (section 3.3.4.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscribeResponse {
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qual_filter_eval_period: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rate: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_rate: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
    pub status_code: u16,
    pub status_text: String,
}

/// Payload of `{"unsubscribe": { ... }}` (section 3.3.4.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnsubscribeRequest {
    pub request_id: String,
    pub subscription_id: String,
}

/// Payload of `{"unsubscribeResponse": { ... }}` (section 3.3.4.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsubscribeResponse {
    pub request_id: String,
    pub subscription_id: String,
    pub status_code: u16,
    pub status_text: String,
}

/// Payload of `{"event": { ... }}` (section 3.3.5.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventNotification {
    pub subscription_id: String,
    pub transaction_id: String,
    pub notification: Vec<Value>,
}

/// Payload of `{"eventResponse": { ... }}` (section 3.3.5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventResponse {
    pub transaction_id: String,
    pub status_code: u16,
    pub status_text: String,
}

/// Payload of `{"terminate": { ... }}` (section 3.3.5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminateRequest {
    pub request_id: String,
    pub subscription_id: String,
}

/// Payload of `{"terminateResponse": { ... }}` (section 3.3.5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TerminateResponse {
    pub request_id: String,
    pub subscription_id: String,
    pub status_code: u16,
    pub status_text: String,
}

/// Payload of `{"response": { ... }}` for unsupported methods (section 3.3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsupportedResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub status_code: u16,
    pub status_text: String,
}

/// Strict single-key tagged envelope for subscriber -> notifier frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SubscriberMessage {
    Subscribe(SubscribeRequest),
    Unsubscribe(UnsubscribeRequest),
    EventResponse(EventResponse),
    TerminateResponse(TerminateResponse),
}

/// Strict single-key tagged envelope for notifier -> subscriber frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NotifierMessage {
    SubscribeResponse(SubscribeResponse),
    UnsubscribeResponse(UnsubscribeResponse),
    Event(EventNotification),
    Terminate(TerminateRequest),
    Response(UnsupportedResponse),
}

/// Parsed incoming client WebSocket text frame, preserving unknown method names
/// and optional `requestId` so the notifier can reply `501 Not implemented` per
/// section 3.3.3.
#[derive(Debug, Clone, PartialEq)]
pub enum IncomingClientFrame {
    Known(SubscriberMessage),
    UnsupportedMethod {
        method: String,
        request_id: Option<String>,
    },
    Malformed(String),
}

/// Parses a raw UTF-8 client WebSocket JSON frame cleanly.
pub fn parse_client_frame(raw: &str) -> IncomingClientFrame {
    let value: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => return IncomingClientFrame::Malformed(format!("invalid JSON: {err}")),
    };
    let Some(map) = value.as_object() else {
        return IncomingClientFrame::Malformed("frame must be a JSON object".to_owned());
    };
    if map.len() != 1 {
        return IncomingClientFrame::Malformed(
            "frame must contain exactly one top-level STA-024 action key".to_owned(),
        );
    }
    let (key, request_id) = {
        let Some((k, inner)) = map.iter().next() else {
            return IncomingClientFrame::Malformed("empty JSON object".to_owned());
        };
        let req_id = inner
            .get("requestId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        (k.clone(), req_id)
    };
    match key.as_str() {
        "subscribe" | "unsubscribe" | "eventResponse" | "terminateResponse" => {
            match serde_json::from_value::<SubscriberMessage>(value) {
                Ok(msg) => IncomingClientFrame::Known(msg),
                Err(err) => IncomingClientFrame::Malformed(format!("invalid {key} object: {err}")),
            }
        }
        _ => IncomingClientFrame::UnsupportedMethod {
            method: key,
            request_id,
        },
    }
}

/// Item in `GET /IncidentData/Versions` (`VersionsArray` in `incidentdata.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceVersion {
    pub major: u32,
    pub minor: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_info: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sta024_request_accepts_strictly() {
        assert_eq!(
            parse_eido_accept(r#"application/emergency.eido+json; version="1""#),
            Ok(vec![1])
        );
        assert_eq!(
            parse_eido_accept(r#"application/emergency.eido+json; version="1,2,3""#),
            Ok(vec![1, 2, 3])
        );
        assert!(matches!(
            parse_eido_accept("application/json; version=\"1\""),
            Err(AcceptError::UnsupportedMediaType(_))
        ));
        assert!(matches!(
            parse_eido_accept("application/emergency.eido+json"),
            Err(AcceptError::MissingVersion)
        ));
        assert!(matches!(
            parse_eido_accept(r#"application/emergency.eido+json; version="1"; extra=1"#),
            Err(AcceptError::UnsupportedParameter(_))
        ));
        assert_eq!(check_accepts_v1(None, true), Ok(()));
        assert_eq!(
            check_accepts_v1(
                Some(r#"application/emergency.eido+json; version="2""#),
                true
            )
            .err()
            .map(|(c, _)| c),
            Some(406)
        );
    }

    #[test]
    fn validates_subscribe_conditional_rules() {
        let base = SubscribeRequest {
            request_id: "req-1".to_owned(),
            request_type: Some("EIDO".to_owned()),
            request_sub_type: Some(RequestSubType::New),
            request_accepts: Some(DEFAULT_REQUEST_ACCEPTS.to_owned()),
            qual_filter: None,
            qual_filter_eval_period: None,
            min_rate: Some(60),
            max_rate: Some(5),
            subscription_id: None,
            incident_id: None,
            unit_id: None,
            expires: Some(900),
        };
        assert!(base.validate().is_ok());

        // qualFilter -> 406 (G-39)
        let mut with_filter = base.clone();
        with_filter.qual_filter = Some("define(`x',`1')".to_owned());
        assert_eq!(with_filter.validate().err().map(|(c, _)| c), Some(406));

        // single without incidentId -> 400
        let mut bad_single = base.clone();
        bad_single.request_sub_type = Some(RequestSubType::Single);
        assert_eq!(bad_single.validate().err().map(|(c, _)| c), Some(400));

        // renewal with conflicting minRate -> 400 (G-38)
        let bad_renew = SubscribeRequest {
            request_id: "req-2".to_owned(),
            subscription_id: Some("sub-1".to_owned()),
            min_rate: Some(30),
            request_type: None,
            request_sub_type: None,
            request_accepts: None,
            qual_filter: None,
            qual_filter_eval_period: None,
            max_rate: None,
            incident_id: None,
            unit_id: None,
            expires: Some(600),
        };
        assert_eq!(bad_renew.validate().err().map(|(c, _)| c), Some(400));

        // clean renewal -> Ok
        let mut good_renew = bad_renew;
        good_renew.min_rate = None;
        assert!(matches!(
            good_renew.validate(),
            Ok(ValidatedSubscribe::Renew { .. })
        ));
    }

    #[test]
    fn classifies_unsupported_push_method_for_501() {
        let frame = r#"{"requestForService":{"requestId":"r-9","eido":{}}}"#;
        assert_eq!(
            parse_client_frame(frame),
            IncomingClientFrame::UnsupportedMethod {
                method: "requestForService".to_owned(),
                request_id: Some("r-9".to_owned()),
            }
        );
    }
}
