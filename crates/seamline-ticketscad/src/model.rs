//! Wire shapes returned by unmodified TicketsCAD v4 External API v1 and
//! outbound webhooks.
//!
//! Numeric fields use tolerant deserializers because MariaDB/PHP PDO can emit
//! either JSON numbers or numeric strings depending on driver configuration.

use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// Standard External API v1 response envelope (`ext_api_response` / `ext_api_error`).
#[derive(Debug, Clone, Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
pub struct ApiEnvelope<T> {
    pub ok: bool,
    #[serde(default)]
    pub api_version: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default = "default_none")]
    pub data: Option<T>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub detail: Option<Value>,
}

fn default_none<T>() -> Option<T> {
    None
}

/// Response body of `GET /api/external/v1/incidents/<id>` (`data` field).
#[derive(Debug, Clone, Deserialize)]
pub struct Ticket {
    #[serde(deserialize_with = "de_i64")]
    pub id: i64,
    #[serde(default)]
    pub incident_number: Option<String>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub in_types_id: Option<i64>,
    #[serde(default)]
    pub in_type_name: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub comments: Option<String>,
    #[serde(default)]
    pub street: Option<String>,
    #[serde(default)]
    pub address_about: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub contact: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default, deserialize_with = "de_opt_f64")]
    pub lat: Option<f64>,
    #[serde(default, deserialize_with = "de_opt_f64")]
    pub lng: Option<f64>,
    #[serde(deserialize_with = "de_i64")]
    pub status: i64,
    #[serde(default, deserialize_with = "de_i64")]
    pub severity: i64,
    #[serde(default)]
    pub date: Option<String>,
    #[serde(default)]
    pub problemstart: Option<String>,
    #[serde(default)]
    pub problemend: Option<String>,
    #[serde(default)]
    pub updated: Option<String>,
    #[serde(default)]
    pub booked_date: Option<String>,
    #[serde(default, rename = "_by", deserialize_with = "de_opt_i64")]
    pub by_user_id: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub org_id: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub disposition_id: Option<i64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub primary_responder_id: Option<i64>,
    #[serde(default)]
    pub primary_responder_name: Option<String>,
}

/// Response body of `GET /api/external/v1/responders/<id>` (`data` field),
/// and items of `GET /api/external/v1/responders` (`data.responders[]`).
#[derive(Debug, Clone, Deserialize)]
pub struct Responder {
    #[serde(deserialize_with = "de_i64")]
    pub id: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub callsign: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(
        default,
        rename = "type",
        alias = "type_id",
        deserialize_with = "de_opt_i64"
    )]
    pub type_id: Option<i64>,
    #[serde(default)]
    pub type_name: Option<String>,
    #[serde(default, alias = "status_id", deserialize_with = "de_opt_i64")]
    pub un_status_id: Option<i64>,
    #[serde(default)]
    pub status_name: Option<String>,
    #[serde(default)]
    pub status_group: Option<String>,
    #[serde(default)]
    pub status_updated: Option<String>,
    #[serde(default)]
    pub updated: Option<String>,
    #[serde(default, deserialize_with = "de_opt_f64")]
    pub lat: Option<f64>,
    #[serde(default, deserialize_with = "de_opt_f64")]
    pub lng: Option<f64>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub org_id: Option<i64>,
}

impl Responder {
    /// Preferred radio identifier for a TicketsCAD responder.
    pub fn radio_id(&self) -> String {
        for candidate in [
            self.handle.as_deref(),
            self.callsign.as_deref(),
            self.name.as_deref(),
        ] {
            if let Some(text) = candidate.map(str::trim).filter(|s| !s.is_empty()) {
                return text.to_owned();
            }
        }
        format!("R{}", self.id)
    }

    /// Preferred unit type key for mapping lookup.
    pub fn type_key(&self) -> String {
        if let Some(name) = self
            .type_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return name.to_owned();
        }
        match self.type_id {
            Some(id) => format!("type-{id}"),
            None => "unknown".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResponderList {
    pub responders: Vec<Responder>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IncidentType {
    #[serde(deserialize_with = "de_i64")]
    pub id: i64,
    #[serde(rename = "type")]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub set_severity: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IncidentTypeList {
    pub incident_types: Vec<IncidentType>,
}

/// Top-level JSON body emitted by `webhook_fire()` in `inc/webhooks.php`.
#[derive(Debug, Clone, Deserialize)]
pub struct WebhookEnvelope {
    pub event_type: String,
    pub timestamp: String,
    pub data: Value,
}

/// Audit-driven `data` object built by `audit_log()` in `inc/audit.php`.
#[derive(Debug, Clone, Deserialize)]
pub struct AuditWebhookData {
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub activity: Option<String>,
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub target_id: Option<i64>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub details: Option<Value>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub actor_id: Option<i64>,
    #[serde(default)]
    pub actor_name: Option<String>,
    #[serde(default)]
    pub event_time: Option<String>,
    #[serde(default, deserialize_with = "de_opt_i64")]
    pub ticket_id: Option<i64>,
}

fn de_i64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
    let val = Value::deserialize(deserializer)?;
    parse_i64_value(&val)
        .ok_or_else(|| serde::de::Error::custom(format!("expected i64, got {val}")))
}

fn de_opt_i64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    let val = Option::<Value>::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(other) => parse_i64_value(&other)
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom(format!("expected i64, got {other}"))),
    }
}

fn de_opt_f64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<f64>, D::Error> {
    let val = Option::<Value>::deserialize(deserializer)?;
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom(format!("expected f64, got {n}"))),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                trimmed
                    .parse::<f64>()
                    .map(Some)
                    .map_err(serde::de::Error::custom)
            }
        }
        Some(other) => Err(serde::de::Error::custom(format!(
            "expected f64, got {other}"
        ))),
    }
}

pub(crate) fn parse_i64_value(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}
