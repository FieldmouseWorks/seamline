//! Async HTTP client for unmodified TicketsCAD v4 External API v1.

use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue};
use serde::de::DeserializeOwned;

use crate::model::{ApiEnvelope, IncidentType, IncidentTypeList, Responder, ResponderList, Ticket};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("invalid bearer token header")]
    InvalidToken,
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("TicketsCAD returned HTTP {status}: {message}")]
    ApiStatus { status: u16, message: String },
    #[error("TicketsCAD API error ({code}): {detail}")]
    ApiEnvelope { code: String, detail: String },
    #[error("TicketsCAD returned ok=true with missing data field")]
    MissingData,
    #[error("failed to decode TicketsCAD response JSON: {0}")]
    Decode(#[from] serde_json::Error),
}

#[derive(Debug, Clone)]
pub struct TicketsCadClient {
    base_url: String,
    http: reqwest::Client,
}

impl TicketsCadClient {
    /// Creates an External API v1 client authenticated with `token`.
    ///
    /// `base_url` is the TicketsCAD origin (e.g. `http://127.0.0.1:18081` or
    /// `https://cad.example`); any trailing `/` is trimmed.
    pub fn new(base_url: impl Into<String>, token: &str) -> Result<Self, ClientError> {
        let mut headers = HeaderMap::new();
        let auth = HeaderValue::from_str(&format!("Bearer {}", token.trim()))
            .map_err(|_| ClientError::InvalidToken)?;
        headers.insert(AUTHORIZATION, auth);
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

        let http = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .build()?;

        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            http,
        })
    }

    async fn get_data<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        let url = format!(
            "{}/api/external/v1/{}",
            self.base_url,
            path.trim_start_matches('/')
        );
        let resp = self.http.get(&url).send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(ClientError::ApiStatus {
                status: status.as_u16(),
                message: body.chars().take(300).collect(),
            });
        }
        let env: ApiEnvelope<T> = serde_json::from_str(&body)?;
        if !env.ok {
            return Err(ClientError::ApiEnvelope {
                code: env.error.unwrap_or_else(|| "unknown".to_owned()),
                detail: env.detail.map(|v| v.to_string()).unwrap_or_default(),
            });
        }
        env.data.ok_or(ClientError::MissingData)
    }

    pub async fn get_incident(&self, ticket_id: i64) -> Result<Ticket, ClientError> {
        self.get_data(&format!("incidents/{ticket_id}")).await
    }

    pub async fn get_responder(&self, responder_id: i64) -> Result<Responder, ClientError> {
        self.get_data(&format!("responders/{responder_id}")).await
    }

    pub async fn list_responders(&self) -> Result<Vec<Responder>, ClientError> {
        let list: ResponderList = self.get_data("responders?limit=200").await?;
        Ok(list.responders)
    }

    pub async fn list_incident_types(&self) -> Result<Vec<IncidentType>, ClientError> {
        let list: IncidentTypeList = self.get_data("incident-types?limit=200").await?;
        Ok(list.incident_types)
    }
}
