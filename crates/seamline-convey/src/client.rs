//! Mutual-TLS NENA-STA-024.1.1-2025 WebSocket subscriber and REST Retrieval
//! / Publish client.

use futures_util::{SinkExt, StreamExt};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
};
use uuid::Uuid;

use crate::protocol::{
    DEFAULT_REQUEST_ACCEPTS, EIDO_MIME_TYPE, EventResponse, MAX_EVENT_FRAME_BYTES, NotifierMessage,
    RequestSubType, SUBPROTOCOL_V1_0, SUBPROTOCOL_V1_1, ServiceVersion, SubscribeRequest,
    SubscribeResponse, SubscriberMessage, TerminateResponse, UnsubscribeRequest,
    UnsubscribeResponse, UnsupportedResponse,
};
use crate::tls::{MtlsConfig, TlsError, build_client_tls_config, build_reqwest_mtls_client};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("WebSocket error: {0}")]
    WebSocket(#[from] tungstenite::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("invalid request URL or header: {0}")]
    InvalidRequest(String),
    #[error("server did not negotiate {SUBPROTOCOL_V1_1} or {SUBPROTOCOL_V1_0} (got {0:?})")]
    BadSubprotocol(Option<String>),
    #[error("JSON encode/decode error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unexpected HTTP status {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("WebSocket closed before expected response arrived")]
    Closed,
}

/// Optional parameters for a new STA-024 subscription.
#[derive(Debug, Clone, Default)]
pub struct SubscribeOptions {
    pub min_rate: Option<u64>,
    pub max_rate: Option<u64>,
    pub expires: Option<u64>,
}

/// One EIDO event frame delivered by the notifier.
#[derive(Debug, Clone)]
pub struct DeliveredEvent {
    pub subscription_id: String,
    pub transaction_id: String,
    pub eidos: Vec<Value>,
}

/// High-level events returned by [`Subscriber::next_event`].
#[derive(Debug, Clone)]
pub enum SubscriberEvent {
    Event(DeliveredEvent),
    Terminated {
        request_id: String,
        subscription_id: String,
    },
    SubscribeResponse(SubscribeResponse),
    UnsubscribeResponse(UnsubscribeResponse),
    UnsupportedResponse(UnsupportedResponse),
    Closed,
}

/// Mutual-TLS NENA-STA-024 WebSocket subscriber.
pub struct Subscriber {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    negotiated_protocol: String,
}

impl Subscriber {
    /// Connects to an STA-024 WebSocket notifier (`wss://.../IncidentData/subscribe`)
    /// using mutual TLS and negotiating `emergency-ent1.1` / `emergency-ent1.0`.
    pub async fn connect(ws_url: &str, mtls: &MtlsConfig) -> Result<Self, ClientError> {
        let tls_cfg = build_client_tls_config(mtls)?;
        let connector = Connector::Rustls(tls_cfg);

        let mut req = ws_url
            .into_client_request()
            .map_err(|err| ClientError::InvalidRequest(err.to_string()))?;
        req.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_static("emergency-ent1.1, emergency-ent1.0"),
        );

        let mut ws_cfg = WebSocketConfig::default();
        ws_cfg.max_message_size = Some(MAX_EVENT_FRAME_BYTES);
        ws_cfg.max_frame_size = Some(MAX_EVENT_FRAME_BYTES);

        let (ws, resp) =
            connect_async_tls_with_config(req, Some(ws_cfg), false, Some(connector)).await?;

        let proto = resp
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .map(str::to_owned);
        if !matches!(proto.as_deref(), Some(SUBPROTOCOL_V1_1 | SUBPROTOCOL_V1_0)) {
            return Err(ClientError::BadSubprotocol(proto));
        }

        Ok(Self {
            ws,
            negotiated_protocol: proto.unwrap_or_else(|| SUBPROTOCOL_V1_1.to_owned()),
        })
    }

    pub fn negotiated_protocol(&self) -> &str {
        &self.negotiated_protocol
    }

    /// Sends one typed [`SubscriberMessage`] over the WebSocket.
    pub async fn send(&mut self, msg: &SubscriberMessage) -> Result<(), ClientError> {
        let text = serde_json::to_string(msg)?;
        self.ws.send(Message::Text(text.into())).await?;
        Ok(())
    }

    /// Sends raw JSON text (useful for negative/conformance testing).
    pub async fn send_raw_text(&mut self, raw: impl Into<String>) -> Result<(), ClientError> {
        self.ws.send(Message::Text(raw.into().into())).await?;
        Ok(())
    }

    /// Subscribes to `"new"` incidents (receives all currently active incidents
    /// immediately plus newly opened/reopened incidents).
    pub async fn send_subscribe_new(
        &mut self,
        opts: &SubscribeOptions,
    ) -> Result<String, ClientError> {
        let req_id = Uuid::new_v4().to_string();
        let req = SubscribeRequest {
            request_id: req_id.clone(),
            request_type: Some("EIDO".to_owned()),
            request_sub_type: Some(RequestSubType::New),
            request_accepts: Some(DEFAULT_REQUEST_ACCEPTS.to_owned()),
            qual_filter: None,
            qual_filter_eval_period: None,
            min_rate: opts.min_rate.map(|v| v as i64),
            max_rate: opts.max_rate.map(|v| v as i64),
            subscription_id: None,
            incident_id: None,
            unit_id: None,
            expires: opts.expires.map(|v| v as i64),
        };
        self.send(&SubscriberMessage::Subscribe(req)).await?;
        Ok(req_id)
    }

    /// Subscribes to all updates for one specific incident (`requestSubType: "single"`).
    pub async fn send_subscribe_single(
        &mut self,
        incident_id: impl Into<String>,
        opts: &SubscribeOptions,
    ) -> Result<String, ClientError> {
        let req_id = Uuid::new_v4().to_string();
        let req = SubscribeRequest {
            request_id: req_id.clone(),
            request_type: Some("EIDO".to_owned()),
            request_sub_type: Some(RequestSubType::Single),
            request_accepts: Some(DEFAULT_REQUEST_ACCEPTS.to_owned()),
            qual_filter: None,
            qual_filter_eval_period: None,
            min_rate: opts.min_rate.map(|v| v as i64),
            max_rate: opts.max_rate.map(|v| v as i64),
            subscription_id: None,
            incident_id: Some(incident_id.into()),
            unit_id: None,
            expires: opts.expires.map(|v| v as i64),
        };
        self.send(&SubscriberMessage::Subscribe(req)).await?;
        Ok(req_id)
    }

    /// Renews an existing subscription's expiry timer (section 3.3.1).
    pub async fn send_renew(
        &mut self,
        subscription_id: impl Into<String>,
        expires: Option<u64>,
    ) -> Result<String, ClientError> {
        let req_id = Uuid::new_v4().to_string();
        let req = SubscribeRequest {
            request_id: req_id.clone(),
            request_type: None,
            request_sub_type: None,
            request_accepts: None,
            qual_filter: None,
            qual_filter_eval_period: None,
            min_rate: None,
            max_rate: None,
            subscription_id: Some(subscription_id.into()),
            incident_id: None,
            unit_id: None,
            expires: expires.map(|v| v as i64),
        };
        self.send(&SubscriberMessage::Subscribe(req)).await?;
        Ok(req_id)
    }

    /// Cancels an active subscription (`unsubscribe`).
    pub async fn send_unsubscribe(
        &mut self,
        subscription_id: impl Into<String>,
    ) -> Result<String, ClientError> {
        let req_id = Uuid::new_v4().to_string();
        self.send(&SubscriberMessage::Unsubscribe(UnsubscribeRequest {
            request_id: req_id.clone(),
            subscription_id: subscription_id.into(),
        }))
        .await?;
        Ok(req_id)
    }

    /// Sends an STA-024 `eventResponse` acknowledging a received notification.
    pub async fn ack_event(
        &mut self,
        transaction_id: impl Into<String>,
        status_code: u16,
        status_text: impl Into<String>,
    ) -> Result<(), ClientError> {
        self.send(&SubscriberMessage::EventResponse(EventResponse {
            transaction_id: transaction_id.into(),
            status_code,
            status_text: status_text.into(),
        }))
        .await
    }

    /// Sends an STA-024 `terminateResponse` acknowledging server termination.
    pub async fn ack_terminate(
        &mut self,
        request_id: impl Into<String>,
        subscription_id: impl Into<String>,
        status_code: u16,
        status_text: impl Into<String>,
    ) -> Result<(), ClientError> {
        self.send(&SubscriberMessage::TerminateResponse(TerminateResponse {
            request_id: request_id.into(),
            subscription_id: subscription_id.into(),
            status_code,
            status_text: status_text.into(),
        }))
        .await
    }

    /// Reads the next parsed notifier message from the WebSocket.
    pub async fn next_event(&mut self) -> Result<SubscriberEvent, ClientError> {
        loop {
            let Some(frame) = self.ws.next().await else {
                return Ok(SubscriberEvent::Closed);
            };
            match frame? {
                Message::Text(text) => {
                    let msg: NotifierMessage = serde_json::from_str(text.as_ref())?;
                    return Ok(match msg {
                        NotifierMessage::Event(ev) => SubscriberEvent::Event(DeliveredEvent {
                            subscription_id: ev.subscription_id,
                            transaction_id: ev.transaction_id,
                            eidos: ev.notification,
                        }),
                        NotifierMessage::Terminate(term) => SubscriberEvent::Terminated {
                            request_id: term.request_id,
                            subscription_id: term.subscription_id,
                        },
                        NotifierMessage::SubscribeResponse(r) => {
                            SubscriberEvent::SubscribeResponse(r)
                        }
                        NotifierMessage::UnsubscribeResponse(r) => {
                            SubscriberEvent::UnsubscribeResponse(r)
                        }
                        NotifierMessage::Response(r) => SubscriberEvent::UnsupportedResponse(r),
                    });
                }
                Message::Ping(payload) => {
                    self.ws.send(Message::Pong(payload)).await?;
                }
                Message::Pong(_) => {}
                Message::Close(_) => return Ok(SubscriberEvent::Closed),
                Message::Binary(_) | Message::Frame(_) => {}
            }
        }
    }

    pub async fn close(&mut self) -> Result<(), ClientError> {
        self.ws.close(None).await?;
        Ok(())
    }
}

/// Mutual-TLS client for the STA-024 Incident Data Retrieval Service
/// (`/IncidentData/Versions`, `/IncidentData/v1/incidents/{incidentID}`) and
/// local `/publish` ingest endpoint.
#[derive(Clone)]
pub struct RetrievalClient {
    base_url: String,
    http: reqwest::Client,
}

impl RetrievalClient {
    pub fn new(base_url: impl Into<String>, mtls: &MtlsConfig) -> Result<Self, ClientError> {
        let http = build_reqwest_mtls_client(mtls)?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            http,
        })
    }

    /// Queries `GET /IncidentData/Versions`.
    pub async fn versions(&self) -> Result<Vec<ServiceVersion>, ClientError> {
        let url = format!("{}/IncidentData/Versions", self.base_url);
        let resp = self.http.get(&url).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(ClientError::HttpStatus {
                status: status.as_u16(),
                body: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Queries `GET /IncidentData/v1/incidents/{incidentID}` with
    /// `Accept: application/emergency.eido+json; version="1"`.
    pub async fn get_incident(&self, incident_id: &str) -> Result<Value, ClientError> {
        self.get_incident_with_accept(incident_id, Some(DEFAULT_REQUEST_ACCEPTS))
            .await
    }

    pub async fn get_incident_with_accept(
        &self,
        incident_id: &str,
        accept: Option<&str>,
    ) -> Result<Value, ClientError> {
        let encoded = percent_encode_path_segment(incident_id);
        let url = format!("{}/IncidentData/v1/incidents/{encoded}", self.base_url);
        let mut req = self.http.get(&url);
        if let Some(val) = accept {
            req = req.header(ACCEPT, val);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(ClientError::HttpStatus {
                status: status.as_u16(),
                body: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Publishes one EIDO JSON payload to `POST /publish` over mTLS.
    pub async fn publish_eido_bytes(&self, bytes: Vec<u8>) -> Result<Value, ClientError> {
        let url = format!("{}/publish", self.base_url);
        let resp = self
            .http
            .post(&url)
            .header(CONTENT_TYPE, EIDO_MIME_TYPE)
            .body(bytes)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(ClientError::HttpStatus {
                status: status.as_u16(),
                body: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }
}

fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}
