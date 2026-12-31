//! Reference implementation of **NENA-STA-024.1.1-2025** EIDO conveyance
//! (WebSocket subscribe/notify over mutual TLS + Incident Data Retrieval API).
//!
//! Across NENA-STA-024 conveyance, only valid NENA EIDO JSON crosses the wire
//! (`docs/ROADMAP.md`, Rule 2).
//! Transport authentication requires mutual TLS with standard PEM CA,
//! certificate, and private-key files (`tls`), plus a pure-Rust local test CA
//! generator so real NG9-1-1 / PCA credentials can replace test certs with zero
//! code changes (`docs/GAPS.md`, G-12 and G-41).
//!
//! View-only per Rule 10: push write commands (`requestForService`,
//! `resourceMessage`, `requestAwareness`, `cancelRequest`) return `501 Not
//! implemented`, and `qualFilter` (`m4` + POSIX `expr`) is refused with
//! `406 Not Acceptable` (`docs/GAPS.md`, G-39).

pub mod audit;
pub mod client;
pub mod protocol;
pub mod server;
pub mod store;
pub mod tls;

pub use audit::{AuditLog, AuditRecord};
pub use client::{
    ClientError, DeliveredEvent, RetrievalClient, SubscribeOptions, Subscriber, SubscriberEvent,
};
pub use protocol::{
    EIDO_MIME_TYPE, MAX_EIDO_BYTES, MAX_EVENT_FRAME_BYTES, MAX_SUBSCRIBE_BYTES, SUBPROTOCOL_V1_0,
    SUBPROTOCOL_V1_1,
};
pub use server::{ConveyServer, ServerConfig, ServerError};
pub use store::{EidoValidator, IncidentStore, PublishError, StoredIncident, StoredResource};
pub use tls::{GeneratedPki, MtlsConfig, TlsError, generate_dev_pki};
