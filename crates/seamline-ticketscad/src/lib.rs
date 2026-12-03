//! Adapter for unmodified **TicketsCAD v4** (`openises/TicketsCAD`).
//!
//! Converts live TicketsCAD External API v1 responses and signed outbound
//! webhooks (`X-Webhook-Signature-V2`) into [`seamline_map::SourceIncident`]
//! snapshots and NENA EIDO documents via [`seamline_map::to_eido`].
//!
//! Because TicketsCAD's External API v1 is read/write asymmetric —
//! `GET /api/external/v1/incidents/<id>` returns only the `ticket` row and
//! omits both unit assignments and incident action notes, while the assignment
//! and note endpoints have no `GET` handler (see `docs/GAPS.md`, G-29) —
//! [`state::IncidentStore`] accumulates assignment and note state from the
//! verified webhook stream and combines it with authoritative REST fetches.

pub mod client;
pub mod model;
pub mod normalize;
pub mod server;
pub mod state;
pub mod webhook;

pub use client::{ClientError, TicketsCadClient};
pub use normalize::{NormalizeConfig, NormalizeResult, normalize_incident};
pub use server::{EmittedSnapshot, ListenerConfig, ServerError, run_listener};
pub use state::{IncidentStore, TrackedAssignment, TrackedNote};
pub use webhook::{DeliveryDeduper, ParsedEvent, VerifyError, sign_v2, verify_signature_v2};
