//! View-only multi-agency incident board subscribing to one or more
//! `NENA-STA-024.1.1-2025` mutual-TLS EIDO feeds.
//!
//! Strictly read-only: no endpoint or client control modifies incidents,
//! dispatches units, or issues STA-024 push commands (`docs/ROADMAP.md`, Rule 10).

pub mod extract;
pub mod feed;
pub mod labels;
pub mod server;
pub mod state;
pub mod ui;

pub use extract::{
    BoardIncident, BoardLocation, BoardNote, BoardUnit, QueueBucket, extract_incident,
};
pub use feed::{DEFAULT_MIN_RATE_SECS, DEFAULT_STALE_AFTER_SECS, SourceFeedConfig};
pub use server::{BoardConfig, BoardError, BoardServer};
pub use state::{BoardIncidentView, BoardSnapshot, BoardState, FeedHealth, FeedStatus};
