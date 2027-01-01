//! Narrow EIDO gateway resolution contract in `seamline-six` (zero
//! `seamline-eido` or XML dependencies).
//!
//! Implemented externally by `seamline-six-eido` and installed optionally into
//! [`crate::http::SixServer`] for Direct-mode authorized EIDO export.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::model::{AgencyEntry, Incident, IncidentDetail};

/// Whole-document compilation fidelity classification (`spec/profiles/us-nena.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EidoFidelity {
    Exact,
    Projected,
    Blocked,
}

/// Authorized, policy-projected incident + exact bound optional detail passed
/// into [`EidoResolver::resolve`].
#[derive(Debug, Clone)]
pub struct AuthorizedIncident<'a> {
    pub publisher: &'a str,
    pub agency: &'a str,
    pub feed: &'a str,
    pub published_at: OffsetDateTime,
    pub registries: &'a BTreeMap<String, String>,
    pub agencies: &'a [AgencyEntry],
    /// Feed-level `criticalExtensions` from the authoritative roster/observation
    /// envelope so EIDO compilation can block unsupported feed-level extensions.
    pub feed_critical_extensions: &'a [String],
    pub incident: &'a Incident,
    pub detail: Option<&'a IncidentDetail>,
}

/// Validated EIDO JSON bytes and safe fidelity metadata returned by an
/// [`EidoResolver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEido {
    pub json_bytes: Vec<u8>,
    pub fidelity: EidoFidelity,
    pub subset_exact: bool,
    pub diagnostic_codes: Vec<String>,
}

/// Errors returned by [`EidoResolver::resolve`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EidoResolveError {
    #[error("authorized incident not found for EIDO export")]
    NotFound,
    #[error("caller is not authorized for EIDO export")]
    Forbidden,
    #[error("EIDO compilation blocked by profile or standards prerequisites")]
    Blocked,
    #[error("EIDO resolver temporarily unavailable")]
    Unavailable,
    #[error("compiled EIDO failed independent validation gate")]
    InvalidOutput,
    #[error("compiled EIDO exceeds permitted response size limit")]
    LimitExceeded,
}

/// Object-safe resolver contract connecting `seamline-six` Direct HTTP servers
/// to an external EIDO compiler (`seamline-six-eido`) without leaking EIDO
/// types into `seamline-six`.
pub trait EidoResolver: Send + Sync {
    fn resolve(&self, input: AuthorizedIncident<'_>) -> Result<ResolvedEido, EidoResolveError>;
}
