//! Read-only [`seamline_six::EidoResolver`] implementation for Direct-mode
//! `GET /six/v1/feeds/{feed}/incidents/{id}/eido`.
//!
//! Strictly read-only: NEVER allocates or mutates durable EIDO tracking URNs
//! during HTTP `GET`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use seamline_check::Schema;
use seamline_six::{
    AuthorizedIncident, EidoFidelity, EidoResolveError, EidoResolver, IdentityReader,
    IdentityScope, ResolvedEido,
};

use crate::compile::{DiagnosticCode, Fidelity, PINNED_NENA_OPENAPI_SHA256, compile_incident};
use crate::profile::{AgencyProfile, ProfileError};

#[derive(Debug, thiserror::Error)]
pub enum ResolverInitError {
    #[error(transparent)]
    Profile(#[from] ProfileError),
    #[error("cannot load pinned NENA OpenAPI schema {}: {detail}", path.display())]
    Schema {
        path: std::path::PathBuf,
        detail: String,
    },
    #[error(
        "schema {} SHA-256 digest mismatch (expected pinned NENA digest {expected}, got {actual})",
        path.display()
    )]
    SchemaDigestMismatch {
        path: std::path::PathBuf,
        expected: &'static str,
        actual: String,
    },
}

/// Per-feed configuration for [`DirectEidoResolver`].
#[derive(Clone)]
pub struct FeedEidoBinding {
    pub profile: AgencyProfile,
    pub schema: Arc<Schema>,
    /// Optional read-only snapshot of previously issued EIDO tracking URNs
    /// (`six_incident_id -> urn`). HTTP GET never allocates new URNs.
    pub issued_urns: BTreeMap<String, String>,
    /// Optional read-only durable identity ledger reader scoped by
    /// `(issuer, publisher, six_incident_id)` so URNs issued via `six eido`
    /// resolve cleanly over Direct HTTP GET (strictly read-only).
    pub identity_reader: Option<Arc<dyn IdentityReader>>,
}

impl FeedEidoBinding {
    /// Attaches a strictly read-only [`IdentityReader`] for looking up
    /// previously issued EIDO tracking URNs without ever allocating new ones.
    pub fn with_identity_reader(mut self, reader: Arc<dyn IdentityReader>) -> Self {
        self.identity_reader = Some(reader);
        self
    }
}

/// Thread-safe, strictly read-only [`EidoResolver`] mapping configured Direct
/// feed slugs to their validated [`AgencyProfile`] and pinned NENA OpenAPI
/// [`Schema`].
pub struct DirectEidoResolver {
    feeds: BTreeMap<String, FeedEidoBinding>,
}

impl DirectEidoResolver {
    pub fn new(feeds: BTreeMap<String, FeedEidoBinding>) -> Self {
        Self { feeds }
    }

    /// Loads an [`AgencyProfile`] and pinned NENA OpenAPI [`Schema`] for one
    /// feed, applying optional `require_crew_agents` and
    /// `compatibility_advisory` overrides from `six.toml`.
    pub fn load_binding(
        profile_path: &Path,
        schema_path: &Path,
        require_crew_agents_override: bool,
        compatibility_advisory_override: bool,
    ) -> Result<FeedEidoBinding, ResolverInitError> {
        let mut profile = AgencyProfile::load(profile_path)?;
        if require_crew_agents_override {
            profile.require_crew_agents = true;
        }
        if compatibility_advisory_override {
            profile.compatibility_advisory = true;
        }
        let schema = Schema::load(schema_path).map_err(|e| ResolverInitError::Schema {
            path: schema_path.to_path_buf(),
            detail: e.to_string(),
        })?;
        if schema.sha256 != PINNED_NENA_OPENAPI_SHA256 {
            return Err(ResolverInitError::SchemaDigestMismatch {
                path: schema_path.to_path_buf(),
                expected: PINNED_NENA_OPENAPI_SHA256,
                actual: schema.sha256,
            });
        }
        Ok(FeedEidoBinding {
            profile,
            schema: Arc::new(schema),
            issued_urns: BTreeMap::new(),
            identity_reader: None,
        })
    }
}

impl EidoResolver for DirectEidoResolver {
    fn resolve(&self, input: AuthorizedIncident<'_>) -> Result<ResolvedEido, EidoResolveError> {
        let Some(binding) = self.feeds.get(input.feed) else {
            return Err(EidoResolveError::NotFound);
        };

        // Read-only HTTP GET MUST NEVER allocate a new tracking URN; consult
        // only pre-issued snapshot or read-only durable ledger lookup.
        let looked_up: Option<String> = match binding.issued_urns.get(&input.incident.id) {
            Some(urn) => Some(urn.clone()),
            None => match &binding.identity_reader {
                Some(reader) => reader
                    .lookup_id(
                        input.publisher,
                        &IdentityScope::EidoIncident {
                            issuer: binding.profile.issuing_element.to_string(),
                        },
                        &input.incident.id,
                    )
                    .map_err(|_| EidoResolveError::Unavailable)?,
                None => None,
            },
        };
        let result = compile_incident(
            &input,
            &binding.profile,
            looked_up.as_deref(),
            &binding.schema,
        );

        if result.fidelity == Fidelity::Blocked {
            let has_internal_gate_err = result.diagnostics.iter().any(|d| {
                matches!(
                    d.code,
                    DiagnosticCode::ValidationGateFailed
                        | DiagnosticCode::ReverseProjectionMismatch
                )
            });
            if has_internal_gate_err {
                return Err(EidoResolveError::InvalidOutput);
            }
            if result
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::OutputTooLarge)
            {
                return Err(EidoResolveError::LimitExceeded);
            }
            return Err(EidoResolveError::Blocked);
        }

        let json_bytes = result.json_bytes.ok_or(EidoResolveError::InvalidOutput)?;
        let diagnostic_codes = result
            .diagnostics
            .iter()
            .map(|d| d.code.as_code_str())
            .collect();

        Ok(ResolvedEido {
            json_bytes,
            fidelity: EidoFidelity::from(result.fidelity),
            subset_exact: result.subset_exact,
            diagnostic_codes,
        })
    }
}
