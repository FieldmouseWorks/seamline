//! Conditional `SIX` v0.1 -> NENA `EIDO` 1.0 incident compiler, strict TOML
//! agency profiles, independent reverse-subset projector, and read-only
//! Direct-mode [`seamline_six::EidoResolver`].

pub mod compile;
pub mod profile;
pub mod project;
pub mod resolver;

pub use compile::{
    CompileResult, Diagnostic, DiagnosticCode, Fidelity, MAX_EIDO_BYTES,
    PINNED_NENA_OPENAPI_SHA256, Severity, compile_incident, issue_or_lookup_tracking_id,
};
pub use profile::{AGENCY_PROFILE_VERSION, AgencyProfile, ProfileAgencyEntry, ProfileError};
pub use project::{
    ProjectError, ProjectedDisposition, ProjectedPoint, ProjectedSubset, ProjectedUnit,
    decode_note_html, project_raw_eido, verify_subset_equality,
};
pub use resolver::{DirectEidoResolver, FeedEidoBinding, ResolverInitError};
