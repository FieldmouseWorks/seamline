//! Strict TOML agency profile configuration for `SIX -> EIDO` compilation.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use seamline_eido::ids::{AgencyId, ElementId};
use seamline_eido::registry::AgencyRole;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Supported `AgencyProfile` TOML format version.
pub const AGENCY_PROFILE_VERSION: u32 = 1;
/// Upper bound for `pidf_retention_seconds` (10 years) so checked RFC 4119
/// retention expiry arithmetic never overflows supported timestamp ranges.
pub const MAX_PIDF_RETENTION_SECONDS: i64 = 315_360_000;

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("cannot read agency profile {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid agency profile TOML {}: {source}", path.display())]
    Toml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid agency profile: {0}")]
    Invalid(String),
}

/// Per-agency EIDO directory metadata (`agencyType` and `agencyRoleDescriptionRegistryText`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileAgencyEntry {
    /// Non-empty `urn:emergency:service:responder` labels (e.g. `["fire"]`, `["psap"]`).
    pub agency_type: Vec<String>,
    /// Non-empty STA-021 §3.1 agency roles (e.g. `["Dispatched"]`).
    pub roles: Vec<AgencyRole>,
}

/// Agency-specific compilation policy, issuing element identity, directory,
/// registry edition defaults, and PIDF-LO usage rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgencyProfile {
    pub profile_version: u32,
    pub issuing_element: ElementId,
    pub owning_agency: AgencyId,
    #[serde(default = "default_owning_agency_type")]
    pub owning_agency_type: Vec<String>,
    #[serde(default = "default_owning_agency_roles")]
    pub owning_agency_roles: Vec<AgencyRole>,
    /// Agent role token for synthetic `G-08` unit-level role agents (default: `"Responder"`).
    #[serde(default = "default_unit_role_agent_role")]
    pub unit_role_agent_role: String,
    /// Agent role token for dispatcher/system actors (default: `"Dispatcher"`).
    #[serde(default = "default_dispatcher_agent_role")]
    pub dispatcher_agent_role: String,
    /// If true, block compilation when authorized units lack authoritative crew agents.
    #[serde(default)]
    pub require_crew_agents: bool,
    /// If true, emit a `[INCOMPLETE NARRATIVE]` advisory note when note capture is partial/unknown.
    #[serde(default)]
    pub compatibility_advisory: bool,
    /// Explicit authorization to issue new EIDO tracking URNs via durable identity
    /// reservation when an incident lacks an upstream `trackingId` (default: false).
    #[serde(default)]
    pub allow_identity_issuance: bool,
    /// Trusted local registry editions used when a feed does not declare a key.
    #[serde(default)]
    pub default_registries: BTreeMap<String, String>,
    /// RFC 4119 `<gp:retransmission-allowed>` (defaults to restrictive `Some(false)`).
    #[serde(default = "default_pidf_retransmission_allowed")]
    pub pidf_retransmission_allowed: Option<bool>,
    /// Optional relative retention TTL in seconds emitted as `<gp:retention-expiry>`.
    #[serde(default)]
    pub pidf_retention_seconds: Option<i64>,
    /// Directory of partner/responder agencies keyed by lowercase DNS domain.
    #[serde(default)]
    pub agencies: BTreeMap<String, ProfileAgencyEntry>,
}

fn default_owning_agency_type() -> Vec<String> {
    vec!["psap".to_owned()]
}

fn default_owning_agency_roles() -> Vec<AgencyRole> {
    vec![
        AgencyRole::new("CallReceiving").expect("valid static AgencyRole"),
        AgencyRole::new("Dispatching").expect("valid static AgencyRole"),
    ]
}

fn default_unit_role_agent_role() -> String {
    "Responder".to_owned()
}

fn default_dispatcher_agent_role() -> String {
    "Dispatcher".to_owned()
}

const fn default_pidf_retransmission_allowed() -> Option<bool> {
    Some(false)
}

impl AgencyProfile {
    /// Loads and strictly validates an `AgencyProfile` TOML file.
    pub fn load(path: &Path) -> Result<Self, ProfileError> {
        let raw = fs::read_to_string(path).map_err(|source| ProfileError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_toml(&raw, path)
    }

    pub fn parse_toml(raw: &str, path: &Path) -> Result<Self, ProfileError> {
        let profile: Self = toml::from_str(raw).map_err(|source| ProfileError::Toml {
            path: path.to_path_buf(),
            source,
        })?;
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.profile_version != AGENCY_PROFILE_VERSION {
            return Err(ProfileError::Invalid(format!(
                "unsupported profile_version {} (expected {AGENCY_PROFILE_VERSION})",
                self.profile_version
            )));
        }
        if self.owning_agency_type.is_empty()
            || self.owning_agency_type.iter().any(|t| t.trim().is_empty())
        {
            return Err(ProfileError::Invalid(
                "owning_agency_type must contain at least one non-empty responder service token"
                    .into(),
            ));
        }
        if self.owning_agency_roles.is_empty() {
            return Err(ProfileError::Invalid(
                "owning_agency_roles must contain at least one valid EIDO AgencyRole".into(),
            ));
        }
        if self.unit_role_agent_role.trim().is_empty() {
            return Err(ProfileError::Invalid(
                "unit_role_agent_role cannot be empty".into(),
            ));
        }
        if self.dispatcher_agent_role.trim().is_empty() {
            return Err(ProfileError::Invalid(
                "dispatcher_agent_role cannot be empty".into(),
            ));
        }
        if let Some(secs) = self.pidf_retention_seconds
            && !(1..=MAX_PIDF_RETENTION_SECONDS).contains(&secs)
        {
            return Err(ProfileError::Invalid(format!(
                "pidf_retention_seconds must be within 1..={MAX_PIDF_RETENTION_SECONDS} when configured"
            )));
        }
        for (domain, entry) in &self.agencies {
            AgencyId::new(domain).map_err(|e| ProfileError::Invalid(e.to_string()))?;
            if entry.agency_type.is_empty() || entry.agency_type.iter().any(|t| t.trim().is_empty())
            {
                return Err(ProfileError::Invalid(format!(
                    "agencies.{domain}.agency_type must be non-empty"
                )));
            }
            if entry.roles.is_empty() {
                return Err(ProfileError::Invalid(format!(
                    "agencies.{domain}.roles must be non-empty"
                )));
            }
        }
        Ok(())
    }
}
