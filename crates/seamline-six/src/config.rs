//! Strict TOML configuration loader for `seamline six` CLI and runtime
//! components (`#[serde(deny_unknown_fields)]`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::audit::{
    AuditMode, AuditOutboxLimits, DEFAULT_AUDIT_OUTBOX_MAX_BYTES, DEFAULT_AUDIT_OUTBOX_MAX_EVENTS,
    MAX_AUDIT_OUTBOX_BYTES_LIMIT, MAX_AUDIT_OUTBOX_EVENTS_LIMIT,
};
use crate::model::{FeedKind, SourceMode};
use crate::policy::DisclosurePolicy;
use crate::receiver::ReceiverConfig;
use crate::retention::{
    DEFAULT_RETENTION_SWEEP_SECONDS, MAX_RETENTION_DURATION_SECONDS, MAX_RETENTION_SWEEP_SECONDS,
    RetentionPolicy,
};

const MAX_POLL_SECONDS: u64 = 86_400;
const MAX_STALE_SECONDS: i64 = 86_400;
const MAX_FUTURE_SKEW_SECONDS: i64 = 3_600;
const MAX_LONG_POLL_WAIT_SECONDS: u64 = 120;
const MAX_LONG_POLL_WAITERS: usize = 10_000;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read config {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid TOML config {}: {source}", path.display())]
    Toml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerMode {
    Direct,
    Exchange,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageBackendKind {
    #[default]
    Fs,
    Sqlite,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default)]
    pub backend: StorageBackendKind,
    /// SQLite database file path (required exclusively when `backend = "sqlite"`).
    #[serde(default)]
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default)]
    pub mode: AuditMode,
    /// Local durable JSONL audit journal path (required when `mode = "required"`).
    #[serde(default)]
    pub journal: Option<PathBuf>,
    #[serde(default = "default_outbox_max_events")]
    pub outbox_max_events: usize,
    #[serde(default = "default_outbox_max_bytes")]
    pub outbox_max_bytes: usize,
}

const fn default_outbox_max_events() -> usize {
    DEFAULT_AUDIT_OUTBOX_MAX_EVENTS
}

const fn default_outbox_max_bytes() -> usize {
    DEFAULT_AUDIT_OUTBOX_MAX_BYTES
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            mode: AuditMode::BestEffort,
            journal: None,
            outbox_max_events: default_outbox_max_events(),
            outbox_max_bytes: default_outbox_max_bytes(),
        }
    }
}

impl AuditConfig {
    pub fn outbox_limits(&self) -> AuditOutboxLimits {
        AuditOutboxLimits {
            max_events: self.outbox_max_events,
            max_bytes: self.outbox_max_bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    #[serde(default = "default_sweep_seconds")]
    pub sweep_seconds: u64,
    #[serde(default)]
    pub purge_aged_observations: bool,
    /// Optional exchange payload TTL in seconds; absence preserves indefinite retention.
    #[serde(default)]
    pub exchange_payload_seconds: Option<i64>,
}

const fn default_sweep_seconds() -> u64 {
    DEFAULT_RETENTION_SWEEP_SECONDS
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            sweep_seconds: default_sweep_seconds(),
            purge_aged_observations: false,
            exchange_payload_seconds: None,
        }
    }
}

/// Exchange-only `Prefer: wait` long-poll settings (`[server.long_poll]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LongPollConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_wait_seconds")]
    pub max_wait_seconds: u64,
    #[serde(default = "default_max_waiters")]
    pub max_waiters: usize,
    #[serde(default = "default_max_waiters_per_feed")]
    pub max_waiters_per_feed: usize,
    #[serde(default = "default_max_waiters_per_peer")]
    pub max_waiters_per_peer: usize,
}

const fn default_max_wait_seconds() -> u64 {
    30
}

const fn default_max_waiters() -> usize {
    256
}

const fn default_max_waiters_per_feed() -> usize {
    64
}

const fn default_max_waiters_per_peer() -> usize {
    8
}

impl Default for LongPollConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_wait_seconds: default_max_wait_seconds(),
            max_waiters: default_max_waiters(),
            max_waiters_per_feed: default_max_waiters_per_feed(),
            max_waiters_per_peer: default_max_waiters_per_peer(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub mode: ServerMode,
    pub listen: SocketAddr,
    pub publisher: String,
    pub agency: String,
    #[serde(default)]
    pub long_poll: LongPollConfig,
}

/// How a Direct-mode server reads feed content: from explicit local files
/// (`file` + optional `details_dir`) or directly from committed storage bundles
/// (`published`, avoiding plaintext JSON export files on the web server).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectSource {
    #[default]
    File,
    Published,
}

/// Optional Direct-mode incident EIDO export settings (`[feeds.<slug>.eido]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedEidoConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub profile: Option<PathBuf>,
    #[serde(default)]
    pub schema: Option<PathBuf>,
    #[serde(default)]
    pub require_crew_agents: bool,
    #[serde(default)]
    pub compatibility_advisory: bool,
    /// Authorized EIDO reader leaf SHA-256 hex fingerprints (MUST be an explicit
    /// subset of the enclosing feed's `read_sha256`).
    #[serde(default)]
    pub read_sha256: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedConfig {
    pub publisher: String,
    pub agency: String,
    #[serde(default = "default_feed_kind")]
    pub kind: FeedKind,
    #[serde(default)]
    pub mode: Option<SourceMode>,
    /// Direct-mode publication source (`file` or `published`).
    #[serde(default)]
    pub direct_source: DirectSource,
    /// Direct-mode local atomic JSON feed file path.
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// Direct-mode optional directory containing `<incident_id>.json` detail files.
    #[serde(default)]
    pub details_dir: Option<PathBuf>,
    /// Authorized reader leaf certificate SHA-256 hex fingerprints (64 hex chars).
    #[serde(default)]
    pub read_sha256: Vec<String>,
    /// Authorized writer leaf certificate SHA-256 hex fingerprints (exchange mode).
    #[serde(default)]
    pub write_sha256: Vec<String>,
    /// Authorized generation-reset leaf certificate SHA-256 hex fingerprints
    /// (MUST be a subset of `write_sha256`).
    #[serde(default)]
    pub reset_sha256: Vec<String>,
    /// Per-recipient publisher disclosure policy (defaults to conservative withheld).
    #[serde(default)]
    pub policy: DisclosurePolicy,
    /// Optional Direct-mode incident EIDO export configuration (disabled by default).
    #[serde(default)]
    pub eido: FeedEidoConfig,
}

const fn default_feed_kind() -> FeedKind {
    FeedKind::Incidents
}

/// Top-level `seamline six` TOML configuration.
///
/// Require only sections applicable to the selected command; relative paths are
/// resolved against the directory containing the config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SixConfig {
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    #[serde(default)]
    pub mapping: Option<PathBuf>,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub server: Option<ServerConfig>,
    #[serde(default)]
    pub receiver: ReceiverConfig,
    #[serde(default)]
    pub feeds: BTreeMap<String, FeedConfig>,
}

impl SixConfig {
    /// Loads and validates a TOML configuration file, resolving relative paths
    /// against the config file's parent directory.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let base_dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        Self::parse_with_base(&raw, base_dir, path)
    }

    pub fn parse_with_base(raw: &str, base_dir: &Path, path: &Path) -> Result<Self, ConfigError> {
        let mut cfg: Self = toml::from_str(raw).map_err(|source| ConfigError::Toml {
            path: path.to_path_buf(),
            source,
        })?;
        cfg.resolve_paths(base_dir);
        cfg.validate()?;
        Ok(cfg)
    }

    /// Combines `[retention]` and `[receiver]` into the effective [`RetentionPolicy`].
    pub fn effective_retention_policy(&self) -> RetentionPolicy {
        RetentionPolicy {
            sweep_seconds: self.retention.sweep_seconds,
            purge_aged_observations: self.retention.purge_aged_observations,
            exchange_payload_seconds: self.retention.exchange_payload_seconds,
            closed_retention_seconds: self.receiver.closed_retention_seconds,
            observation_age_seconds: self.receiver.observation_age_seconds,
        }
    }

    fn resolve_paths(&mut self, base: &Path) {
        let resolve = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        if let Some(p) = self.state_dir.as_mut() {
            resolve(p);
        }
        if let Some(p) = self.mapping.as_mut() {
            resolve(p);
        }
        if let Some(p) = self.storage.path.as_mut() {
            resolve(p);
        }
        if let Some(p) = self.audit.journal.as_mut() {
            resolve(p);
        }
        if let Some(tls) = self.tls.as_mut() {
            resolve(&mut tls.ca);
            resolve(&mut tls.cert);
            resolve(&mut tls.key);
        }
        for feed in self.feeds.values_mut() {
            if let Some(p) = feed.file.as_mut() {
                resolve(p);
            }
            if let Some(p) = feed.details_dir.as_mut() {
                resolve(p);
            }
            if let Some(p) = feed.eido.profile.as_mut() {
                resolve(p);
            }
            if let Some(p) = feed.eido.schema.as_mut() {
                resolve(p);
            }
        }
    }

    fn validate(&mut self) -> Result<(), ConfigError> {
        // Storage validation
        match self.storage.backend {
            StorageBackendKind::Fs => {
                if self.storage.path.is_some() {
                    return Err(ConfigError::Invalid(
                        "storage.path is only valid when storage.backend = \"sqlite\"".into(),
                    ));
                }
            }
            StorageBackendKind::Sqlite => {
                if self.storage.path.is_none() {
                    return Err(ConfigError::Invalid(
                        "storage.path is required when storage.backend = \"sqlite\"".into(),
                    ));
                }
            }
        }

        // Audit validation
        if self.audit.outbox_max_events == 0
            || self.audit.outbox_max_events > MAX_AUDIT_OUTBOX_EVENTS_LIMIT
        {
            return Err(ConfigError::Invalid(format!(
                "audit.outbox_max_events must be within 1..={MAX_AUDIT_OUTBOX_EVENTS_LIMIT}"
            )));
        }
        if self.audit.outbox_max_bytes == 0
            || self.audit.outbox_max_bytes > MAX_AUDIT_OUTBOX_BYTES_LIMIT
        {
            return Err(ConfigError::Invalid(format!(
                "audit.outbox_max_bytes must be within 1..={MAX_AUDIT_OUTBOX_BYTES_LIMIT}"
            )));
        }
        if self.audit.mode == AuditMode::Required && self.audit.journal.is_none() {
            return Err(ConfigError::Invalid(
                "audit.journal is required when audit.mode = \"required\"".into(),
            ));
        }

        // Retention validation
        if self.retention.sweep_seconds == 0
            || self.retention.sweep_seconds > MAX_RETENTION_SWEEP_SECONDS
        {
            return Err(ConfigError::Invalid(format!(
                "retention.sweep_seconds must be within 1..={MAX_RETENTION_SWEEP_SECONDS}"
            )));
        }
        if let Some(ttl) = self.retention.exchange_payload_seconds
            && (ttl <= 0 || ttl > MAX_RETENTION_DURATION_SECONDS)
        {
            return Err(ConfigError::Invalid(format!(
                "retention.exchange_payload_seconds must be within 1..={MAX_RETENTION_DURATION_SECONDS}"
            )));
        }

        // Receiver duration bounds
        if self.receiver.poll_seconds == 0 || self.receiver.poll_seconds > MAX_POLL_SECONDS {
            return Err(ConfigError::Invalid(format!(
                "receiver.poll_seconds must be within 1..={MAX_POLL_SECONDS}"
            )));
        }
        if self.receiver.stale_seconds <= 0 || self.receiver.stale_seconds > MAX_STALE_SECONDS {
            return Err(ConfigError::Invalid(format!(
                "receiver.stale_seconds must be within 1..={MAX_STALE_SECONDS}"
            )));
        }
        if self.receiver.max_future_skew_seconds < 0
            || self.receiver.max_future_skew_seconds > MAX_FUTURE_SKEW_SECONDS
        {
            return Err(ConfigError::Invalid(format!(
                "receiver.max_future_skew_seconds must be within 0..={MAX_FUTURE_SKEW_SECONDS}"
            )));
        }
        if self.receiver.observation_age_seconds <= 0
            || self.receiver.observation_age_seconds > MAX_RETENTION_DURATION_SECONDS
        {
            return Err(ConfigError::Invalid(format!(
                "receiver.observation_age_seconds must be within 1..={MAX_RETENTION_DURATION_SECONDS}"
            )));
        }
        if self.receiver.closed_retention_seconds < 0
            || self.receiver.closed_retention_seconds > MAX_RETENTION_DURATION_SECONDS
        {
            return Err(ConfigError::Invalid(format!(
                "receiver.closed_retention_seconds must be within 0..={MAX_RETENTION_DURATION_SECONDS}"
            )));
        }
        if let Some(remote) = &self.remote
            && !remote.starts_with("https://")
        {
            return Err(ConfigError::Invalid(format!(
                "remote {remote:?} must use https:// (SIX v0.1 forbids plaintext HTTP)"
            )));
        }

        let server_mode = self.server.as_ref().map(|s| s.mode);
        if let Some(srv) = &self.server {
            validate_domain(&srv.publisher, "server.publisher")?;
            validate_domain(&srv.agency, "server.agency")?;

            // Long-poll validation
            if srv.long_poll.enabled && srv.mode != ServerMode::Exchange {
                return Err(ConfigError::Invalid(
                    "server.long_poll.enabled is only permitted in exchange server mode".into(),
                ));
            }
            if srv.long_poll.max_wait_seconds == 0
                || srv.long_poll.max_wait_seconds > MAX_LONG_POLL_WAIT_SECONDS
            {
                return Err(ConfigError::Invalid(format!(
                    "server.long_poll.max_wait_seconds must be within 1..={MAX_LONG_POLL_WAIT_SECONDS}"
                )));
            }
            if srv.long_poll.max_waiters == 0 || srv.long_poll.max_waiters > MAX_LONG_POLL_WAITERS {
                return Err(ConfigError::Invalid(format!(
                    "server.long_poll.max_waiters must be within 1..={MAX_LONG_POLL_WAITERS}"
                )));
            }
            if srv.long_poll.max_waiters_per_feed == 0
                || srv.long_poll.max_waiters_per_feed > srv.long_poll.max_waiters
            {
                return Err(ConfigError::Invalid(
                    "server.long_poll.max_waiters_per_feed must be within 1..=max_waiters".into(),
                ));
            }
            if srv.long_poll.max_waiters_per_peer == 0
                || srv.long_poll.max_waiters_per_peer > srv.long_poll.max_waiters_per_feed
            {
                return Err(ConfigError::Invalid(
                    "server.long_poll.max_waiters_per_peer must be within 1..=max_waiters_per_feed"
                        .into(),
                ));
            }
        }

        validate_feeds_map(&mut self.feeds, server_mode)?;

        Ok(())
    }

    pub fn feed(&self, slug: &str) -> Result<&FeedConfig, ConfigError> {
        self.feeds
            .get(slug)
            .ok_or_else(|| ConfigError::Invalid(format!("feed {slug:?} is not configured")))
    }

    pub fn require_state_dir(&self) -> Result<&Path, ConfigError> {
        self.state_dir
            .as_deref()
            .ok_or_else(|| ConfigError::Invalid("state_dir is required".into()))
    }

    pub fn require_tls(&self) -> Result<&TlsConfig, ConfigError> {
        self.tls
            .as_ref()
            .ok_or_else(|| ConfigError::Invalid("[tls] section is required".into()))
    }

    pub fn require_server(&self) -> Result<&ServerConfig, ConfigError> {
        self.server
            .as_ref()
            .ok_or_else(|| ConfigError::Invalid("[server] section is required".into()))
    }

    pub fn require_remote(&self) -> Result<&str, ConfigError> {
        self.remote
            .as_deref()
            .ok_or_else(|| ConfigError::Invalid("remote URL is required".into()))
    }
}

/// Validates and normalizes a feed configuration map (reused during initial
/// startup AND atomic live grant reload).
pub fn validate_feeds_map(
    feeds: &mut BTreeMap<String, FeedConfig>,
    server_mode: Option<ServerMode>,
) -> Result<(), ConfigError> {
    for (slug, feed) in feeds.iter_mut() {
        validate_slug(slug)?;
        validate_domain(&feed.publisher, &format!("feeds.{slug}.publisher"))?;
        validate_domain(&feed.agency, &format!("feeds.{slug}.agency"))?;

        normalize_fingerprints(&mut feed.read_sha256, &format!("feeds.{slug}.read_sha256"))?;
        normalize_fingerprints(
            &mut feed.write_sha256,
            &format!("feeds.{slug}.write_sha256"),
        )?;
        normalize_fingerprints(
            &mut feed.reset_sha256,
            &format!("feeds.{slug}.reset_sha256"),
        )?;
        normalize_fingerprints(
            &mut feed.eido.read_sha256,
            &format!("feeds.{slug}.eido.read_sha256"),
        )?;

        let writers: BTreeSet<&str> = feed.write_sha256.iter().map(String::as_str).collect();
        for reset_fp in &feed.reset_sha256 {
            if !writers.contains(reset_fp.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "feeds.{slug}.reset_sha256 contains {reset_fp} without a matching write_sha256 grant"
                )));
            }
        }

        let readers: BTreeSet<&str> = feed.read_sha256.iter().map(String::as_str).collect();
        for eido_fp in &feed.eido.read_sha256 {
            if !readers.contains(eido_fp.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "feeds.{slug}.eido.read_sha256 contains {eido_fp} without a matching feed read_sha256 grant"
                )));
            }
        }

        if feed.direct_source == DirectSource::Published
            && (feed.file.is_some() || feed.details_dir.is_some())
        {
            return Err(ConfigError::Invalid(format!(
                "feeds.{slug}: direct_source = \"published\" is mutually exclusive with file/details_dir"
            )));
        }

        if feed.eido.enabled {
            if feed.kind != FeedKind::Incidents {
                return Err(ConfigError::Invalid(format!(
                    "feeds.{slug}.eido.enabled is only valid for kind = \"incidents\""
                )));
            }
            if feed.eido.profile.is_none() {
                return Err(ConfigError::Invalid(format!(
                    "feeds.{slug}.eido.profile is required when eido.enabled = true"
                )));
            }
            if feed.eido.schema.is_none() {
                return Err(ConfigError::Invalid(format!(
                    "feeds.{slug}.eido.schema is required when eido.enabled = true"
                )));
            }
            if feed.eido.read_sha256.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "feeds.{slug}.eido.read_sha256 must authorize at least one EIDO reader when eido.enabled = true"
                )));
            }
        }

        if let Some(mode) = server_mode {
            match mode {
                ServerMode::Direct => {
                    if feed.direct_source == DirectSource::File && feed.file.is_none() {
                        return Err(ConfigError::Invalid(format!(
                            "feeds.{slug}.file is required in direct server mode when direct_source = \"file\""
                        )));
                    }
                    if !feed.write_sha256.is_empty() || !feed.reset_sha256.is_empty() {
                        return Err(ConfigError::Invalid(format!(
                            "feeds.{slug}: write_sha256/reset_sha256 are only valid in exchange server mode"
                        )));
                    }
                }
                ServerMode::Exchange => {
                    if feed.direct_source == DirectSource::Published {
                        return Err(ConfigError::Invalid(format!(
                            "feeds.{slug}: direct_source = \"published\" is only valid in direct server mode"
                        )));
                    }
                    if feed.file.is_some() || feed.details_dir.is_some() {
                        return Err(ConfigError::Invalid(format!(
                            "feeds.{slug}: file/details_dir must not be configured in exchange mode"
                        )));
                    }
                    if feed.eido.enabled {
                        return Err(ConfigError::Invalid(format!(
                            "feeds.{slug}: eido export is only supported in direct server mode"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn validate_slug(slug: &str) -> Result<(), ConfigError> {
    let bytes = slug.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(ConfigError::Invalid(format!(
            "invalid feed slug {slug:?} (must match ^[a-z0-9][a-z0-9._-]{{0,63}}$)"
        )))
    }
}

pub fn validate_domain(domain: &str, field: &str) -> Result<(), ConfigError> {
    if domain.len() < 3 || domain.len() > 253 {
        return Err(ConfigError::Invalid(format!(
            "{field} {domain:?} must be a lowercase DNS domain (3..=253 chars)"
        )));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let ok = labels.len() >= 2
        && labels.iter().all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
                && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(ConfigError::Invalid(format!(
            "{field} {domain:?} is not a valid lowercase DNS identifier"
        )))
    }
}

pub fn normalize_single_fingerprint(fp: &str, field: &str) -> Result<String, ConfigError> {
    let cleaned = fp.trim().replace(':', "").to_ascii_lowercase();
    if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ConfigError::Invalid(format!(
            "{field} entry {fp:?} must be a 64-character SHA-256 hex fingerprint"
        )));
    }
    Ok(cleaned)
}

fn normalize_fingerprints(list: &mut [String], field: &str) -> Result<(), ConfigError> {
    for fp in list.iter_mut() {
        *fp = normalize_single_fingerprint(fp, field)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_reset_grant_without_write_grant_and_unknown_fields() {
        let bad_reset = r#"
            state_dir = "./state"
            [server]
            mode = "exchange"
            listen = "127.0.0.1:8443"
            publisher = "exchange.regional.example"
            agency = "regional.example"
            [feeds.regional-fire]
            publisher = "cad.harlow.example"
            agency = "harlow.example"
            reset_sha256 = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
        "#;
        let err =
            SixConfig::parse_with_base(bad_reset, Path::new("/tmp"), Path::new("/tmp/c.toml"))
                .expect_err("reset without write must fail");
        assert!(err.to_string().contains("write_sha256"));

        let unknown = "typo_field = true\n";
        assert!(
            SixConfig::parse_with_base(unknown, Path::new("/tmp"), Path::new("/tmp/c.toml"))
                .is_err()
        );
    }

    #[test]
    fn validates_phase3_storage_audit_long_poll_and_eido_sections() {
        // SQLite requires path; fs forbids path.
        let sqlite_no_path = "[storage]\nbackend = \"sqlite\"\n";
        assert!(
            SixConfig::parse_with_base(sqlite_no_path, Path::new("/tmp"), Path::new("/tmp/c.toml"))
                .is_err()
        );

        let fs_with_path = "[storage]\nbackend = \"fs\"\npath = \"./x.db\"\n";
        assert!(
            SixConfig::parse_with_base(fs_with_path, Path::new("/tmp"), Path::new("/tmp/c.toml"))
                .is_err()
        );

        // Required audit requires journal.
        let req_no_journal = "[audit]\nmode = \"required\"\n";
        assert!(
            SixConfig::parse_with_base(req_no_journal, Path::new("/tmp"), Path::new("/tmp/c.toml"))
                .is_err()
        );

        // Long-poll forbidden in direct mode.
        let direct_lp = r#"
            state_dir = "./state"
            [server]
            mode = "direct"
            listen = "127.0.0.1:8443"
            publisher = "cad.harlow.example"
            agency = "harlow.example"
            [server.long_poll]
            enabled = true
        "#;
        assert!(
            SixConfig::parse_with_base(direct_lp, Path::new("/tmp"), Path::new("/tmp/c.toml"))
                .is_err()
        );

        // Valid direct published + eido config resolves relative paths cleanly.
        let direct_eido = r#"
            state_dir = "./state"
            [storage]
            backend = "sqlite"
            path = "./state/seamline.sqlite3"
            [audit]
            mode = "required"
            journal = "./state/audit.jsonl"
            [server]
            mode = "direct"
            listen = "127.0.0.1:8443"
            publisher = "cad.harlow.example"
            agency = "harlow.example"
            [feeds.pinecrest-fire]
            publisher = "cad.harlow.example"
            agency = "harlow.example"
            direct_source = "published"
            read_sha256 = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
            [feeds.pinecrest-fire.eido]
            enabled = true
            profile = "./profiles/harlow.toml"
            schema = "./vendor-nena/openapi.yaml"
            read_sha256 = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
        "#;
        let parsed = SixConfig::parse_with_base(
            direct_eido,
            Path::new("/opt/six"),
            Path::new("/opt/six/c.toml"),
        )
        .expect("valid direct published + eido config");
        assert_eq!(parsed.storage.backend, StorageBackendKind::Sqlite);
        assert_eq!(
            parsed.storage.path.as_deref(),
            Some(Path::new("/opt/six/state/seamline.sqlite3"))
        );
        assert_eq!(
            parsed.feeds["pinecrest-fire"].eido.profile.as_deref(),
            Some(Path::new("/opt/six/profiles/harlow.toml"))
        );
    }

    #[test]
    fn resolves_relative_paths_and_normalizes_colon_fingerprints() {
        let raw = r#"
            state_dir = "./state"
            [tls]
            ca = "pki/ca.pem"
            cert = "pki/cert.pem"
            key = "pki/key.pem"
            [feeds.regional-fire]
            publisher = "cad.harlow.example"
            agency = "harlow.example"
            read_sha256 = ["AA:BB:cc:dd:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb"]
        "#;
        let cfg =
            SixConfig::parse_with_base(raw, Path::new("/opt/six"), Path::new("/opt/six/c.toml"))
                .expect("valid config");
        assert_eq!(cfg.state_dir.as_deref(), Some(Path::new("/opt/six/state")));
        assert_eq!(
            cfg.tls.as_ref().expect("tls").ca,
            Path::new("/opt/six/pki/ca.pem")
        );
        assert_eq!(cfg.feeds["regional-fire"].read_sha256[0].len(), 64);
    }
}
