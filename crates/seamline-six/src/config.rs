//! Strict TOML configuration loader for `seamline six` CLI and runtime
//! components (`#[serde(deny_unknown_fields)]`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{FeedKind, SourceMode};
use crate::policy::DisclosurePolicy;
use crate::receiver::ReceiverConfig;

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
        }
    }

    fn validate(&mut self) -> Result<(), ConfigError> {
        if self.receiver.poll_seconds == 0 {
            return Err(ConfigError::Invalid(
                "receiver.poll_seconds must be >= 1".into(),
            ));
        }
        if self.receiver.stale_seconds <= 0 {
            return Err(ConfigError::Invalid(
                "receiver.stale_seconds must be > 0".into(),
            ));
        }
        if self.receiver.max_future_skew_seconds < 0 {
            return Err(ConfigError::Invalid(
                "receiver.max_future_skew_seconds must be >= 0".into(),
            ));
        }
        if self.receiver.observation_age_seconds <= 0 {
            return Err(ConfigError::Invalid(
                "receiver.observation_age_seconds must be > 0".into(),
            ));
        }
        if self.receiver.closed_retention_seconds < 0 {
            return Err(ConfigError::Invalid(
                "receiver.closed_retention_seconds must be >= 0".into(),
            ));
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
        }

        for (slug, feed) in &mut self.feeds {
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

            let writers: BTreeSet<&str> = feed.write_sha256.iter().map(String::as_str).collect();
            for reset_fp in &feed.reset_sha256 {
                if !writers.contains(reset_fp.as_str()) {
                    return Err(ConfigError::Invalid(format!(
                        "feeds.{slug}.reset_sha256 contains {reset_fp} without a matching write_sha256 grant"
                    )));
                }
            }

            if let Some(mode) = server_mode {
                match mode {
                    ServerMode::Direct => {
                        if feed.file.is_none() {
                            return Err(ConfigError::Invalid(format!(
                                "feeds.{slug}.file is required in direct server mode"
                            )));
                        }
                        if !feed.write_sha256.is_empty() || !feed.reset_sha256.is_empty() {
                            return Err(ConfigError::Invalid(format!(
                                "feeds.{slug}: write_sha256/reset_sha256 are only valid in exchange server mode"
                            )));
                        }
                    }
                    ServerMode::Exchange => {
                        if feed.file.is_some() || feed.details_dir.is_some() {
                            return Err(ConfigError::Invalid(format!(
                                "feeds.{slug}: file/details_dir must not be configured in exchange mode (exchange uses state_dir exclusively)"
                            )));
                        }
                    }
                }
            }
        }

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

fn normalize_fingerprints(list: &mut [String], field: &str) -> Result<(), ConfigError> {
    for fp in list.iter_mut() {
        let cleaned = fp.trim().replace(':', "").to_ascii_lowercase();
        if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ConfigError::Invalid(format!(
                "{field} entry {fp:?} must be a 64-character SHA-256 hex fingerprint"
            )));
        }
        *fp = cleaned;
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
