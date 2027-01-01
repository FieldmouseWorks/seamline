//! Explicit TLS 1.3 mutual-TLS builders, injectable rustls credential
//! resolvers (`ServerCredentials` / `ClientCredentials`), reload error types,
//! and leaf certificate SHA-256 fingerprint extraction (`spec/http.md §5.2`,
//! RFC 8446 §8).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::client::ResolvesClientCert;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::TlsConfig;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("cannot read PEM file {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse certificate(s) from {}: {detail}", path.display())]
    CertParse { path: PathBuf, detail: String },
    #[error("failed to parse private key from {}: {detail}", path.display())]
    KeyParse { path: PathBuf, detail: String },
    #[error("no certificates found in {}", .0.display())]
    EmptyCertChain(PathBuf),
    #[error("empty trust root store")]
    EmptyRoots,
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("client certificate verifier error: {0}")]
    Verifier(String),
    #[error("HTTP client TLS build error: {0}")]
    Reqwest(#[from] reqwest::Error),
}

/// Errors returned by atomic credential, trust-store, or grant reload handles.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReloadError {
    #[error("invalid replacement TLS credentials")]
    InvalidCredentials,
    #[error("invalid replacement trust root store")]
    InvalidTrustStore,
    #[error("invalid replacement feed authorization grants")]
    InvalidGrants,
    #[error("unsupported reload configuration change")]
    UnsupportedConfiguration,
    #[error("reload handle unavailable")]
    Unavailable,
}

/// Injectable TLS 1.3 server credentials reusing rustls's standard
/// [`ResolvesServerCert`] and [`RootCertStore`] interfaces (allowing external
/// KMS/HSM/PKCS#11 `SigningKey` integrations without custom insecure TLS hooks).
#[derive(Clone)]
pub struct ServerCredentials {
    pub roots: Arc<RootCertStore>,
    pub resolver: Arc<dyn ResolvesServerCert>,
}

impl fmt::Debug for ServerCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerCredentials")
            .field("roots_len", &self.roots.len())
            .finish_non_exhaustive()
    }
}

impl ServerCredentials {
    /// Builds validated [`ServerCredentials`] from PEM files (`ca`, `cert`, `key`).
    pub fn from_pem(cfg: &TlsConfig) -> Result<Self, TlsError> {
        ensure_crypto_provider();
        let roots = load_root_store(&cfg.ca)?;
        let certs = load_certs(&cfg.cert)?;
        let key = load_private_key(&cfg.key)?;
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
        let certified = CertifiedKey::new(certs, signing_key);
        certified.keys_match()?;
        let certified = Arc::new(certified);
        Ok(Self {
            roots: Arc::new(roots),
            resolver: Arc::new(StaticCertResolver { certified }),
        })
    }
}

/// Injectable TLS 1.3 client credentials reusing rustls's standard
/// [`ResolvesClientCert`] and [`RootCertStore`] interfaces.
#[derive(Clone)]
pub struct ClientCredentials {
    pub roots: Arc<RootCertStore>,
    pub resolver: Arc<dyn ResolvesClientCert>,
}

impl fmt::Debug for ClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredentials")
            .field("roots_len", &self.roots.len())
            .finish_non_exhaustive()
    }
}

impl ClientCredentials {
    /// Builds validated [`ClientCredentials`] from PEM files (`ca`, `cert`, `key`).
    pub fn from_pem(cfg: &TlsConfig) -> Result<Self, TlsError> {
        ensure_crypto_provider();
        let roots = load_root_store(&cfg.ca)?;
        let certs = load_certs(&cfg.cert)?;
        let key = load_private_key(&cfg.key)?;
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
        let certified = CertifiedKey::new(certs, signing_key);
        certified.keys_match()?;
        let certified = Arc::new(certified);
        Ok(Self {
            roots: Arc::new(roots),
            resolver: Arc::new(StaticCertResolver { certified }),
        })
    }
}

#[derive(Debug)]
struct StaticCertResolver {
    certified: Arc<CertifiedKey>,
}

impl ResolvesServerCert for StaticCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.certified.clone())
    }
}

impl ResolvesClientCert for StaticCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.certified.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Ensures the `aws-lc-rs` crypto provider is installed once per process.
pub fn ensure_crypto_provider() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let bytes = std::fs::read(path).map_err(|source| TlsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(&bytes) {
        let cert = item.map_err(|err| TlsError::CertParse {
            path: path.to_path_buf(),
            detail: err.to_string(),
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(TlsError::EmptyCertChain(path.to_path_buf()));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let bytes = std::fs::read(path).map_err(|source| TlsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    PrivateKeyDer::from_pem_slice(&bytes).map_err(|err| TlsError::KeyParse {
        path: path.to_path_buf(),
        detail: err.to_string(),
    })
}

fn load_root_store(ca_path: &Path) -> Result<RootCertStore, TlsError> {
    let ca_certs = load_certs(ca_path)?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert)?;
    }
    if roots.is_empty() {
        return Err(TlsError::EmptyRoots);
    }
    Ok(roots)
}

/// Computes the lowercase 64-character SHA-256 hex fingerprint of a verified
/// leaf certificate's full DER bytes.
pub fn leaf_fingerprint_sha256(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// Reads the first (leaf) certificate in a PEM file and returns its 64-char
/// lowercase SHA-256 hex fingerprint.
pub fn cert_file_fingerprint_sha256(cert_path: &Path) -> Result<String, TlsError> {
    let certs = load_certs(cert_path)?;
    Ok(leaf_fingerprint_sha256(certs[0].as_ref()))
}

/// Builds a `rustls::ServerConfig` from injected [`ServerCredentials`] enforcing:
/// - **TLS 1.3 ONLY** (`&[&rustls::version::TLS13]`);
/// - Mandatory mutual TLS against explicit `creds.roots`;
/// - Early data disabled (`max_early_data_size = 0`, RFC 8446 §8);
/// - TLS 1.3 session tickets disabled (`send_tls13_tickets = 0`) to enforce
///   certificate revocation immediately;
/// - ALPN restricted to `http/1.1`.
pub fn build_tls13_server_config_from_credentials(
    creds: &ServerCredentials,
) -> Result<Arc<ServerConfig>, TlsError> {
    ensure_crypto_provider();
    if creds.roots.is_empty() {
        return Err(TlsError::EmptyRoots);
    }
    let verifier = WebPkiClientVerifier::builder(creds.roots.clone())
        .build()
        .map_err(|err| TlsError::Verifier(err.to_string()))?;

    let mut server_cfg = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(creds.resolver.clone());
    server_cfg.max_early_data_size = 0;
    server_cfg.send_tls13_tickets = 0;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

/// Convenience wrapper building a TLS 1.3 mTLS `rustls::ServerConfig` from PEM files.
pub fn build_tls13_server_config(cfg: &TlsConfig) -> Result<Arc<ServerConfig>, TlsError> {
    let creds = ServerCredentials::from_pem(cfg)?;
    build_tls13_server_config_from_credentials(&creds)
}

/// Builds a `rustls::ClientConfig` from injected [`ClientCredentials`] pinned
/// strictly to **TLS 1.3 ONLY** with mandatory client certificate auth.
pub fn build_tls13_client_config_from_credentials(
    creds: &ClientCredentials,
) -> Result<ClientConfig, TlsError> {
    ensure_crypto_provider();
    if creds.roots.is_empty() {
        return Err(TlsError::EmptyRoots);
    }
    let mut client_cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(creds.roots.clone())
        .with_client_cert_resolver(creds.resolver.clone());
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(client_cfg)
}

/// Convenience wrapper building a TLS 1.3 mTLS `rustls::ClientConfig` from PEM files.
pub fn build_tls13_client_config(cfg: &TlsConfig) -> Result<ClientConfig, TlsError> {
    let creds = ClientCredentials::from_pem(cfg)?;
    build_tls13_client_config_from_credentials(&creds)
}

/// Builds an HTTPS-only `reqwest::Client` from injected [`ClientCredentials`],
/// pinned strictly to TLS 1.3 mTLS with redirects disabled and explicit connect
/// deadline. Per-request timeouts are set by [`crate::http::SixClient`] so
/// `Prefer: wait` long-poll waits can exceed 15 seconds safely.
pub fn build_tls13_reqwest_client_from_credentials(
    creds: &ClientCredentials,
    default_timeout: Option<Duration>,
) -> Result<reqwest::Client, TlsError> {
    let tls_cfg = build_tls13_client_config_from_credentials(creds)?;
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .tls_backend_preconfigured(tls_cfg)
        .connect_timeout(Duration::from_secs(5));
    if let Some(t) = default_timeout {
        builder = builder.timeout(t);
    }
    let client = builder.build()?;
    Ok(client)
}

/// Builds an HTTPS-only `reqwest::Client` from PEM files with a 15s default timeout.
pub fn build_tls13_reqwest_client(cfg: &TlsConfig) -> Result<reqwest::Client, TlsError> {
    let creds = ClientCredentials::from_pem(cfg)?;
    build_tls13_reqwest_client_from_credentials(&creds, Some(Duration::from_secs(15)))
}
