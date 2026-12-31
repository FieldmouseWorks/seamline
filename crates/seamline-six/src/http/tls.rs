//! Explicit TLS 1.3 mutual-TLS builders and leaf certificate SHA-256
//! fingerprint extraction (`spec/http.md §5.2`, RFC 8446 §8).

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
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
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("client certificate verifier error: {0}")]
    Verifier(String),
    #[error("HTTP client TLS build error: {0}")]
    Reqwest(#[from] reqwest::Error),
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

/// Builds a `rustls::ServerConfig` enforcing:
/// - **TLS 1.3 ONLY** (`&[&rustls::version::TLS13]`);
/// - Mandatory mutual TLS against explicit `cfg.ca`;
/// - Early data disabled (`max_early_data_size = 0`, RFC 8446 §8);
/// - TLS 1.3 session tickets disabled (`send_tls13_tickets = 0`) to simplify
///   certificate revocation enforcement.
pub fn build_tls13_server_config(cfg: &TlsConfig) -> Result<Arc<ServerConfig>, TlsError> {
    ensure_crypto_provider();
    let roots = load_root_store(&cfg.ca)?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|err| TlsError::Verifier(err.to_string()))?;
    let certs = load_certs(&cfg.cert)?;
    let key = load_private_key(&cfg.key)?;

    let mut server_cfg = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    server_cfg.max_early_data_size = 0;
    server_cfg.send_tls13_tickets = 0;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

/// Builds a `rustls::ClientConfig` pinned strictly to **TLS 1.3 ONLY**,
/// trusting ONLY `cfg.ca` and authenticating with `cfg.cert` + `cfg.key`.
pub fn build_tls13_client_config(cfg: &TlsConfig) -> Result<ClientConfig, TlsError> {
    ensure_crypto_provider();
    let roots = load_root_store(&cfg.ca)?;
    let certs = load_certs(&cfg.cert)?;
    let key = load_private_key(&cfg.key)?;

    let mut client_cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(client_cfg)
}

/// Builds an HTTPS-only `reqwest::Client` pinned strictly to TLS 1.3 mTLS,
/// with redirects disabled and explicit request/connect deadlines.
pub fn build_tls13_reqwest_client(cfg: &TlsConfig) -> Result<reqwest::Client, TlsError> {
    let tls_cfg = build_tls13_client_config(cfg)?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .tls_backend_preconfigured(tls_cfg)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()?;
    Ok(client)
}
