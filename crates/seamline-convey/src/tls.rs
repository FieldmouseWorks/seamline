//! Mutual TLS (mTLS) configuration and local replaceable test-CA generator.
//!
//! All STA-024 endpoints require mutual TLS (`docs/GAPS.md`, G-12 and G-41).
//! Both server and client accept standard X.509 PEM files (`ca.pem`,
//! `cert.pem`, `key.pem`), so real NG9-1-1 / PCA credentials replace local test
//! certificates without code changes.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read PEM file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse certificate(s) from {path}: {detail}")]
    CertParse { path: PathBuf, detail: String },
    #[error("failed to parse private key from {path}: {detail}")]
    KeyParse { path: PathBuf, detail: String },
    #[error("no certificates found in {0}")]
    EmptyCertChain(PathBuf),
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("client certificate verifier error: {0}")]
    Verifier(String),
    #[error("certificate generation error: {0}")]
    CertGen(#[from] rcgen::Error),
}

/// Ensures the `aws-lc-rs` crypto provider is installed once per process.
pub fn ensure_crypto_provider() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Standard PEM paths for one peer's mutual-TLS identity and trust anchor.
#[derive(Debug, Clone)]
pub struct MtlsConfig {
    pub ca_cert_pem: PathBuf,
    pub cert_pem: PathBuf,
    pub key_pem: PathBuf,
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

/// Builds a `rustls::ServerConfig` enforcing mandatory client certificate auth
/// against `cfg.ca_cert_pem`.
pub fn build_server_tls_config(cfg: &MtlsConfig) -> Result<Arc<ServerConfig>, TlsError> {
    ensure_crypto_provider();
    let roots = load_root_store(&cfg.ca_cert_pem)?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|err| TlsError::Verifier(err.to_string()))?;
    let certs = load_certs(&cfg.cert_pem)?;
    let key = load_private_key(&cfg.key_pem)?;

    let mut server_cfg = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

/// Builds a `rustls::ClientConfig` trusting ONLY `cfg.ca_cert_pem` and
/// presenting `cfg.cert_pem` / `cfg.key_pem` for mutual authentication.
pub fn build_client_tls_config(cfg: &MtlsConfig) -> Result<Arc<ClientConfig>, TlsError> {
    ensure_crypto_provider();
    let roots = load_root_store(&cfg.ca_cert_pem)?;
    let certs = load_certs(&cfg.cert_pem)?;
    let key = load_private_key(&cfg.key_pem)?;

    let mut client_cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(client_cfg))
}

/// Builds a `reqwest::Client` using the exact same mutual-TLS credentials and
/// CA-only trust store as the WebSocket client.
pub fn build_reqwest_mtls_client(cfg: &MtlsConfig) -> Result<reqwest::Client, TlsError> {
    ensure_crypto_provider();
    let ca_bytes = std::fs::read(&cfg.ca_cert_pem).map_err(|source| TlsError::Io {
        path: cfg.ca_cert_pem.clone(),
        source,
    })?;
    let cert_bytes = std::fs::read(&cfg.cert_pem).map_err(|source| TlsError::Io {
        path: cfg.cert_pem.clone(),
        source,
    })?;
    let key_bytes = std::fs::read(&cfg.key_pem).map_err(|source| TlsError::Io {
        path: cfg.key_pem.clone(),
        source,
    })?;

    let ca_certs =
        reqwest::Certificate::from_pem_bundle(&ca_bytes).map_err(|err| TlsError::CertParse {
            path: cfg.ca_cert_pem.clone(),
            detail: err.to_string(),
        })?;
    let mut combined_identity = Vec::with_capacity(cert_bytes.len() + key_bytes.len() + 2);
    combined_identity.extend_from_slice(&cert_bytes);
    combined_identity.push(b'\n');
    combined_identity.extend_from_slice(&key_bytes);
    let identity =
        reqwest::Identity::from_pem(&combined_identity).map_err(|err| TlsError::KeyParse {
            path: cfg.key_pem.clone(),
            detail: err.to_string(),
        })?;

    reqwest::Client::builder()
        .tls_certs_only(ca_certs)
        .identity(identity)
        .timeout(std::time::Duration::from_secs(15))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|err| TlsError::Verifier(err.to_string()))
}

/// Extracts a human- and log-friendly `peerId` from a verified X.509 leaf
/// certificate (first DNS SAN, else Subject Common Name, else SHA-256 prefix).
pub fn extract_peer_id(cert_der: &[u8]) -> String {
    if let Ok((_, cert)) = x509_parser::certificate::X509Certificate::from_der(cert_der) {
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            for name in &san.value.general_names {
                if let GeneralName::DNSName(dns) = name
                    && !dns.trim().is_empty()
                {
                    return dns.trim().to_owned();
                }
            }
        }
        if let Some(cn) = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return cn.to_owned();
        }
    }
    let digest = Sha256::digest(cert_der);
    format!("cert-sha256:{}", &hex::encode(digest)[..16])
}

/// Paths to the PEM files written by [`generate_dev_pki`].
#[derive(Debug, Clone)]
pub struct GeneratedPki {
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
}

impl GeneratedPki {
    pub fn server_mtls(&self) -> MtlsConfig {
        MtlsConfig {
            ca_cert_pem: self.ca_cert.clone(),
            cert_pem: self.server_cert.clone(),
            key_pem: self.server_key.clone(),
        }
    }

    pub fn client_mtls(&self) -> MtlsConfig {
        MtlsConfig {
            ca_cert_pem: self.ca_cert.clone(),
            cert_pem: self.client_cert.clone(),
            key_pem: self.client_key.clone(),
        }
    }
}

fn write_pem(path: &Path, content: &str, private: bool) -> Result<(), TlsError> {
    std::fs::write(path, content).map_err(|source| TlsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| TlsError::Io {
                path: path.to_path_buf(),
                source,
            },
        )?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

/// Generates a project-local self-signed test CA plus a server certificate and
/// a client certificate signed by that CA (`docs/GAPS.md`, G-12 and G-41).
pub fn generate_dev_pki(
    out_dir: &Path,
    server_dns: &str,
    client_dns: &str,
) -> Result<GeneratedPki, TlsError> {
    ensure_crypto_provider();
    std::fs::create_dir_all(out_dir).map_err(|source| TlsError::Io {
        path: out_dir.to_path_buf(),
        source,
    })?;

    // 1. Test CA ("Seamline Local Test PCA")
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Seamline Local Test PCA");
    ca_params
        .distinguished_name
        .push(DnType::OrganizationName, "Seamline Synthetic Test CA");
    let ca_cert = ca_params.self_signed(&ca_key)?;

    // 2. Server certificate (localhost, 127.0.0.1, ::1, and server_dns)
    let server_key = KeyPair::generate()?;
    let mut server_params =
        CertificateParams::new(vec!["localhost".to_owned(), server_dns.to_owned()])?;
    server_params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    server_params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::V6(
            std::net::Ipv6Addr::LOCALHOST,
        )));
    server_params
        .distinguished_name
        .push(DnType::CommonName, server_dns);
    server_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_params.signed_by(&server_key, &ca_cert, &ca_key)?;

    // 3. Client certificate (mutual auth)
    let client_key = KeyPair::generate()?;
    let mut client_params = CertificateParams::new(vec![client_dns.to_owned()])?;
    client_params
        .distinguished_name
        .push(DnType::CommonName, client_dns);
    client_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_cert = client_params.signed_by(&client_key, &ca_cert, &ca_key)?;

    let paths = GeneratedPki {
        ca_cert: out_dir.join("ca.pem"),
        server_cert: out_dir.join("server.pem"),
        server_key: out_dir.join("server.key"),
        client_cert: out_dir.join("client.pem"),
        client_key: out_dir.join("client.key"),
    };

    write_pem(&paths.ca_cert, &ca_cert.pem(), false)?;
    write_pem(&paths.server_cert, &server_cert.pem(), false)?;
    write_pem(&paths.server_key, &server_key.serialize_pem(), true)?;
    write_pem(&paths.client_cert, &client_cert.pem(), false)?;
    write_pem(&paths.client_key, &client_key.serialize_pem(), true)?;

    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_mtls_configs_and_extracts_peer_id() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = std::env::temp_dir().join(format!("seamline-pki-test-{}", uuid::Uuid::new_v4()));
        let pki = generate_dev_pki(
            &dir,
            "idx.harlowcounty911.example",
            "board.pinecrest911.example",
        )?;
        let _server = build_server_tls_config(&pki.server_mtls())?;
        let _client = build_client_tls_config(&pki.client_mtls())?;
        let client_certs = load_certs(&pki.client_cert)?;
        assert_eq!(
            extract_peer_id(client_certs[0].as_ref()),
            "board.pinecrest911.example"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
