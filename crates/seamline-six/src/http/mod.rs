//! `SIX` v0.1 HTTPS binding (`spec/http.md`):
//! - Explicit TLS 1.3 mTLS with leaf DER SHA-256 fingerprint authorization,
//!   injectable rustls credential resolvers (`ServerCredentials`,
//!   `ClientCredentials`), and atomic live reload handles;
//! - Bounded streaming decompression (`1 MiB` compressed / `10 MiB` feed / `1 MiB` detail);
//! - RFC 9110 strong identity & deterministic gzip `ETag`s, `Accept-Encoding`
//!   negotiation, conditional `GET` (`304`), RFC 7240 `Prefer: wait` long-poll,
//!   and conditional `PUT` fencing;
//! - RFC 9457 `application/problem+json` errors;
//! - Durable atomic Exchange store (`ExchangeStore`), dual-mode server
//!   (`Direct` / `Exchange`), and HTTPS client (`SixClient`).

pub mod client;
pub mod codec;
pub mod exchange;
pub mod server;
pub mod tls;

pub use client::{
    ClientError, ClientReloadHandle, FetchDetailResponse, FetchEidoResponse, FetchFeedOptions,
    FetchFeedResponse, PushResult, PutPrecondition, SixClient, SixClientBuilder,
};
pub use codec::{
    BoundedBodyError, EntityTag, EntityTagCondition, SelectedEncoding, decode_bounded_gzip,
    gzip_deterministic, identity_etag, negotiate_encoding, parse_etag_list, parse_prefer_wait,
    problem_response, read_bounded_stream,
};
pub use exchange::{
    ExchangeError, ExchangeSlotState, ExchangeStore, PutOutcome, StoredFeedRepresentation,
};
pub use server::{ServerError, ServerReloadHandle, SixServer, SixServerBuilder};
pub use tls::{
    ClientCredentials, ReloadError, ServerCredentials, TlsError,
    build_tls13_client_config_from_credentials, build_tls13_reqwest_client,
    build_tls13_reqwest_client_from_credentials, build_tls13_server_config,
    build_tls13_server_config_from_credentials, cert_file_fingerprint_sha256,
    ensure_crypto_provider, leaf_fingerprint_sha256,
};
