//! Explicit TLS 1.3 mTLS `SIX` v0.1 HTTP server supporting:
//! - [`ServerMode::Direct`] (atomic file feeds OR managed read-only
//!   [`PublishedBundleReader`] bundles, tightened exact detail revision binding,
//!   and optional authorized Direct incident `/eido` export);
//! - [`ServerMode::Exchange`] (durable conditional `PUT /six/v1/feeds/{feed}`
//!   and bounded RFC 7240 `Prefer: wait` long-poll);
//! - Injectable [`ServerCredentials`] and atomic live [`ServerReloadHandle`]
//!   invalidating affected keep-alive connections and suspended waiters;
//! - Required and best-effort [`AuditManager`] enforcement before releasing
//!   protected `200`/`304` responses.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderName,
    IF_MATCH, IF_NONE_MATCH, VARY,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use seamline_check::six::{SixDocumentKind, check_expected};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::audit::{
    AuditEvent, AuditFamily, AuditManager, AuditMode, AuditOperation, AuditOutcome, JsonlAuditSink,
    NullAuditSink,
};
use crate::config::{
    ConfigError, DirectSource, FeedConfig, LongPollConfig, ServerMode, SixConfig,
    normalize_single_fingerprint, validate_feeds_map,
};
use crate::gateway::{AuthorizedIncident, EidoResolveError, EidoResolver};
use crate::http::codec::{
    BoundedBodyError, EntityTagCondition, MAX_COMPRESSED_BYTES, MAX_DECOMPRESSED_DETAIL_BYTES,
    MAX_DECOMPRESSED_FEED_BYTES, SelectedEncoding, gzip_deterministic, gzip_etag, identity_etag,
    negotiate_encoding, parse_content_encoding, parse_etag_list, parse_prefer_wait,
    problem_response, read_bounded_stream,
};
use crate::http::exchange::{ExchangeError, ExchangeStore, PutOutcome, WriteAuthCheck};
use crate::http::tls::{
    ReloadError, ServerCredentials, TlsError, build_tls13_server_config_from_credentials,
    leaf_fingerprint_sha256,
};
use crate::model::{
    Capabilities, Discovery, FeedKind, FeedSummary, IncidentDetail, IncidentFeed, Limits, Role,
};
use crate::receiver::{
    FeedKey, detail_contains_prohibited_withheld_content, detail_exceeds_roster_ceiling,
};
use crate::storage::{
    ExchangeBackend, FsStore, ProcessLock, PublishedBundleReader, ReadOnlyPublishedHandle,
    StorageError, read_bounded_file,
};

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Exchange(#[from] ExchangeError),
    #[error("failed to bind SIX HTTPS server on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SERVER_BLOCKING_WORKERS: usize = 16;

/// Verified connection identity attached to every incoming TLS 1.3 connection.
#[derive(Clone, Debug)]
struct PeerConnection {
    fingerprint: String,
    trust_epoch: u64,
}

/// Atomically swapped TLS acceptor + grant map + revocation table.
#[derive(Clone)]
struct LiveAuthState {
    epoch: u64,
    trust_epoch: u64,
    tls_acceptor: TlsAcceptor,
    feeds: BTreeMap<String, FeedConfig>,
    revoked_peers: BTreeSet<String>,
}

/// Bounded global, per-feed, and per-peer waiter quota tracker for `Prefer: wait`.
struct WaiterTracker {
    limits: LongPollConfig,
    counts: Mutex<WaiterCounts>,
}

#[derive(Default)]
struct WaiterCounts {
    global: usize,
    by_feed: BTreeMap<String, usize>,
    by_peer: BTreeMap<String, usize>,
}

struct WaiterPermit {
    tracker: Arc<WaiterTracker>,
    feed: String,
    peer: String,
}

impl Drop for WaiterPermit {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tracker.counts.lock() {
            guard.global = guard.global.saturating_sub(1);
            if let Some(c) = guard.by_feed.get_mut(&self.feed) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    guard.by_feed.remove(&self.feed);
                }
            }
            if let Some(c) = guard.by_peer.get_mut(&self.peer) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    guard.by_peer.remove(&self.peer);
                }
            }
        }
    }
}

impl WaiterTracker {
    fn new(limits: LongPollConfig) -> Self {
        Self {
            limits,
            counts: Mutex::new(WaiterCounts::default()),
        }
    }

    fn try_acquire(self: &Arc<Self>, feed: &str, peer: &str) -> Option<WaiterPermit> {
        let mut guard = self.counts.lock().ok()?;
        let feed_cur = guard.by_feed.get(feed).copied().unwrap_or(0);
        let peer_cur = guard.by_peer.get(peer).copied().unwrap_or(0);
        if guard.global >= self.limits.max_waiters
            || feed_cur >= self.limits.max_waiters_per_feed
            || peer_cur >= self.limits.max_waiters_per_peer
        {
            return None;
        }
        guard.global += 1;
        *guard.by_feed.entry(feed.to_owned()).or_insert(0) += 1;
        *guard.by_peer.entry(peer.to_owned()).or_insert(0) += 1;
        Some(WaiterPermit {
            tracker: self.clone(),
            feed: feed.to_owned(),
            peer: peer.to_owned(),
        })
    }
}

struct SharedState {
    mode: ServerMode,
    server_publisher: String,
    server_agency: String,
    poll_seconds: u64,
    long_poll: LongPollConfig,
    auth_tx: watch::Sender<Arc<LiveAuthState>>,
    reload_lock: Mutex<()>,
    /// Synchronizes live auth/grant reload & revocation against in-flight
    /// Exchange PUT commits so revoked peers cannot commit after reload returns.
    auth_gate: Arc<std::sync::RwLock<()>>,
    /// Bounded pool offloading blocking audit writes, Direct storage reads,
    /// and EIDO compilation off Tokio async worker threads.
    blocking_permits: Arc<Semaphore>,
    shutdown_rx: watch::Receiver<bool>,
    exchange: Option<Arc<ExchangeStore>>,
    published_reader: Option<Arc<dyn PublishedBundleReader>>,
    audit: Arc<AuditManager>,
    owns_audit_drainer: bool,
    eido_resolver: Option<Arc<dyn EidoResolver>>,
    waiters: Arc<WaiterTracker>,
}

/// Handle for atomic live rotation of TLS credentials, trust roots, and feed
/// grants, plus independent emergency peer revocation.
#[derive(Clone)]
pub struct ServerReloadHandle {
    shared: Arc<SharedState>,
}

impl ServerReloadHandle {
    /// Returns the current monotonically increasing authorization epoch.
    pub fn epoch(&self) -> u64 {
        self.shared.auth_tx.borrow().epoch
    }

    /// Validates replacement credentials and/or feed grants FIRST, then installs
    /// them atomically. Failed reloads retain the previous valid state.
    ///
    /// Returns the new monotonic authorization epoch. Any keep-alive connection
    /// whose trust root changed or whose grants were revoked is terminated
    /// promptly, and suspended long-poll waiters re-evaluate immediately.
    pub fn reload(
        &self,
        credentials: Option<ServerCredentials>,
        feeds: Option<BTreeMap<String, FeedConfig>>,
    ) -> Result<u64, ReloadError> {
        let _guard = self
            .shared
            .reload_lock
            .lock()
            .map_err(|_| ReloadError::Unavailable)?;
        let current = self.shared.auth_tx.borrow().clone();

        let (next_acceptor, next_trust_epoch, cred_changed) = match credentials {
            Some(creds) => {
                let rustls_cfg = build_tls13_server_config_from_credentials(&creds).map_err(
                    |err| match err {
                        TlsError::EmptyRoots | TlsError::Verifier(_) => {
                            ReloadError::InvalidTrustStore
                        }
                        _ => ReloadError::InvalidCredentials,
                    },
                )?;
                (TlsAcceptor::from(rustls_cfg), current.trust_epoch + 1, true)
            }
            None => (current.tls_acceptor.clone(), current.trust_epoch, false),
        };

        let (next_feeds, grants_changed) = match feeds {
            Some(mut f) => {
                validate_feeds_map(&mut f, Some(self.shared.mode))
                    .map_err(|_| ReloadError::InvalidGrants)?;
                // In Exchange mode, validate EVERY replacement feed against the
                // immutable `ExchangeStore` slot table (never `current.feeds`
                // alone, which forgets removed feeds!) and reject unsupported
                // runtime slot additions or identity changes.
                if self.shared.mode == ServerMode::Exchange {
                    let Some(exchange) = &self.shared.exchange else {
                        return Err(ReloadError::Unavailable);
                    };
                    for (slug, new_cfg) in &f {
                        let Some((slot_pub, slot_ag, slot_kind)) = exchange.slot_identity(slug)
                        else {
                            return Err(ReloadError::UnsupportedConfiguration);
                        };
                        if slot_pub != new_cfg.publisher
                            || slot_ag != new_cfg.agency
                            || slot_kind != new_cfg.kind
                        {
                            return Err(ReloadError::UnsupportedConfiguration);
                        }
                    }
                }
                (f, true)
            }
            None => (current.feeds.clone(), false),
        };

        let next_epoch = current.epoch + 1;
        let next_state = Arc::new(LiveAuthState {
            epoch: next_epoch,
            trust_epoch: next_trust_epoch,
            tls_acceptor: next_acceptor,
            feeds: next_feeds,
            revoked_peers: current.revoked_peers.clone(),
        });
        {
            let _gate = self
                .shared
                .auth_gate
                .write()
                .map_err(|_| ReloadError::Unavailable)?;
            self.shared.auth_tx.send_replace(next_state);
        }

        let now = OffsetDateTime::now_utc();
        if cred_changed {
            self.shared.audit.record_protective(
                &AuditEvent::new(
                    now,
                    AuditFamily::Authentication,
                    AuditOperation::CredentialReload,
                    AuditOutcome::ProtectiveApplied,
                )
                .with_auth_epoch(next_epoch)
                .mark_protective(),
            );
        }
        if grants_changed {
            self.shared.audit.record_protective(
                &AuditEvent::new(
                    now,
                    AuditFamily::Authentication,
                    AuditOperation::GrantReload,
                    AuditOutcome::ProtectiveApplied,
                )
                .with_auth_epoch(next_epoch)
                .mark_protective(),
            );
        }
        Ok(next_epoch)
    }

    /// Atomically reloads PEM credentials and feed grants from a TOML config file
    /// (used by `SIGHUP` in `seamline six serve`). Preserves previous state on failure.
    pub fn reload_from_config_file(&self, path: &Path) -> Result<u64, ReloadError> {
        let cfg = SixConfig::load(path).map_err(|_| ReloadError::InvalidGrants)?;
        let srv = cfg
            .server
            .as_ref()
            .ok_or(ReloadError::UnsupportedConfiguration)?;
        if srv.mode != self.shared.mode
            || srv.publisher != self.shared.server_publisher
            || srv.agency != self.shared.server_agency
        {
            return Err(ReloadError::UnsupportedConfiguration);
        }
        let tls_cfg = cfg.tls.as_ref().ok_or(ReloadError::InvalidCredentials)?;
        let creds = ServerCredentials::from_pem(tls_cfg).map_err(|err| match err {
            TlsError::EmptyRoots => ReloadError::InvalidTrustStore,
            _ => ReloadError::InvalidCredentials,
        })?;
        self.reload(Some(creds), Some(cfg.feeds))
    }

    /// Explicit emergency peer revocation applicable independently of full reload.
    /// Immediately blocks future requests, drops active keep-alive connections,
    /// and wakes suspended long-poll waiters for `fingerprint` with `403`.
    pub fn revoke_peer(&self, fingerprint: &str) -> Result<u64, ReloadError> {
        let normalized = normalize_single_fingerprint(fingerprint, "revoke_peer")
            .map_err(|_| ReloadError::InvalidGrants)?;
        let _guard = self
            .shared
            .reload_lock
            .lock()
            .map_err(|_| ReloadError::Unavailable)?;
        let current = self.shared.auth_tx.borrow().clone();
        let mut revoked = current.revoked_peers.clone();
        revoked.insert(normalized.clone());
        let next_epoch = current.epoch + 1;
        let next_state = Arc::new(LiveAuthState {
            epoch: next_epoch,
            trust_epoch: current.trust_epoch,
            tls_acceptor: current.tls_acceptor.clone(),
            feeds: current.feeds.clone(),
            revoked_peers: revoked,
        });
        {
            let _gate = self
                .shared
                .auth_gate
                .write()
                .map_err(|_| ReloadError::Unavailable)?;
            self.shared.auth_tx.send_replace(next_state);
        }

        self.shared.audit.record_protective(
            &AuditEvent::new(
                OffsetDateTime::now_utc(),
                AuditFamily::Authentication,
                AuditOperation::GrantReload,
                AuditOutcome::ProtectiveApplied,
            )
            .with_principal(normalized)
            .with_auth_epoch(next_epoch)
            .mark_protective(),
        );
        Ok(next_epoch)
    }
}

/// Builder for [`SixServer`] supporting injected credentials, storage backends,
/// audit manager, and optional Direct-mode EIDO resolver.
pub struct SixServerBuilder {
    config: SixConfig,
    credentials: Option<ServerCredentials>,
    exchange: Option<Arc<ExchangeStore>>,
    exchange_backend: Option<Arc<dyn ExchangeBackend>>,
    published_reader: Option<Arc<dyn PublishedBundleReader>>,
    audit: Option<Arc<AuditManager>>,
    eido_resolver: Option<Arc<dyn EidoResolver>>,
}

impl SixServerBuilder {
    pub fn new(config: SixConfig) -> Self {
        Self {
            config,
            credentials: None,
            exchange: None,
            exchange_backend: None,
            published_reader: None,
            audit: None,
            eido_resolver: None,
        }
    }

    pub fn with_credentials(mut self, credentials: ServerCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    pub fn with_exchange(mut self, exchange: Arc<ExchangeStore>) -> Self {
        self.exchange = Some(exchange);
        self
    }

    pub fn with_exchange_backend(mut self, backend: Arc<dyn ExchangeBackend>) -> Self {
        self.exchange_backend = Some(backend);
        self
    }

    pub fn with_published_reader(mut self, reader: Arc<dyn PublishedBundleReader>) -> Self {
        self.published_reader = Some(reader);
        self
    }

    pub fn with_audit(mut self, audit: Arc<AuditManager>) -> Self {
        self.audit = Some(audit);
        self
    }

    pub fn with_eido(mut self, resolver: Arc<dyn EidoResolver>) -> Self {
        self.eido_resolver = Some(resolver);
        self
    }

    /// Binds the TCP socket, builds the TLS 1.3 mTLS acceptor, and initializes
    /// the Exchange or Direct runtime.
    pub async fn bind(self) -> Result<SixServer, ServerError> {
        let srv = self.config.require_server()?.clone();
        let creds = match self.credentials {
            Some(c) => c,
            None => {
                let tls_cfg = self.config.require_tls()?;
                ServerCredentials::from_pem(tls_cfg)?
            }
        };
        let rustls_cfg = build_tls13_server_config_from_credentials(&creds)?;
        let tls_acceptor = TlsAcceptor::from(rustls_cfg);

        // Construct or validate AuditManager strictly matching `config.audit.mode`
        // so `SixServer::bind` can NEVER silently downgrade `audit.mode = "required"`
        // to a best-effort no-op or attach a mismatched Exchange audit manager.
        let mut shared_fs: Option<Arc<FsStore>> = None;
        let mut owns_audit_drainer = false;
        let audit = match self.audit {
            Some(am) => {
                if self.config.audit.mode == AuditMode::Required && am.mode() != AuditMode::Required
                {
                    return Err(ServerError::Config(ConfigError::Invalid(
                        "audit.mode is 'required' but injected AuditManager is not in required mode"
                            .into(),
                    )));
                }
                am
            }
            None => {
                if let Some(ex) = &self.exchange
                    && let Some(ex_am) = ex.audit_manager()
                {
                    if self.config.audit.mode == AuditMode::Required
                        && ex_am.mode() != AuditMode::Required
                    {
                        return Err(ServerError::Config(ConfigError::Invalid(
                            "audit.mode is 'required' but injected ExchangeStore AuditManager is not in required mode".into(),
                        )));
                    }
                    ex_am.clone()
                } else if self.config.audit.mode == AuditMode::Required {
                    if self.exchange.is_some() || self.exchange_backend.is_some() {
                        return Err(ServerError::Config(ConfigError::Invalid(
                            "audit.mode = 'required' with injected exchange/backend requires an explicit matching AuditManager via with_audit()".into(),
                        )));
                    }
                    let state_dir = self.config.require_state_dir()?;
                    let journal = self.config.audit.journal.as_deref().ok_or_else(|| {
                        ConfigError::Invalid(
                            "audit.mode = 'required' requires audit.journal".into(),
                        )
                    })?;
                    let fs = Arc::new(FsStore::open_with_audit_limits(
                        state_dir,
                        self.config.audit.outbox_limits(),
                    )?);
                    let sink = JsonlAuditSink::open(journal).map_err(|e| {
                        ServerError::Config(ConfigError::Invalid(format!(
                            "cannot open required audit journal {}: {e}",
                            journal.display()
                        )))
                    })?;
                    let am =
                        AuditManager::new(AuditMode::Required, Some(fs.clone()), Arc::new(sink))
                            .map_err(|e| {
                                ServerError::Config(ConfigError::Invalid(format!(
                                    "cannot initialize required AuditManager: {e}"
                                )))
                            })?;
                    shared_fs = Some(fs);
                    owns_audit_drainer = true;
                    Arc::new(am)
                } else if let Some(journal) = self.config.audit.journal.as_deref() {
                    let sink = JsonlAuditSink::open(journal).map_err(|e| {
                        ServerError::Config(ConfigError::Invalid(format!(
                            "cannot open audit journal {}: {e}",
                            journal.display()
                        )))
                    })?;
                    let outbox: Option<Arc<dyn crate::audit::AuditOutbox>> =
                        if let Some(state_dir) = self.config.state_dir.as_deref() {
                            let fs = Arc::new(FsStore::open_with_audit_limits(
                                state_dir,
                                self.config.audit.outbox_limits(),
                            )?);
                            shared_fs = Some(fs.clone());
                            owns_audit_drainer = true;
                            Some(fs)
                        } else {
                            None
                        };
                    let am = AuditManager::new(AuditMode::BestEffort, outbox, Arc::new(sink))
                        .unwrap_or_else(|_| AuditManager::best_effort_noop());
                    Arc::new(am)
                } else {
                    let _ = NullAuditSink;
                    Arc::new(AuditManager::best_effort_noop())
                }
            }
        };

        let exchange = match srv.mode {
            ServerMode::Direct => None,
            ServerMode::Exchange => {
                if let Some(ex) = self.exchange {
                    if audit.mode() == AuditMode::Required {
                        let matches_am = ex
                            .audit_manager()
                            .is_some_and(|ex_am| Arc::ptr_eq(ex_am, &audit));
                        if !matches_am {
                            return Err(ServerError::Config(ConfigError::Invalid(
                                "injected ExchangeStore must share the server's required AuditManager".into(),
                            )));
                        }
                    }
                    // Validate EVERY configured feed slot against the injected
                    // ExchangeStore's immutable slot identities at startup (S6/N6).
                    for (slug, feed_cfg) in &self.config.feeds {
                        let Some((slot_pub, slot_ag, slot_kind)) = ex.slot_identity(slug) else {
                            return Err(ServerError::Config(ConfigError::Invalid(format!(
                                "injected ExchangeStore is missing configured feed slot {slug:?}"
                            ))));
                        };
                        if slot_pub != feed_cfg.publisher
                            || slot_ag != feed_cfg.agency
                            || slot_kind != feed_cfg.kind
                        {
                            return Err(ServerError::Config(ConfigError::Invalid(format!(
                                "injected ExchangeStore slot {slug:?} identity ({slot_pub}/{slot_ag}/{slot_kind:?}) does not match configured feed ({}/{}/{:?})",
                                feed_cfg.publisher, feed_cfg.agency, feed_cfg.kind
                            ))));
                        }
                    }
                    Some(ex)
                } else if let Some(backend) = self.exchange_backend {
                    Some(Arc::new(ExchangeStore::with_backend(
                        backend,
                        &self.config,
                        Some(audit.clone()),
                    )?))
                } else {
                    let state_dir = self.config.require_state_dir()?;
                    let owner_lock = ProcessLock::try_acquire_named(
                        &state_dir.join("locks"),
                        "exchange-live-owner",
                    )?;
                    let fs = match shared_fs.clone() {
                        Some(existing) => existing,
                        None => Arc::new(FsStore::open_with_audit_limits(
                            state_dir,
                            self.config.audit.outbox_limits(),
                        )?),
                    };
                    Some(Arc::new(
                        ExchangeStore::with_backend(fs, &self.config, Some(audit.clone()))?
                            .with_exclusive_lock(owner_lock),
                    ))
                }
            }
        };

        let published_reader = match (srv.mode, self.published_reader) {
            (ServerMode::Direct, Some(reader)) => Some(reader),
            (ServerMode::Direct, None)
                if self
                    .config
                    .feeds
                    .values()
                    .any(|f| f.direct_source == DirectSource::Published) =>
            {
                let fs = match shared_fs {
                    Some(existing) => existing,
                    None => {
                        let state_dir = self.config.require_state_dir()?;
                        Arc::new(FsStore::open_with_audit_limits(
                            state_dir,
                            self.config.audit.outbox_limits(),
                        )?)
                    }
                };
                Some(Arc::new(ReadOnlyPublishedHandle::new(fs)) as Arc<dyn PublishedBundleReader>)
            }
            _ => None,
        };

        // Fail startup visibly if any feed enables EIDO without a configured resolver.
        if srv.mode == ServerMode::Direct
            && self.config.feeds.values().any(|f| f.eido.enabled)
            && self.eido_resolver.is_none()
        {
            return Err(ServerError::Config(ConfigError::Invalid(
                "one or more feeds enable EIDO export but no EidoResolver was installed".into(),
            )));
        }

        let listener = TcpListener::bind(srv.listen)
            .await
            .map_err(|source| ServerError::Bind {
                addr: srv.listen,
                source,
            })?;
        let local_addr = listener.local_addr().map_err(|source| ServerError::Bind {
            addr: srv.listen,
            source,
        })?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let initial_auth = Arc::new(LiveAuthState {
            epoch: 1,
            trust_epoch: 1,
            tls_acceptor,
            feeds: self.config.feeds,
            revoked_peers: BTreeSet::new(),
        });
        let (auth_tx, _) = watch::channel(initial_auth);
        let waiters = Arc::new(WaiterTracker::new(srv.long_poll.clone()));

        let shared = Arc::new(SharedState {
            mode: srv.mode,
            server_publisher: srv.publisher,
            server_agency: srv.agency,
            poll_seconds: self.config.receiver.poll_seconds,
            long_poll: srv.long_poll,
            auth_tx,
            reload_lock: Mutex::new(()),
            auth_gate: Arc::new(std::sync::RwLock::new(())),
            blocking_permits: Arc::new(Semaphore::new(MAX_SERVER_BLOCKING_WORKERS)),
            shutdown_rx,
            exchange,
            published_reader,
            audit,
            owns_audit_drainer,
            eido_resolver: self.eido_resolver,
            waiters,
        });

        let app = Router::new()
            .route("/six/v1", get(handle_discovery))
            .route(
                "/six/v1/feeds/{feed}",
                get(handle_get_feed).put(handle_put_feed),
            )
            .route(
                "/six/v1/feeds/{feed}/incidents/{id}",
                get(handle_get_detail),
            )
            .route(
                "/six/v1/feeds/{feed}/incidents/{id}/eido",
                get(handle_get_eido),
            )
            .with_state(shared.clone());

        Ok(SixServer {
            listener,
            local_addr,
            shared,
            shutdown_tx,
            app,
        })
    }
}

/// Running `SIX` v0.1 explicit TLS 1.3 mTLS HTTP server.
pub struct SixServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    shared: Arc<SharedState>,
    shutdown_tx: watch::Sender<bool>,
    app: Router,
}

impl SixServer {
    /// Starts a [`SixServerBuilder`] supporting injected PKI, backends, audit,
    /// and optional Direct-mode EIDO resolver.
    pub fn builder(config: SixConfig) -> SixServerBuilder {
        SixServerBuilder::new(config)
    }

    /// PEM-based convenience constructor preserving Phase 2 call sites.
    pub async fn bind(config: SixConfig) -> Result<Self, ServerError> {
        Self::builder(config).bind().await
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a cloneable [`ServerReloadHandle`] for atomic credential,
    /// trust-root, and grant rotation or emergency peer revocation.
    pub fn reload_handle(&self) -> ServerReloadHandle {
        ServerReloadHandle {
            shared: self.shared.clone(),
        }
    }

    /// Returns a reference to the active [`ExchangeStore`] in exchange mode.
    pub fn exchange(&self) -> Option<Arc<ExchangeStore>> {
        self.shared.exchange.clone()
    }

    /// Runs the TLS 1.3 accept loop until `shutdown` resolves, then gracefully
    /// shuts down active HTTP/1.1 keep-alive connections and waits for all
    /// connection tasks to release shared state before returning.
    pub async fn serve(
        self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServerError> {
        let shutdown_tx = self.shutdown_tx;
        let shutdown_rx = self.shared.shutdown_rx.clone();
        // Provide managed background outbox draining for internally constructed
        // AuditManagers so library callers using `SixServer::bind` do not
        // saturate a healthy outbox into persistent 503 responses.
        let drainer_handle = if self.shared.owns_audit_drainer {
            let shared_drain = self.shared.clone();
            let mut drain_stop = shutdown_rx.clone();
            Some(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tokio::select! {
                        _ = drain_stop.changed() => break,
                        _ = tick.tick() => {
                            let am = shared_drain.audit.clone();
                            let _ = run_blocking(&shared_drain, move || {
                                let _ = am.drain_once(64);
                            }).await;
                        }
                    }
                }
                let am = shared_drain.audit.clone();
                let _ = run_blocking(&shared_drain, move || {
                    let _ = am.drain_all(64);
                })
                .await;
            }))
        } else {
            None
        };
        let mut connections = tokio::task::JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = connections.join_next(), if !connections.is_empty() => {}
                accepted = self.listener.accept() => {
                    let (tcp_stream, _) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    };
                    let auth_snap = self.shared.auth_tx.borrow().clone();
                    let acceptor = auth_snap.tls_acceptor.clone();
                    let conn_trust_epoch = auth_snap.trust_epoch;
                    let router = self.app.clone();
                    let shared = self.shared.clone();
                    let mut conn_shutdown = shutdown_rx.clone();
                    let mut auth_rx = self.shared.auth_tx.subscribe();
                    connections.spawn(async move {
                        let tls_stream = tokio::select! {
                            _ = conn_shutdown.changed() => return,
                            res = tokio::time::timeout(
                                TLS_HANDSHAKE_TIMEOUT,
                                acceptor.accept(tcp_stream),
                            ) => match res {
                                Ok(Ok(stream)) => stream,
                                _ => {
                                    record_best_effort_async(
                                        &shared,
                                        AuditEvent::new(
                                            OffsetDateTime::now_utc(),
                                            AuditFamily::Authentication,
                                            AuditOperation::TlsRejected,
                                            AuditOutcome::Denied,
                                        ),
                                    );
                                    return;
                                }
                            },
                        };
                        let Some(leaf_der) = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first())
                        else {
                            return;
                        };
                        let fp = leaf_fingerprint_sha256(leaf_der.as_ref());

                        // Immediately refuse connections from explicitly revoked peers.
                        {
                            let live = shared.auth_tx.borrow();
                            if live.revoked_peers.contains(&fp) {
                                record_best_effort_async(
                                    &shared,
                                    AuditEvent::new(
                                        OffsetDateTime::now_utc(),
                                        AuditFamily::Authentication,
                                        AuditOperation::AuthDenied,
                                        AuditOutcome::Denied,
                                    )
                                    .with_principal(&fp),
                                );
                                return;
                            }
                        }

                        let peer_ext = PeerConnection {
                            fingerprint: fp.clone(),
                            trust_epoch: conn_trust_epoch,
                        };
                        let io = TokioIo::new(tls_stream);
                        let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                            let mut router = router.clone();
                            req.extensions_mut().insert(peer_ext.clone());
                            async move { router.call(req).await }
                        });

                        let conn = http1::Builder::new().serve_connection(io, service);
                        tokio::pin!(conn);
                        loop {
                            tokio::select! {
                                _ = &mut conn => break,
                                _ = conn_shutdown.changed() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(2),
                                        &mut conn,
                                    )
                                    .await;
                                    break;
                                }
                                changed = auth_rx.changed() => {
                                    if changed.is_err() {
                                        break;
                                    }
                                    let live = auth_rx.borrow().clone();
                                    let invalidated = live.trust_epoch != conn_trust_epoch
                                        || live.revoked_peers.contains(&fp)
                                        || !peer_has_any_grant(&live, &fp);
                                    if invalidated {
                                        // Forcefully close keep-alive connection after trust/grant
                                        // withdrawal so revoked clients cannot reuse open sockets.
                                        conn.as_mut().graceful_shutdown();
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(250),
                                            &mut conn,
                                        )
                                        .await;
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
        let _ = shutdown_tx.send(true);
        while connections.join_next().await.is_some() {}
        if let Some(h) = drainer_handle {
            let _ = h.await;
        }
        Ok(())
    }
}

fn peer_has_any_grant(auth: &LiveAuthState, peer_fp: &str) -> bool {
    if auth.revoked_peers.contains(peer_fp) {
        return false;
    }
    auth.feeds.values().any(|f| {
        f.read_sha256.iter().any(|x| x == peer_fp)
            || f.write_sha256.iter().any(|x| x == peer_fp)
            || f.reset_sha256.iter().any(|x| x == peer_fp)
    })
}

fn can_read(auth: &LiveAuthState, feed_cfg: &FeedConfig, peer: &PeerConnection) -> bool {
    !auth.revoked_peers.contains(&peer.fingerprint)
        && auth.trust_epoch == peer.trust_epoch
        && feed_cfg
            .read_sha256
            .iter()
            .any(|fp| fp == &peer.fingerprint)
}

fn direct_feed_snapshot_unchanged(
    before: &FeedConfig,
    after: &FeedConfig,
    check_detail: bool,
    check_eido: bool,
) -> bool {
    before.publisher == after.publisher
        && before.agency == after.agency
        && before.kind == after.kind
        && before.policy == after.policy
        && before.direct_source == after.direct_source
        && before.file == after.file
        && (!check_detail || before.details_dir == after.details_dir)
        && (!check_eido || before.eido == after.eido)
}

fn can_read_eido(auth: &LiveAuthState, feed_cfg: &FeedConfig, peer: &PeerConnection) -> bool {
    can_read(auth, feed_cfg, peer)
        && feed_cfg.eido.enabled
        && feed_cfg
            .eido
            .read_sha256
            .iter()
            .any(|fp| fp == &peer.fingerprint)
}

async fn run_blocking<T, F>(state: &SharedState, f: F) -> Result<T, Response>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = state
        .blocking_permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| {
            problem_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "server-unavailable",
                "Service Unavailable",
                "server blocking worker pool unavailable",
            )
        })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|_| {
        problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal Server Error",
            "blocking worker failed",
        )
    })
}

fn record_best_effort_async(state: &Arc<SharedState>, event: AuditEvent) {
    let audit = state.audit.clone();
    if let Ok(permit) = state.blocking_permits.clone().try_acquire_owned() {
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            audit.record_best_effort(&event);
        });
    } else {
        audit.note_best_effort_drop();
    }
}

async fn enforce_protected_read_audit(
    state: &SharedState,
    event: AuditEvent,
) -> Result<(), Response> {
    let audit = state.audit.clone();
    let res = run_blocking(state, move || audit.record_protected(&event)).await?;
    if res.is_err() {
        return Err(problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit-unavailable",
            "Service Unavailable",
            "required local audit durability is unavailable or saturated",
        ));
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn build_discovery_identity_bytes(
    state: &SharedState,
    auth: &LiveAuthState,
    peer: &PeerConnection,
) -> Result<Vec<u8>, Response> {
    let mut feeds = Vec::new();
    let mut any_detail = false;
    let mut any_fleet = false;
    let mut any_eido = false;
    let mut has_roster = false;
    let mut has_obs = false;

    for (slug, cfg) in &auth.feeds {
        if !can_read(auth, cfg, peer) {
            continue;
        }
        if state.mode == ServerMode::Direct
            && (cfg.details_dir.is_some() || cfg.direct_source == DirectSource::Published)
        {
            any_detail = true;
        }
        if state.mode == ServerMode::Direct
            && state.eido_resolver.is_some()
            && can_read_eido(auth, cfg, peer)
        {
            any_eido = true;
        }
        if cfg.kind == FeedKind::Resources {
            any_fleet = true;
        }
        match cfg.mode {
            Some(crate::model::SourceMode::Roster) => has_roster = true,
            Some(crate::model::SourceMode::Observations) => has_obs = true,
            None => {}
        }
        feeds.push(FeedSummary {
            id: slug.clone(),
            kind: cfg.kind,
            mode: cfg.mode,
            href: format!("/six/v1/feeds/{slug}"),
        });
    }

    let roles = match state.mode {
        ServerMode::Exchange => vec![Role::Exchange],
        ServerMode::Direct => {
            let mut r = Vec::new();
            if has_roster {
                r.push(Role::RosterPublisher);
            }
            if has_obs || r.is_empty() {
                r.push(Role::ObservationExporter);
            }
            r
        }
    };

    let lp_enabled = state.mode == ServerMode::Exchange && state.long_poll.enabled;
    let discovery = Discovery {
        versions: vec!["0.1".into()],
        publisher: state.server_publisher.clone(),
        agency: state.server_agency.clone(),
        roles,
        capabilities: Some(Capabilities {
            detail: Some(state.mode == ServerMode::Direct && any_detail),
            long_poll: Some(lp_enabled),
            max_wait_seconds: if lp_enabled {
                u16::try_from(state.long_poll.max_wait_seconds).ok()
            } else {
                None
            },
            gzip: Some(true),
            eido_export: Some(any_eido),
            fleet_feeds: Some(any_fleet),
            exchange_put: Some(state.mode == ServerMode::Exchange),
        }),
        limits: Some(Limits {
            max_compressed_bytes: Some(MAX_COMPRESSED_BYTES),
            max_decompressed_bytes: Some(MAX_DECOMPRESSED_FEED_BYTES),
            recommended_poll_seconds: Some(state.poll_seconds),
        }),
        registries: Default::default(),
        extensions: vec![],
        feeds,
        extensions_data: Default::default(),
    };

    serde_json::to_vec(&discovery).map_err(|err| {
        problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal Server Error",
            err.to_string(),
        )
    })
}

async fn handle_discovery(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerConnection>,
    headers: HeaderMap,
) -> Response {
    let auth = state.auth_tx.borrow().clone();
    if auth.revoked_peers.contains(&peer.fingerprint) || auth.trust_epoch != peer.trust_epoch {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "client certificate authorization has been revoked",
        );
    }

    let selected = match negotiate_encoding(&headers) {
        Ok(enc) => enc,
        Err(msg) => {
            return problem_response(
                StatusCode::NOT_ACCEPTABLE,
                "not-acceptable",
                "Not Acceptable",
                msg,
            );
        }
    };

    let identity_bytes = match build_discovery_identity_bytes(&state, &auth, &peer) {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    let (status, resp) = build_negotiated_response(
        &headers,
        selected,
        &identity_bytes,
        "application/json; charset=utf-8",
        None,
    );
    if status == StatusCode::OK || status == StatusCode::NOT_MODIFIED {
        let ev = AuditEvent::new(
            OffsetDateTime::now_utc(),
            AuditFamily::Read,
            if status == StatusCode::NOT_MODIFIED {
                AuditOperation::NotModifiedRead
            } else {
                AuditOperation::DiscoveryRead
            },
            AuditOutcome::Succeeded,
        )
        .with_principal(&peer.fingerprint)
        .with_status(status.as_u16())
        .with_auth_epoch(auth.epoch);
        if let Err(err_resp) = enforce_protected_read_audit(&state, ev).await {
            return err_resp;
        }
        // Re-verify live authorization AND grant epoch AFTER blocking audit
        // acceptance completes so grant-only reloads never release a stale list
        // OR flip a 304 audit event into an unaudited 200 response.
        let post_auth = state.auth_tx.borrow().clone();
        if post_auth.revoked_peers.contains(&peer.fingerprint)
            || post_auth.trust_epoch != peer.trust_epoch
        {
            return problem_response(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Forbidden",
                "client certificate authorization has been revoked",
            );
        }
        if post_auth.epoch != auth.epoch {
            return problem_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization-changed",
                "Service Unavailable",
                "authorization snapshot changed while auditing discovery; retry request",
            );
        }
    }
    resp
}

async fn handle_get_feed(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerConnection>,
    AxumPath(slug): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let auth = state.auth_tx.borrow().clone();
    let Some(feed_cfg) = auth.feeds.get(&slug).cloned() else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "feed-not-found",
            "Feed Not Found",
            format!("feed {slug:?} is not available"),
        );
    };
    if !can_read(&auth, &feed_cfg, &peer) {
        record_best_effort_async(
            &state,
            AuditEvent::new(
                OffsetDateTime::now_utc(),
                AuditFamily::Authentication,
                AuditOperation::AuthDenied,
                AuditOutcome::Denied,
            )
            .with_principal(&peer.fingerprint)
            .with_feed_scope(&feed_cfg.publisher, &slug)
            .with_status(403)
            .with_auth_epoch(auth.epoch),
        );
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            format!("client certificate is not authorized to read feed {slug:?}"),
        );
    }

    let selected = match negotiate_encoding(&headers) {
        Ok(enc) => enc,
        Err(msg) => {
            return problem_response(
                StatusCode::NOT_ACCEPTABLE,
                "not-acceptable",
                "Not Acceptable",
                msg,
            );
        }
    };

    match state.mode {
        ServerMode::Exchange => {
            handle_exchange_get_feed(state, peer, slug, feed_cfg, headers, selected).await
        }
        ServerMode::Direct => {
            let state_bg = state.clone();
            let slug_bg = slug.clone();
            let cfg_bg = feed_cfg.clone();
            let raw_bytes = match run_blocking(&state, move || {
                let bytes = load_direct_feed_bytes(&state_bg, &slug_bg, &cfg_bg)?;
                validate_direct_feed_bytes(&bytes, &slug_bg, &cfg_bg)?;
                Ok::<Vec<u8>, Response>(bytes)
            })
            .await
            {
                Ok(Ok(b)) => b,
                Ok(Err(resp)) | Err(resp) => return resp,
            };
            // Re-verify authorization AND disclosure policy immediately before audit & release.
            let latest_auth = state.auth_tx.borrow().clone();
            let Some(latest_cfg) = latest_auth.feeds.get(&slug) else {
                return problem_response(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "Forbidden",
                    "client authorization withdrawn",
                );
            };
            if !can_read(&latest_auth, latest_cfg, &peer) {
                return problem_response(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "Forbidden",
                    "client authorization withdrawn",
                );
            }
            if !direct_feed_snapshot_unchanged(&feed_cfg, latest_cfg, false, false) {
                return problem_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "policy-changed",
                    "Service Unavailable",
                    "feed identity or disclosure policy changed while preparing response; retry request",
                );
            }
            let (status, resp) = build_negotiated_response(
                &headers,
                selected,
                &raw_bytes,
                "application/json; charset=utf-8",
                None,
            );
            if status == StatusCode::OK || status == StatusCode::NOT_MODIFIED {
                let ev = AuditEvent::new(
                    OffsetDateTime::now_utc(),
                    AuditFamily::Read,
                    if status == StatusCode::NOT_MODIFIED {
                        AuditOperation::NotModifiedRead
                    } else {
                        AuditOperation::FeedRead
                    },
                    AuditOutcome::Succeeded,
                )
                .with_principal(&peer.fingerprint)
                .with_feed_scope(&feed_cfg.publisher, &slug)
                .with_status(status.as_u16())
                .with_auth_epoch(latest_auth.epoch);
                if let Err(err_resp) = enforce_protected_read_audit(&state, ev).await {
                    return err_resp;
                }
                let post_auth = state.auth_tx.borrow().clone();
                let Some(post_cfg) = post_auth.feeds.get(&slug) else {
                    return problem_response(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        "Forbidden",
                        "client authorization withdrawn",
                    );
                };
                if !can_read(&post_auth, post_cfg, &peer) {
                    return problem_response(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        "Forbidden",
                        "client authorization withdrawn",
                    );
                }
                if !direct_feed_snapshot_unchanged(&feed_cfg, post_cfg, false, false) {
                    return problem_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "policy-changed",
                        "Service Unavailable",
                        "feed identity or disclosure policy changed while auditing response; retry request",
                    );
                }
            }
            resp
        }
    }
}

async fn handle_exchange_get_feed(
    state: Arc<SharedState>,
    peer: PeerConnection,
    slug: String,
    feed_cfg: FeedConfig,
    headers: HeaderMap,
    selected: SelectedEncoding,
) -> Response {
    let Some(exchange) = &state.exchange else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal Server Error",
            "exchange store unavailable",
        );
    };

    // Parse preconditions BEFORE subscribing/waiting.
    let im = match parse_etag_list(&headers, &IF_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-if-match",
                "Bad Request",
                msg,
            );
        }
    };
    let inm = match parse_etag_list(&headers, &IF_NONE_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-if-none-match",
                "Bad Request",
                msg,
            );
        }
    };

    if exchange.is_degraded() {
        return problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "recovery-required",
            "Service Unavailable",
            "exchange store requires operator recovery after uncertain durable commit",
        );
    }

    // Subscribe to head, degradation, & auth watch channels BEFORE inspecting the current head.
    let Some(mut head_rx) = exchange.subscribe(&slug) else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "feed-not-found",
            "Feed Not Found",
            format!("feed {slug:?} is not configured on this exchange"),
        );
    };
    let mut degraded_rx = exchange.subscribe_degraded();
    let mut auth_rx = state.auth_tx.subscribe();
    let mut shutdown_rx = state.shutdown_rx.clone();

    let requested_wait = if state.long_poll.enabled {
        parse_prefer_wait(&headers)
    } else {
        None
    };
    let has_concrete_inm = matches!(inm, Some(EntityTagCondition::Tags(_)));
    let eff_wait = requested_wait.map(|w| w.min(state.long_poll.max_wait_seconds));

    // Inspect initial head snapshot via cheap `Arc` clone (never clone payload
    // Vec<u8> buffers per waiter and never hold watch::Ref across any await).
    let mut current_slot = head_rx.borrow_and_update().clone();
    if *degraded_rx.borrow_and_update() || exchange.is_degraded() {
        return problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "recovery-required",
            "Service Unavailable",
            "exchange store requires operator recovery after uncertain durable commit",
        );
    }

    let mut applied_wait: Option<u64> = None;

    if let (Some(wait_secs), true, Some(rep)) = (
        eff_wait,
        has_concrete_inm,
        current_slot.representation.as_ref(),
    ) {
        let (_, cur_etag) = select_rep_bytes(rep, selected);
        // Evaluate strong If-Match BEFORE weak If-None-Match (RFC 9110 §13.1.1).
        if let Some(cond) = &im
            && !cond.matches_strong(cur_etag)
        {
            return problem_response(
                StatusCode::PRECONDITION_FAILED,
                "precondition-failed",
                "Precondition Failed",
                "If-Match does not strongly match current representation ETag",
            );
        }

        let inm_matches = inm.as_ref().is_some_and(|c| c.matches_weak(cur_etag));
        if !inm_matches {
            // Representation already changed -> immediate 200 WITH Preference-Applied.
            applied_wait = Some(wait_secs);
        } else if let Some(_permit) = state.waiters.try_acquire(&slug, &peer.fingerprint) {
            applied_wait = Some(wait_secs);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
            loop {
                tokio::select! {
                    biased;
                    deg = degraded_rx.changed() => {
                        if deg.is_err() || *degraded_rx.borrow() || exchange.is_degraded() {
                            return problem_response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "recovery-required",
                                "Service Unavailable",
                                "exchange store degraded after uncertain durable commit",
                            );
                        }
                    }
                    changed = auth_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let live = auth_rx.borrow().clone();
                        let still_ok = live
                            .feeds
                            .get(&slug)
                            .is_some_and(|cfg| can_read(&live, cfg, &peer));
                        if !still_ok {
                            record_best_effort_async(
                                &state,
                                AuditEvent::new(
                                    OffsetDateTime::now_utc(),
                                    AuditFamily::Authentication,
                                    AuditOperation::AuthDenied,
                                    AuditOutcome::Denied,
                                )
                                .with_principal(&peer.fingerprint)
                                .with_feed_scope(&feed_cfg.publisher, &slug)
                                .with_status(403)
                                .with_auth_epoch(live.epoch),
                            );
                            return problem_response(
                                StatusCode::FORBIDDEN,
                                "forbidden",
                                "Forbidden",
                                "client authorization revoked while waiting",
                            );
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        break;
                    }
                    head_res = head_rx.changed() => {
                        if head_res.is_err() {
                            break;
                        }
                        if exchange.is_degraded() {
                            return problem_response(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "recovery-required",
                                "Service Unavailable",
                                "exchange store degraded after uncertain durable commit",
                            );
                        }
                        current_slot = head_rx.borrow().clone();
                        let live = state.auth_tx.borrow().clone();
                        let still_ok = live
                            .feeds
                            .get(&slug)
                            .is_some_and(|cfg| can_read(&live, cfg, &peer));
                        if !still_ok {
                            return problem_response(
                                StatusCode::FORBIDDEN,
                                "forbidden",
                                "Forbidden",
                                "client authorization revoked",
                            );
                        }
                        match current_slot.representation.as_ref() {
                            None => break, // Tombstoned -> return 404
                            Some(next) => {
                                let (_, next_etag) = select_rep_bytes(next, selected);
                                if im.as_ref().is_some_and(|c| !c.matches_strong(next_etag))
                                    || !inm.as_ref().is_some_and(|c| c.matches_weak(next_etag))
                                {
                                    break;
                                }
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        current_slot = head_rx.borrow().clone();
                        break;
                    }
                }
            }
        }
        // Else: waiter quota exhausted -> fallback immediately to ordinary 304 (applied_wait = None).
    }

    if exchange.is_degraded() {
        return problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "recovery-required",
            "Service Unavailable",
            "exchange store requires operator recovery after uncertain durable commit",
        );
    }

    // Final authorization & trust-epoch recheck BEFORE audit & release.
    let final_auth = state.auth_tx.borrow().clone();
    let Some(final_cfg) = final_auth.feeds.get(&slug) else {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "feed authorization withdrawn",
        );
    };
    if !can_read(&final_auth, final_cfg, &peer) {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "client certificate authorization withdrawn",
        );
    }

    let Some(rep) = current_slot.representation.as_ref() else {
        let mut resp = problem_response(
            StatusCode::NOT_FOUND,
            "feed-not-initialized",
            "Feed Not Found",
            format!("feed {slug:?} is not currently published"),
        );
        attach_preference_applied(&mut resp, applied_wait);
        return resp;
    };

    let (body_bytes, strong_etag) = select_rep_bytes(rep, selected);
    let (status, resp) = build_precomputed_response(
        im.as_ref(),
        inm.as_ref(),
        selected,
        body_bytes,
        strong_etag,
        "application/json; charset=utf-8",
        applied_wait,
    );

    if status == StatusCode::OK || status == StatusCode::NOT_MODIFIED {
        let ev = AuditEvent::new(
            OffsetDateTime::now_utc(),
            AuditFamily::Read,
            if status == StatusCode::NOT_MODIFIED {
                AuditOperation::NotModifiedRead
            } else {
                AuditOperation::FeedRead
            },
            AuditOutcome::Succeeded,
        )
        .with_principal(&peer.fingerprint)
        .with_feed_scope(&feed_cfg.publisher, &slug)
        .with_generation_sequence(&rep.generation, rep.sequence)
        .with_status(status.as_u16())
        .with_auth_epoch(final_auth.epoch);
        if let Err(err_resp) = enforce_protected_read_audit(&state, ev).await {
            return err_resp;
        }
        if exchange.is_degraded() {
            return problem_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "recovery-required",
                "Service Unavailable",
                "exchange store degraded before response release",
            );
        }
        let post_auth = state.auth_tx.borrow().clone();
        if !post_auth
            .feeds
            .get(&slug)
            .is_some_and(|cfg| can_read(&post_auth, cfg, &peer))
        {
            return problem_response(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Forbidden",
                "client certificate authorization withdrawn",
            );
        }
    }
    resp
}

async fn handle_get_detail(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerConnection>,
    AxumPath((slug, incident_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if state.mode == ServerMode::Exchange {
        return problem_response(
            StatusCode::NOT_FOUND,
            "detail-unsupported",
            "Not Found",
            "hosted exchange does not serve separate incident detail documents",
        );
    }

    let auth = state.auth_tx.borrow().clone();
    let Some(feed_cfg) = auth.feeds.get(&slug).cloned() else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "feed-not-found",
            "Feed Not Found",
            format!("feed {slug:?} is not available"),
        );
    };
    if !can_read(&auth, &feed_cfg, &peer) {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            format!("client certificate is not authorized to read feed {slug:?}"),
        );
    }
    if feed_cfg.direct_source == DirectSource::File && feed_cfg.details_dir.is_none() {
        return problem_response(
            StatusCode::NOT_FOUND,
            "detail-unsupported",
            "Not Found",
            format!("detail endpoint is not enabled for feed {slug:?}"),
        );
    }
    if !is_safe_path_segment(&incident_id) {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "invalid-incident-id",
            "Bad Request",
            "invalid incident identifier",
        );
    }

    let selected = match negotiate_encoding(&headers) {
        Ok(enc) => enc,
        Err(msg) => {
            return problem_response(
                StatusCode::NOT_ACCEPTABLE,
                "not-acceptable",
                "Not Acceptable",
                msg,
            );
        }
    };

    let state_bg = state.clone();
    let slug_bg = slug.clone();
    let cfg_bg = feed_cfg.clone();
    let inc_bg = incident_id.clone();
    let (roster_feed, roster_inc, detail_bytes, detail) = match run_blocking(&state, move || {
        load_and_bind_direct_detail(&state_bg, &slug_bg, &cfg_bg, &inc_bg)
    })
    .await
    {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(resp)) | Err(resp) => return resp,
    };

    // Final authorization, policy stability, and required audit check before releasing detail.
    let final_auth = state.auth_tx.borrow().clone();
    let Some(final_cfg) = final_auth.feeds.get(&slug) else {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "client authorization withdrawn",
        );
    };
    if !can_read(&final_auth, final_cfg, &peer) {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "client authorization withdrawn",
        );
    }
    if !direct_feed_snapshot_unchanged(&feed_cfg, final_cfg, true, false) {
        return problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "policy-changed",
            "Service Unavailable",
            "feed identity or disclosure policy changed while preparing detail response; retry request",
        );
    }

    let (status, resp) = build_negotiated_response(
        &headers,
        selected,
        &detail_bytes,
        "application/json; charset=utf-8",
        None,
    );
    if status == StatusCode::OK || status == StatusCode::NOT_MODIFIED {
        let ev = AuditEvent::new(
            OffsetDateTime::now_utc(),
            AuditFamily::Read,
            if status == StatusCode::NOT_MODIFIED {
                AuditOperation::NotModifiedRead
            } else {
                AuditOperation::DetailRead
            },
            AuditOutcome::Succeeded,
        )
        .with_principal(&peer.fingerprint)
        .with_feed_scope(&roster_feed.publisher, &slug)
        .with_incident_id(&roster_inc.id)
        .with_revisions(detail.revision, Some(detail.detail_revision))
        .with_status(status.as_u16())
        .with_auth_epoch(final_auth.epoch);
        if let Err(err_resp) = enforce_protected_read_audit(&state, ev).await {
            return err_resp;
        }
        let post_auth = state.auth_tx.borrow().clone();
        let Some(post_cfg) = post_auth.feeds.get(&slug) else {
            return problem_response(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Forbidden",
                "client authorization withdrawn",
            );
        };
        if !can_read(&post_auth, post_cfg, &peer) {
            return problem_response(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Forbidden",
                "client authorization withdrawn",
            );
        }
        if !direct_feed_snapshot_unchanged(&feed_cfg, post_cfg, true, false) {
            return problem_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "policy-changed",
                "Service Unavailable",
                "feed identity or disclosure policy changed while auditing detail response; retry request",
            );
        }
    }
    resp
}

async fn handle_get_eido(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerConnection>,
    AxumPath((slug, incident_id)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if state.mode == ServerMode::Exchange {
        return problem_response(
            StatusCode::NOT_FOUND,
            "eido-unsupported",
            "Not Found",
            "EIDO export is only supported in direct server mode",
        );
    }

    let auth = state.auth_tx.borrow().clone();
    let Some(feed_cfg) = auth.feeds.get(&slug).cloned() else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "feed-not-found",
            "Feed Not Found",
            format!("feed {slug:?} is not available"),
        );
    };
    if !can_read(&auth, &feed_cfg, &peer) {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            format!("client certificate is not authorized to read feed {slug:?}"),
        );
    }
    if !feed_cfg.eido.enabled {
        return problem_response(
            StatusCode::NOT_FOUND,
            "eido-disabled",
            "Not Found",
            format!("EIDO export is not enabled for feed {slug:?}"),
        );
    }
    if !can_read_eido(&auth, &feed_cfg, &peer) {
        record_best_effort_async(
            &state,
            AuditEvent::new(
                OffsetDateTime::now_utc(),
                AuditFamily::Authentication,
                AuditOperation::AuthDenied,
                AuditOutcome::Denied,
            )
            .with_principal(&peer.fingerprint)
            .with_feed_scope(&feed_cfg.publisher, &slug)
            .with_status(403)
            .with_auth_epoch(auth.epoch),
        );
        return problem_response(
            StatusCode::FORBIDDEN,
            "eido-forbidden",
            "Forbidden",
            format!("client certificate is not authorized for EIDO export on feed {slug:?}"),
        );
    }
    let Some(resolver) = &state.eido_resolver else {
        return problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "eido-resolver-unavailable",
            "Service Unavailable",
            "EIDO resolver is not configured",
        );
    };
    if !is_safe_path_segment(&incident_id) {
        return problem_response(
            StatusCode::BAD_REQUEST,
            "invalid-incident-id",
            "Bad Request",
            "invalid incident identifier",
        );
    }

    let selected = match negotiate_encoding(&headers) {
        Ok(enc) => enc,
        Err(msg) => {
            return problem_response(
                StatusCode::NOT_ACCEPTABLE,
                "not-acceptable",
                "Not Acceptable",
                msg,
            );
        }
    };

    let resolver_bg = resolver.clone();
    let state_bg = state.clone();
    let slug_bg = slug.clone();
    let cfg_bg = feed_cfg.clone();
    let inc_bg = incident_id.clone();

    let (roster_pub, inc_id_out, inc_rev, inc_drev, resolved) =
        match run_blocking(&state, move || {
            let feed_bytes = load_direct_feed_bytes(&state_bg, &slug_bg, &cfg_bg)?;
            let roster_feed =
                parse_and_verify_direct_incident_feed(&feed_bytes, &slug_bg, &cfg_bg)?;
            let Some(roster_inc) = roster_feed.incidents.iter().find(|i| i.id == inc_bg) else {
                return Err(problem_response(
                    StatusCode::NOT_FOUND,
                    "incident-not-found",
                    "Not Found",
                    format!("incident {inc_bg:?} is not present in current feed {slug_bg:?}"),
                ));
            };

            let bound_detail: Option<IncidentDetail> = if roster_inc.detail_revision.is_some() {
                load_optional_bound_direct_detail(
                    &state_bg,
                    &slug_bg,
                    &cfg_bg,
                    &roster_feed,
                    roster_inc,
                    &inc_bg,
                )?
            } else {
                None
            };

            let resolved = resolver_bg
                .resolve(AuthorizedIncident {
                    publisher: &roster_feed.publisher,
                    agency: &roster_feed.agency,
                    feed: &slug_bg,
                    published_at: roster_feed.published_at,
                    registries: &roster_feed.registries,
                    agencies: &roster_feed.agencies,
                    feed_critical_extensions: &roster_feed.critical_extensions,
                    incident: roster_inc,
                    detail: bound_detail.as_ref(),
                })
                .map_err(|err| match err {
                    EidoResolveError::Blocked => problem_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "eido-blocked",
                        "Unprocessable Entity",
                        "incident cannot be compiled into a valid EIDO under configured profile rules",
                    ),
                    EidoResolveError::NotFound => problem_response(
                        StatusCode::NOT_FOUND,
                        "incident-not-found",
                        "Not Found",
                        "authorized incident not found",
                    ),
                    EidoResolveError::Forbidden => problem_response(
                        StatusCode::FORBIDDEN,
                        "eido-forbidden",
                        "Forbidden",
                        "EIDO export forbidden",
                    ),
                    EidoResolveError::Unavailable => problem_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "eido-unavailable",
                        "Service Unavailable",
                        "EIDO resolver temporarily unavailable",
                    ),
                    EidoResolveError::InvalidOutput | EidoResolveError::LimitExceeded => {
                        problem_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "eido-validation-failed",
                            "Internal Server Error",
                            "compiled EIDO failed independent validation or size limit",
                        )
                    }
                })?;

            Ok((
                roster_feed.publisher,
                roster_inc.id.clone(),
                roster_inc.revision,
                roster_inc.detail_revision,
                resolved,
            ))
        })
        .await
        {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(resp)) | Err(resp) => return resp,
        };

    if resolved.json_bytes.len() > MAX_DECOMPRESSED_DETAIL_BYTES {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "eido-too-large",
            "Internal Server Error",
            "compiled EIDO exceeds permitted response size ceiling",
        );
    }

    // Re-check live authorization, policy stability, and audit BEFORE returning EIDO payload.
    let final_auth = state.auth_tx.borrow().clone();
    let Some(final_cfg) = final_auth.feeds.get(&slug) else {
        return problem_response(
            StatusCode::FORBIDDEN,
            "eido-forbidden",
            "Forbidden",
            "EIDO authorization withdrawn",
        );
    };
    if !can_read_eido(&final_auth, final_cfg, &peer) {
        return problem_response(
            StatusCode::FORBIDDEN,
            "eido-forbidden",
            "Forbidden",
            "EIDO authorization withdrawn",
        );
    }
    if !direct_feed_snapshot_unchanged(&feed_cfg, final_cfg, true, true) {
        return problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "policy-changed",
            "Service Unavailable",
            "feed identity, disclosure, or EIDO policy changed while compiling response; retry request",
        );
    }

    let (status, resp) = build_negotiated_response(
        &headers,
        selected,
        &resolved.json_bytes,
        "application/emergency.eido+json; version=\"1\"",
        None,
    );
    if status == StatusCode::OK || status == StatusCode::NOT_MODIFIED {
        let ev = AuditEvent::new(
            OffsetDateTime::now_utc(),
            AuditFamily::Read,
            if status == StatusCode::NOT_MODIFIED {
                AuditOperation::NotModifiedRead
            } else {
                AuditOperation::EidoRead
            },
            AuditOutcome::Succeeded,
        )
        .with_principal(&peer.fingerprint)
        .with_feed_scope(&roster_pub, &slug)
        .with_incident_id(&inc_id_out)
        .with_revisions(inc_rev, inc_drev)
        .with_status(status.as_u16())
        .with_auth_epoch(final_auth.epoch);
        if let Err(err_resp) = enforce_protected_read_audit(&state, ev).await {
            return err_resp;
        }
        let post_auth = state.auth_tx.borrow().clone();
        let Some(post_cfg) = post_auth.feeds.get(&slug) else {
            return problem_response(
                StatusCode::FORBIDDEN,
                "eido-forbidden",
                "Forbidden",
                "EIDO authorization withdrawn",
            );
        };
        if !can_read_eido(&post_auth, post_cfg, &peer) {
            return problem_response(
                StatusCode::FORBIDDEN,
                "eido-forbidden",
                "Forbidden",
                "EIDO authorization withdrawn",
            );
        }
        if !direct_feed_snapshot_unchanged(&feed_cfg, post_cfg, true, true) {
            return problem_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "policy-changed",
                "Service Unavailable",
                "feed identity, disclosure, or EIDO policy changed while auditing response; retry request",
            );
        }
    }
    resp
}

async fn handle_put_feed(
    State(state): State<Arc<SharedState>>,
    Extension(peer): Extension<PeerConnection>,
    AxumPath(slug): AxumPath<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if state.mode == ServerMode::Direct {
        let mut resp = problem_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "method-not-allowed",
            "Method Not Allowed",
            "PUT is only enabled in exchange server mode",
        );
        resp.headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET"));
        return resp;
    }

    let Some(exchange) = &state.exchange else {
        return problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal Server Error",
            "exchange store unavailable",
        );
    };

    let auth = state.auth_tx.borrow().clone();
    if auth.revoked_peers.contains(&peer.fingerprint) || auth.trust_epoch != peer.trust_epoch {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "client certificate authorization has been revoked",
        );
    }
    let Some(feed_cfg) = auth.feeds.get(&slug).cloned() else {
        return problem_response(
            StatusCode::NOT_FOUND,
            "feed-not-found",
            "Feed Not Found",
            format!("feed {slug:?} is not configured on this exchange"),
        );
    };

    match parse_content_encoding(&headers) {
        Ok(SelectedEncoding::Identity) => {}
        Ok(SelectedEncoding::Gzip) => {
            return problem_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported-content-encoding",
                "Unsupported Media Type",
                "PUT requires uncompressed identity-coded JSON",
            );
        }
        Err(err) => {
            return problem_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported-content-encoding",
                "Unsupported Media Type",
                err.to_string(),
            );
        }
    }

    if !is_json_content_type(&headers) {
        return problem_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported-media-type",
            "Unsupported Media Type",
            "PUT requires Content-Type: application/json",
        );
    }

    let if_none_match = match parse_etag_list(&headers, &IF_NONE_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-precondition",
                "Bad Request",
                msg,
            );
        }
    };
    let if_match = match parse_etag_list(&headers, &IF_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "invalid-precondition",
                "Bad Request",
                msg,
            );
        }
    };

    let declared_len = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let raw_bytes = match read_bounded_stream(
        body.into_data_stream(),
        SelectedEncoding::Identity,
        declared_len,
        MAX_COMPRESSED_BYTES,
        MAX_DECOMPRESSED_FEED_BYTES,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(BoundedBodyError::DecompressedTooLarge { limit })
        | Err(BoundedBodyError::CompressedTooLarge { limit }) => {
            return problem_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload-too-large",
                "Payload Too Large",
                format!("PUT payload exceeds {limit} byte ceiling"),
            );
        }
        Err(err) => {
            return problem_response(
                StatusCode::BAD_REQUEST,
                "body-read-error",
                "Bad Request",
                err.to_string(),
            );
        }
    };

    // Re-check latest authorization right before committing write!
    let latest_auth = state.auth_tx.borrow().clone();
    if latest_auth.revoked_peers.contains(&peer.fingerprint)
        || latest_auth.trust_epoch != peer.trust_epoch
    {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "client authorization withdrawn before write commit",
        );
    }
    let Some(latest_feed_cfg) = latest_auth.feeds.get(&slug).cloned() else {
        return problem_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Forbidden",
            "feed removed before write commit",
        );
    };

    // Live authorization checker synchronized against `state.auth_gate` inside
    // Exchange commit critical sections so queued writes abort if revoked.
    let auth_tx_check = state.auth_tx.clone();
    let slug_check = slug.clone();
    let peer_check = peer.clone();
    let write_auth_check: WriteAuthCheck = Arc::new(move |needs_reset: bool| {
        let live = auth_tx_check.borrow();
        if live.revoked_peers.contains(&peer_check.fingerprint)
            || live.trust_epoch != peer_check.trust_epoch
        {
            return Err(ExchangeError::Forbidden(
                "client certificate authorization has been revoked".into(),
            ));
        }
        let Some(cfg) = live.feeds.get(&slug_check) else {
            return Err(ExchangeError::Forbidden(
                "feed authorization withdrawn".into(),
            ));
        };
        if !cfg
            .write_sha256
            .iter()
            .any(|fp| fp == &peer_check.fingerprint)
        {
            return Err(ExchangeError::Forbidden(format!(
                "peer certificate is not authorized to write feed {slug_check:?}"
            )));
        }
        if needs_reset
            && !cfg
                .reset_sha256
                .iter()
                .any(|fp| fp == &peer_check.fingerprint)
        {
            return Err(ExchangeError::Forbidden(format!(
                "peer certificate lacks reset_sha256 grant on feed {slug_check:?}"
            )));
        }
        Ok(live.epoch)
    });

    match exchange
        .put_feed_authorized(
            &slug,
            &latest_feed_cfg,
            &peer.fingerprint,
            raw_bytes,
            if_none_match,
            if_match,
            OffsetDateTime::now_utc(),
            Some(write_auth_check),
            Some(state.auth_gate.clone()),
        )
        .await
    {
        Ok(PutOutcome::Created { etag }) => put_success_response(StatusCode::CREATED, &etag),
        Ok(PutOutcome::Replaced { etag }) => put_success_response(StatusCode::OK, &etag),
        Err(ExchangeError::DegradedNeedsRecovery) => problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "recovery-required",
            "Service Unavailable",
            "exchange store requires operator recovery after uncertain durable commit",
        ),
        Err(ExchangeError::AuditUnavailable) => problem_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit-unavailable",
            "Service Unavailable",
            "required local audit durability is unavailable or saturated",
        ),
        Err(ExchangeError::UnknownFeed(msg)) => {
            problem_response(StatusCode::NOT_FOUND, "feed-not-found", "Not Found", msg)
        }
        Err(ExchangeError::Forbidden(msg)) => {
            record_best_effort_async(
                &state,
                AuditEvent::new(
                    OffsetDateTime::now_utc(),
                    AuditFamily::Authentication,
                    AuditOperation::AuthDenied,
                    AuditOutcome::Denied,
                )
                .with_principal(&peer.fingerprint)
                .with_feed_scope(&feed_cfg.publisher, &slug)
                .with_status(403),
            );
            problem_response(StatusCode::FORBIDDEN, "forbidden", "Forbidden", msg)
        }
        Err(ExchangeError::PreconditionRequired(msg)) => problem_response(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition-required",
            "Precondition Required",
            msg,
        ),
        Err(ExchangeError::BadRequest(msg)) => {
            problem_response(StatusCode::BAD_REQUEST, "bad-request", "Bad Request", msg)
        }
        Err(ExchangeError::PreconditionFailed(msg)) => {
            record_best_effort_async(
                &state,
                AuditEvent::new(
                    OffsetDateTime::now_utc(),
                    AuditFamily::Publication,
                    AuditOperation::PreconditionFailed,
                    AuditOutcome::Rejected,
                )
                .with_principal(&peer.fingerprint)
                .with_feed_scope(&feed_cfg.publisher, &slug)
                .with_status(412),
            );
            problem_response(
                StatusCode::PRECONDITION_FAILED,
                "precondition-failed",
                "Precondition Failed",
                msg,
            )
        }
        Err(ExchangeError::Conflict(msg)) => {
            record_best_effort_async(
                &state,
                AuditEvent::new(
                    OffsetDateTime::now_utc(),
                    AuditFamily::Publication,
                    AuditOperation::InvalidGeneration,
                    AuditOutcome::Rejected,
                )
                .with_principal(&peer.fingerprint)
                .with_feed_scope(&feed_cfg.publisher, &slug)
                .with_status(409),
            );
            problem_response(StatusCode::CONFLICT, "conflict", "Conflict", msg)
        }
        Err(ExchangeError::Unprocessable(msg)) => problem_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation-failed",
            "Unprocessable Entity",
            msg,
        ),
        Err(ExchangeError::Backend(err)) => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "backend-error",
            "Internal Server Error",
            err.to_string(),
        ),
        Err(ExchangeError::Storage(err)) => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage-error",
            "Internal Server Error",
            err.to_string(),
        ),
    }
}

#[allow(clippy::result_large_err)]
fn load_direct_feed_bytes(
    state: &SharedState,
    slug: &str,
    feed_cfg: &FeedConfig,
) -> Result<Vec<u8>, Response> {
    match feed_cfg.direct_source {
        DirectSource::File => {
            let Some(path) = feed_cfg.file.as_deref() else {
                return Err(problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "misconfigured-feed",
                    "Internal Server Error",
                    "direct feed has no file path configured",
                ));
            };
            read_bounded_file(path, MAX_DECOMPRESSED_FEED_BYTES).map_err(|err| match err {
                StorageError::Io { source, .. }
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    problem_response(
                        StatusCode::NOT_FOUND,
                        "feed-not-initialized",
                        "Feed Not Found",
                        format!("feed {slug:?} has not been published yet"),
                    )
                }
                other => problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "feed-read-failed",
                    "Internal Server Error",
                    other.to_string(),
                ),
            })
        }
        DirectSource::Published => {
            let Some(reader) = &state.published_reader else {
                return Err(problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "misconfigured-feed",
                    "Internal Server Error",
                    "managed published bundle reader is not configured",
                ));
            };
            let key = FeedKey::new(&feed_cfg.publisher, slug);
            match reader.published(&key) {
                Ok(Some(bundle)) => {
                    if bundle.feed_bytes.len() > MAX_DECOMPRESSED_FEED_BYTES {
                        return Err(problem_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "feed-too-large",
                            "Internal Server Error",
                            "published bundle exceeds maximum feed byte ceiling",
                        ));
                    }
                    Ok(bundle.feed_bytes)
                }
                Ok(None) => Err(problem_response(
                    StatusCode::NOT_FOUND,
                    "feed-not-initialized",
                    "Feed Not Found",
                    format!("feed {slug:?} has not been published yet"),
                )),
                Err(err) => Err(problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "feed-read-failed",
                    "Internal Server Error",
                    err.to_string(),
                )),
            }
        }
    }
}

#[allow(clippy::result_large_err)]
fn load_and_bind_direct_detail(
    state: &SharedState,
    slug: &str,
    feed_cfg: &FeedConfig,
    incident_id: &str,
) -> Result<
    (
        IncidentFeed,
        crate::model::Incident,
        Vec<u8>,
        IncidentDetail,
    ),
    Response,
> {
    let feed_bytes = load_direct_feed_bytes(state, slug, feed_cfg)?;
    let roster_feed = parse_and_verify_direct_incident_feed(&feed_bytes, slug, feed_cfg)?;
    let Some(roster_inc) = roster_feed
        .incidents
        .iter()
        .find(|i| i.id == incident_id)
        .cloned()
    else {
        return Err(problem_response(
            StatusCode::NOT_FOUND,
            "incident-not-found",
            "Not Found",
            format!("incident {incident_id:?} is not present in current feed {slug:?}"),
        ));
    };

    // Tightened binding (Phase 3 Blueprint §5.5): unadvertised detail
    // (`detail_revision == None`) MUST NOT be served.
    let Some(expected_detail_rev) = roster_inc.detail_revision else {
        return Err(problem_response(
            StatusCode::NOT_FOUND,
            "detail-not-advertised",
            "Not Found",
            format!("incident {incident_id:?} does not advertise a bound detail revision"),
        ));
    };

    let detail_bytes = match feed_cfg.direct_source {
        DirectSource::File => {
            let Some(details_dir) = feed_cfg.details_dir.as_deref() else {
                return Err(problem_response(
                    StatusCode::NOT_FOUND,
                    "detail-unsupported",
                    "Not Found",
                    format!("detail endpoint is not enabled for feed {slug:?}"),
                ));
            };
            let detail_path = details_dir.join(format!("{incident_id}.json"));
            read_bounded_file(&detail_path, MAX_DECOMPRESSED_DETAIL_BYTES).map_err(
                |err| match err {
                    StorageError::Io { source, .. }
                        if source.kind() == std::io::ErrorKind::NotFound =>
                    {
                        problem_response(
                            StatusCode::NOT_FOUND,
                            "detail-not-found",
                            "Not Found",
                            format!("no detail document available for incident {incident_id:?}"),
                        )
                    }
                    other => problem_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "detail-read-failed",
                        "Internal Server Error",
                        other.to_string(),
                    ),
                },
            )?
        }
        DirectSource::Published => {
            let Some(reader) = &state.published_reader else {
                return Err(problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "misconfigured-feed",
                    "Internal Server Error",
                    "managed published bundle reader is not configured",
                ));
            };
            let key = FeedKey::new(&feed_cfg.publisher, slug);
            let bundle = reader
                .published(&key)
                .map_err(|e| {
                    problem_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "detail-read-failed",
                        "Internal Server Error",
                        e.to_string(),
                    )
                })?
                .ok_or_else(|| {
                    problem_response(
                        StatusCode::NOT_FOUND,
                        "detail-not-found",
                        "Not Found",
                        "no published bundle available",
                    )
                })?;
            let det = bundle.details.get(incident_id).ok_or_else(|| {
                problem_response(
                    StatusCode::NOT_FOUND,
                    "detail-not-found",
                    "Not Found",
                    format!("no detail document available for incident {incident_id:?}"),
                )
            })?;
            if det.raw_bytes.len() > MAX_DECOMPRESSED_DETAIL_BYTES {
                return Err(problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "detail-too-large",
                    "Internal Server Error",
                    "published detail exceeds permitted size ceiling",
                ));
            }
            det.raw_bytes.clone()
        }
    };

    let detail = verify_and_bind_detail_bytes(
        &detail_bytes,
        slug,
        feed_cfg,
        &roster_feed,
        &roster_inc,
        expected_detail_rev,
    )?;

    Ok((roster_feed, roster_inc, detail_bytes, detail))
}

#[allow(clippy::result_large_err)]
fn load_optional_bound_direct_detail(
    state: &SharedState,
    slug: &str,
    feed_cfg: &FeedConfig,
    roster_feed: &IncidentFeed,
    roster_inc: &crate::model::Incident,
    incident_id: &str,
) -> Result<Option<IncidentDetail>, Response> {
    let Some(expected_detail_rev) = roster_inc.detail_revision else {
        return Ok(None);
    };
    let raw_opt = match feed_cfg.direct_source {
        DirectSource::File => {
            let Some(details_dir) = feed_cfg.details_dir.as_deref() else {
                return Ok(None);
            };
            let detail_path = details_dir.join(format!("{incident_id}.json"));
            match read_bounded_file(&detail_path, MAX_DECOMPRESSED_DETAIL_BYTES) {
                Ok(b) => Some(b),
                Err(StorageError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    None
                }
                Err(err) => {
                    return Err(problem_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "detail-read-failed",
                        "Internal Server Error",
                        err.to_string(),
                    ));
                }
            }
        }
        DirectSource::Published => {
            let Some(reader) = &state.published_reader else {
                return Ok(None);
            };
            let key = FeedKey::new(&feed_cfg.publisher, slug);
            let bundle = reader.published(&key).map_err(|e| {
                problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "detail-read-failed",
                    "Internal Server Error",
                    e.to_string(),
                )
            })?;
            bundle.and_then(|b| b.details.get(incident_id).map(|d| d.raw_bytes.clone()))
        }
    };
    let Some(detail_bytes) = raw_opt else {
        return Ok(None);
    };
    let detail = verify_and_bind_detail_bytes(
        &detail_bytes,
        slug,
        feed_cfg,
        roster_feed,
        roster_inc,
        expected_detail_rev,
    )?;
    Ok(Some(detail))
}

#[allow(clippy::result_large_err)]
fn verify_and_bind_detail_bytes(
    detail_bytes: &[u8],
    slug: &str,
    feed_cfg: &FeedConfig,
    roster_feed: &IncidentFeed,
    roster_inc: &crate::model::Incident,
    expected_detail_rev: i64,
) -> Result<IncidentDetail, Response> {
    let raw_val: serde_json::Value = serde_json::from_slice(detail_bytes).map_err(|_| {
        problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-detail",
            "Internal Server Error",
            "detail document is not valid JSON",
        )
    })?;
    let report = check_expected(
        SixDocumentKind::IncidentDetail,
        Some(detail_bytes.len()),
        &raw_val,
    );
    if !report.passed() {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-detail",
            "Internal Server Error",
            "detail document failed SIX validation",
        ));
    }
    let detail: IncidentDetail = serde_json::from_value(raw_val).map_err(|_| {
        problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-detail",
            "Internal Server Error",
            "detail document failed typed decode",
        )
    })?;
    if let Err(err) = feed_cfg.policy.verify_detail(&detail) {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "policy-mismatch",
            "Internal Server Error",
            err.to_string(),
        ));
    }
    if detail_exceeds_roster_ceiling(roster_inc, &detail) {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "disclosure-ceiling-exceeded",
            "Internal Server Error",
            "detail document disclosure exceeds authorized roster disclosure ceiling",
        ));
    }
    if detail_contains_prohibited_withheld_content(roster_inc, &detail) {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "withheld-content-present",
            "Internal Server Error",
            "detail document contains content in a domain marked withheld",
        ));
    }
    let binding_ok = detail.publisher == roster_feed.publisher
        && detail.feed == slug
        && detail.id == roster_inc.id
        && detail.revision == roster_inc.revision
        && detail.detail_revision == expected_detail_rev;
    if !binding_ok {
        return Err(problem_response(
            StatusCode::NOT_FOUND,
            "detail-superseded",
            "Not Found",
            "detail document does not match current authorized roster revision",
        ));
    }
    Ok(detail)
}

fn select_rep_bytes(
    rep: &crate::http::exchange::StoredFeedRepresentation,
    selected: SelectedEncoding,
) -> (&[u8], &str) {
    match selected {
        SelectedEncoding::Identity => (&rep.identity_bytes[..], rep.identity_etag.as_str()),
        SelectedEncoding::Gzip => (&rep.gzip_bytes[..], rep.gzip_etag.as_str()),
    }
}

fn attach_preference_applied(resp: &mut Response, applied_wait: Option<u64>) {
    if let Some(secs) = applied_wait
        && let Ok(hv) = HeaderValue::from_str(&format!("wait={secs}"))
    {
        resp.headers_mut()
            .insert(HeaderName::from_static("preference-applied"), hv);
    }
}

fn put_success_response(status: StatusCode, etag: &str) -> Response {
    let mut headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(etag) {
        headers.insert(ETAG, hv);
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    (status, headers).into_response()
}

fn build_negotiated_response(
    req_headers: &HeaderMap,
    selected: SelectedEncoding,
    identity_bytes: &[u8],
    content_type: &'static str,
    applied_wait: Option<u64>,
) -> (StatusCode, Response) {
    let im = match parse_etag_list(req_headers, &IF_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                problem_response(
                    StatusCode::BAD_REQUEST,
                    "invalid-if-match",
                    "Bad Request",
                    msg,
                ),
            );
        }
    };
    let inm = match parse_etag_list(req_headers, &IF_NONE_MATCH) {
        Ok(cond) => cond,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                problem_response(
                    StatusCode::BAD_REQUEST,
                    "invalid-if-none-match",
                    "Bad Request",
                    msg,
                ),
            );
        }
    };

    match selected {
        SelectedEncoding::Identity => {
            let etag = identity_etag(identity_bytes);
            build_precomputed_response(
                im.as_ref(),
                inm.as_ref(),
                SelectedEncoding::Identity,
                identity_bytes,
                &etag,
                content_type,
                applied_wait,
            )
        }
        SelectedEncoding::Gzip => {
            let gz_bytes = match gzip_deterministic(identity_bytes) {
                Ok(b) => b,
                Err(err) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        problem_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "compression-failed",
                            "Internal Server Error",
                            err.to_string(),
                        ),
                    );
                }
            };
            let etag = gzip_etag(&gz_bytes);
            build_precomputed_response(
                im.as_ref(),
                inm.as_ref(),
                SelectedEncoding::Gzip,
                &gz_bytes,
                &etag,
                content_type,
                applied_wait,
            )
        }
    }
}

fn build_precomputed_response(
    im: Option<&EntityTagCondition>,
    inm: Option<&EntityTagCondition>,
    selected: SelectedEncoding,
    body_bytes: &[u8],
    strong_etag: &str,
    content_type: &'static str,
    applied_wait: Option<u64>,
) -> (StatusCode, Response) {
    if let Some(cond) = im
        && !cond.matches_strong(strong_etag)
    {
        return (
            StatusCode::PRECONDITION_FAILED,
            problem_response(
                StatusCode::PRECONDITION_FAILED,
                "precondition-failed",
                "Precondition Failed",
                "If-Match does not strongly match current representation ETag",
            ),
        );
    }

    let mut resp_headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(strong_etag) {
        resp_headers.insert(ETAG, hv);
    }
    resp_headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    if let Some(secs) = applied_wait
        && let Ok(hv) = HeaderValue::from_str(&format!("wait={secs}"))
    {
        resp_headers.insert(HeaderName::from_static("preference-applied"), hv);
    }

    if let Some(cond) = inm
        && cond.matches_weak(strong_etag)
    {
        return (
            StatusCode::NOT_MODIFIED,
            (StatusCode::NOT_MODIFIED, resp_headers).into_response(),
        );
    }

    resp_headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if selected == SelectedEncoding::Gzip {
        resp_headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    (
        StatusCode::OK,
        (StatusCode::OK, resp_headers, body_bytes.to_vec()).into_response(),
    )
}

#[allow(clippy::result_large_err)]
fn validate_direct_feed_bytes(
    raw_bytes: &[u8],
    slug: &str,
    feed_cfg: &FeedConfig,
) -> Result<(), Response> {
    match feed_cfg.kind {
        FeedKind::Incidents => {
            let _ = parse_and_verify_direct_incident_feed(raw_bytes, slug, feed_cfg)?;
            Ok(())
        }
        FeedKind::Resources => {
            let raw_val: serde_json::Value = serde_json::from_slice(raw_bytes).map_err(|_| {
                problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid-feed",
                    "Internal Server Error",
                    "resource feed is not valid JSON",
                )
            })?;
            let report = check_expected(
                SixDocumentKind::ResourceFeed,
                Some(raw_bytes.len()),
                &raw_val,
            );
            if !report.passed() {
                return Err(problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "invalid-feed",
                    "Internal Server Error",
                    "resource feed failed SIX validation",
                ));
            }
            if raw_val["publisher"].as_str() != Some(feed_cfg.publisher.as_str())
                || raw_val["agency"].as_str() != Some(feed_cfg.agency.as_str())
                || raw_val["feed"].as_str() != Some(slug)
            {
                return Err(problem_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "feed-identity-mismatch",
                    "Internal Server Error",
                    "resource feed identity does not match configuration",
                ));
            }
            Ok(())
        }
    }
}

#[allow(clippy::result_large_err)]
fn parse_and_verify_direct_incident_feed(
    raw_bytes: &[u8],
    slug: &str,
    feed_cfg: &FeedConfig,
) -> Result<IncidentFeed, Response> {
    let raw_val: serde_json::Value = serde_json::from_slice(raw_bytes).map_err(|_| {
        problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-feed",
            "Internal Server Error",
            "feed is not valid JSON",
        )
    })?;
    let report = check_expected(
        SixDocumentKind::IncidentFeed,
        Some(raw_bytes.len()),
        &raw_val,
    );
    if !report.passed() {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-feed",
            "Internal Server Error",
            "feed failed SIX validation",
        ));
    }
    let typed: IncidentFeed = serde_json::from_value(raw_val).map_err(|_| {
        problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid-feed",
            "Internal Server Error",
            "feed failed typed decode",
        )
    })?;
    if typed.publisher != feed_cfg.publisher
        || typed.agency != feed_cfg.agency
        || typed.feed != slug
    {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "feed-identity-mismatch",
            "Internal Server Error",
            "feed identity does not match configured publisher/agency/feed",
        ));
    }
    if let Err(err) = feed_cfg.policy.verify_feed(&typed) {
        return Err(problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "policy-mismatch",
            "Internal Server Error",
            err.to_string(),
        ));
    }
    Ok(typed)
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

fn is_safe_path_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains('\0')
        && !Path::new(seg).is_absolute()
}
