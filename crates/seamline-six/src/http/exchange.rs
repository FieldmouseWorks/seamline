//! Durable atomic Exchange store for `PUT /six/v1/feeds/{feed}` and
//! `GET /six/v1/feeds/{feed}` (`spec/http.md §4.2`), backed by any
//! [`ExchangeBackend`] (`FsStore`, `SqliteStore`, or external implementations).
//!
//! Guarantees:
//! - Strict RFC 9110 §13.1 preconditions (`If-None-Match: *` creation,
//!   strong `If-Match` replacement, `428` missing, `412` stale/weak, `409`
//!   non-increasing sequence / retired generation / bad reset / tombstone, `403` auth);
//! - Live `tokio::sync::watch::Sender<Arc<ExchangeSlotState>>` updated via
//!   `send_replace` immediately after durable commit for `Prefer: wait` long-poll;
//! - Bounded blocking worker pool (`spawn_blocking`) running inside a spawned
//!   task whose durable commit + cache reconciliation survive HTTP request
//!   cancellation;
//! - Metadata-only fenced tombstones after retention expiry (`GET` -> `404`,
//!   `If-None-Match: *` -> `412`, explicit administrative reactivation required);
//! - Uncertain commits (`BackendError::CommitUnknown`) latch a recovery lock
//!   refusing further writes (`503`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use seamline_check::six::{SixDocumentKind, check_expected};
use serde_json::Value;
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use tokio::sync::{Mutex, Semaphore, watch};
use uuid::Uuid;

use crate::audit::{
    AuditError, AuditEvent, AuditFamily, AuditManager, AuditOperation, AuditOutcome, CommitAudit,
};
use crate::config::{FeedConfig, SixConfig};
use crate::http::codec::{EntityTagCondition, gzip_deterministic, gzip_etag, identity_etag};
use crate::model::FeedKind;
use crate::receiver::FeedKey;
use crate::retention::{PurgeReport, PurgeRole, RetentionPolicy, SweepReport};
use crate::storage::{
    BackendError, CommitVersion, ExchangeBackend, ExchangeHead, ExchangeHeadState, FsStore,
    ProcessLock, StorageError,
};

/// Live authorization callback invoked inside Exchange write critical sections
/// (including CAS retries and commit gate) to prevent revoked writers from
/// committing queued PUTs.
pub type WriteAuthCheck = Arc<dyn Fn(bool) -> Result<u64, ExchangeError> + Send + Sync>;

/// Current on-disk exchange record format version (legacy constant).
pub const EXCHANGE_RECORD_VERSION: u32 = 1;
/// Maximum persisted exchange record file size (24 MiB).
pub const MAX_EXCHANGE_RECORD_BYTES: usize = 24 * 1024 * 1024;
/// Bounded concurrent blocking backend workers for Exchange I/O.
const MAX_BLOCKING_WORKERS: usize = 16;
const MAX_CAS_RETRIES: usize = 4;

#[derive(Debug, Error)]
pub enum ExchangeError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Backend(#[from] BackendError),
    #[error(
        "exchange store degraded after uncertain commit or directory fsync failure; operator recovery required"
    )]
    DegradedNeedsRecovery,
    #[error("required audit persistence unavailable or saturated")]
    AuditUnavailable,
    #[error("feed {0:?} not configured on this exchange")]
    UnknownFeed(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("precondition required: {0}")]
    PreconditionRequired(String),
    #[error("bad precondition: {0}")]
    BadRequest(String),
    #[error("precondition failed: {0}")]
    PreconditionFailed(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("unprocessable SIX document: {0}")]
    Unprocessable(String),
}

/// In-memory precomputed identity + deterministic gzip representations for GET.
#[derive(Debug, Clone)]
pub struct StoredFeedRepresentation {
    pub publisher: String,
    pub agency: String,
    pub feed: String,
    pub kind: FeedKind,
    pub generation: String,
    pub sequence: u64,
    pub retired_generations: BTreeSet<String>,
    pub identity_bytes: Vec<u8>,
    pub identity_etag: String,
    pub gzip_bytes: Vec<u8>,
    pub gzip_etag: String,
}

impl StoredFeedRepresentation {
    fn from_head(head: &ExchangeHead) -> Result<Option<Self>, ExchangeError> {
        let ExchangeHeadState::Live {
            raw_body,
            identity_etag: persisted_etag,
        } = &head.body
        else {
            return Ok(None);
        };
        let identity_bytes = raw_body.as_bytes().to_vec();
        let expected_etag = identity_etag(&identity_bytes);
        if expected_etag != *persisted_etag {
            return Err(ExchangeError::Backend(BackendError::Corrupt));
        }
        let gzip_bytes = gzip_deterministic(&identity_bytes)
            .map_err(|_| ExchangeError::Backend(BackendError::Corrupt))?;
        let gzip_tag = gzip_etag(&gzip_bytes);
        Ok(Some(Self {
            publisher: head.publisher.clone(),
            agency: head.agency.clone(),
            feed: head.feed.clone(),
            kind: head.kind,
            generation: head.generation.clone(),
            sequence: head.sequence,
            retired_generations: head.retired_generations.clone(),
            identity_bytes,
            identity_etag: persisted_etag.clone(),
            gzip_bytes,
            gzip_etag: gzip_tag,
        }))
    }
}

/// Atomic snapshot published on each feed's `watch::Sender`.
#[derive(Debug, Clone)]
pub struct ExchangeSlotState {
    pub version: CommitVersion,
    pub head: Option<ExchangeHead>,
    pub representation: Option<StoredFeedRepresentation>,
}

/// Outcome of a successful conditional `PUT /six/v1/feeds/{feed}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutOutcome {
    Created { etag: String },
    Replaced { etag: String },
}

struct FeedSlot {
    feed_key: FeedKey,
    agency: String,
    kind: FeedKind,
    lock: Arc<Mutex<()>>,
    head_tx: watch::Sender<Arc<ExchangeSlotState>>,
}

/// Durable, serialized multi-feed hosted Exchange store backed by any
/// [`ExchangeBackend`].
pub struct ExchangeStore {
    backend: Arc<dyn ExchangeBackend>,
    audit: Option<Arc<AuditManager>>,
    degraded: Arc<AtomicBool>,
    degraded_tx: watch::Sender<bool>,
    blocking_permits: Arc<Semaphore>,
    feeds: BTreeMap<String, FeedSlot>,
    _owner_lock: Option<ProcessLock>,
}

impl ExchangeStore {
    /// Opens the exchange store under `state_dir` using the crash-safe
    /// [`FsStore`] reference backend. Corrupt records fail startup visibly.
    pub fn open(state_dir: &Path, config: &SixConfig) -> Result<Self, StorageError> {
        let fs = Arc::new(FsStore::open(state_dir)?);
        Self::with_backend(fs, config, None).map_err(|err| match err {
            ExchangeError::Storage(s) => s,
            ExchangeError::Backend(BackendError::UnsupportedVersion) => {
                StorageError::UnsupportedVersion {
                    path: state_dir.to_path_buf(),
                    found: 0,
                    expected: EXCHANGE_RECORD_VERSION,
                }
            }
            other => StorageError::Io {
                path: state_dir.to_path_buf(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string()),
            },
        })
    }

    /// Opens the exchange store against any injected [`ExchangeBackend`]
    /// (`FsStore`, `SqliteStore`, etc.) and optional [`AuditManager`].
    pub fn with_backend(
        backend: Arc<dyn ExchangeBackend>,
        config: &SixConfig,
        audit: Option<Arc<AuditManager>>,
    ) -> Result<Self, ExchangeError> {
        let mut feeds = BTreeMap::new();

        for (slug, feed_cfg) in &config.feeds {
            let feed_key = FeedKey::new(&feed_cfg.publisher, slug);
            let loaded = backend.load_head(&feed_key)?;
            let representation = match &loaded.state {
                Some(head) => {
                    if head.feed != *slug
                        || head.publisher != feed_cfg.publisher
                        || head.agency != feed_cfg.agency
                        || head.kind != feed_cfg.kind
                    {
                        return Err(ExchangeError::Backend(BackendError::Corrupt));
                    }
                    StoredFeedRepresentation::from_head(head)?
                }
                None => None,
            };
            let initial = Arc::new(ExchangeSlotState {
                version: loaded.version,
                head: loaded.state,
                representation,
            });
            let (head_tx, _) = watch::channel(initial);
            feeds.insert(
                slug.clone(),
                FeedSlot {
                    feed_key,
                    agency: feed_cfg.agency.clone(),
                    kind: feed_cfg.kind,
                    lock: Arc::new(Mutex::new(())),
                    head_tx,
                },
            );
        }

        let (degraded_tx, _) = watch::channel(false);
        Ok(Self {
            backend,
            audit,
            degraded: Arc::new(AtomicBool::new(false)),
            degraded_tx,
            blocking_permits: Arc::new(Semaphore::new(MAX_BLOCKING_WORKERS)),
            feeds,
            _owner_lock: None,
        })
    }

    /// Attaches an exclusive live-ownership [`ProcessLock`] held for the
    /// lifetime of this [`ExchangeStore`] so offline administrative purge/sweep
    /// operations cannot diverge from a running server's process-local cache.
    pub fn with_exclusive_lock(mut self, lock: ProcessLock) -> Self {
        self._owner_lock = Some(lock);
        self
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::Acquire)
    }

    /// Subscribes to store-wide degradation transitions so suspended `Prefer:
    /// wait` readers wake immediately and return `503` on `CommitUnknown`.
    pub fn subscribe_degraded(&self) -> watch::Receiver<bool> {
        self.degraded_tx.subscribe()
    }

    /// Returns the immutable `(publisher, agency, kind)` structural identity of
    /// an Exchange feed slot, independent of any live grant-map reload removals.
    pub fn slot_identity(&self, slug: &str) -> Option<(&str, &str, FeedKind)> {
        self.feeds
            .get(slug)
            .map(|s| (s.feed_key.publisher.as_str(), s.agency.as_str(), s.kind))
    }

    /// Returns the [`AuditManager`] attached to this Exchange store, if any.
    pub fn audit_manager(&self) -> Option<&Arc<AuditManager>> {
        self.audit.as_ref()
    }

    /// Returns the currently committed live feed representation for `slug`, or
    /// `None` if uninitialized, tombstoned, or degraded pending recovery.
    pub fn get(&self, slug: &str) -> Option<StoredFeedRepresentation> {
        if self.is_degraded() {
            return None;
        }
        let slot = self.feeds.get(slug)?;
        slot.head_tx.borrow().representation.clone()
    }

    /// Returns the current [`ExchangeHead`] (including tombstones) for `slug`.
    pub fn head(&self, slug: &str) -> Option<ExchangeHead> {
        let slot = self.feeds.get(slug)?;
        slot.head_tx.borrow().head.clone()
    }

    /// Subscribes to atomic head updates for `slug` (used by `Prefer: wait`
    /// long-poll handlers; always subscribe BEFORE inspecting the current head).
    pub fn subscribe(&self, slug: &str) -> Option<watch::Receiver<Arc<ExchangeSlotState>>> {
        self.feeds.get(slug).map(|s| s.head_tx.subscribe())
    }

    async fn reload_slot(&self, slot: &FeedSlot) -> Result<Arc<ExchangeSlotState>, ExchangeError> {
        let backend = self.backend.clone();
        let feed_key = slot.feed_key.clone();
        let permit = self
            .blocking_permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ExchangeError::Backend(BackendError::Unavailable))?;
        let loaded = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            backend.load_head(&feed_key)
        })
        .await
        .map_err(|_| ExchangeError::Backend(BackendError::Unavailable))??;

        let representation = match &loaded.state {
            Some(head) => StoredFeedRepresentation::from_head(head)?,
            None => None,
        };
        let state = Arc::new(ExchangeSlotState {
            version: loaded.version,
            head: loaded.state,
            representation,
        });
        slot.head_tx.send_if_modified(|cur| {
            if state.version > cur.version {
                *cur = state.clone();
                true
            } else {
                false
            }
        });
        Ok(slot.head_tx.borrow().clone())
    }

    /// Executes a serialized, durable conditional `PUT /six/v1/feeds/{slug}`.
    pub async fn put_feed(
        &self,
        slug: &str,
        feed_cfg: &FeedConfig,
        peer_fingerprint: &str,
        raw_bytes: Vec<u8>,
        if_none_match: Option<EntityTagCondition>,
        if_match: Option<EntityTagCondition>,
    ) -> Result<PutOutcome, ExchangeError> {
        self.put_feed_at(
            slug,
            feed_cfg,
            peer_fingerprint,
            raw_bytes,
            if_none_match,
            if_match,
            OffsetDateTime::now_utc(),
        )
        .await
    }

    /// Executes a serialized, durable conditional `PUT /six/v1/feeds/{slug}`
    /// at an explicit timestamp `now` (for deterministic retention/expiry tests).
    #[allow(clippy::too_many_arguments)]
    pub async fn put_feed_at(
        &self,
        slug: &str,
        feed_cfg: &FeedConfig,
        peer_fingerprint: &str,
        raw_bytes: Vec<u8>,
        if_none_match: Option<EntityTagCondition>,
        if_match: Option<EntityTagCondition>,
        now: OffsetDateTime,
    ) -> Result<PutOutcome, ExchangeError> {
        self.put_feed_authorized(
            slug,
            feed_cfg,
            peer_fingerprint,
            raw_bytes,
            if_none_match,
            if_match,
            now,
            None,
            None,
        )
        .await
    }

    /// Executes a serialized, durable conditional `PUT /six/v1/feeds/{slug}`
    /// with live epoch revalidation synchronized against `auth_gate` right
    /// before committing to durable storage so a write queued during validation,
    /// lock contention, or CAS retries can NEVER commit after grant revocation.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_feed_authorized(
        &self,
        slug: &str,
        feed_cfg: &FeedConfig,
        peer_fingerprint: &str,
        raw_bytes: Vec<u8>,
        if_none_match: Option<EntityTagCondition>,
        if_match: Option<EntityTagCondition>,
        now: OffsetDateTime,
        auth_check: Option<WriteAuthCheck>,
        auth_gate: Option<Arc<std::sync::RwLock<()>>>,
    ) -> Result<PutOutcome, ExchangeError> {
        if self.is_degraded() {
            return Err(ExchangeError::DegradedNeedsRecovery);
        }

        // 1. Authorization: peer leaf SHA-256 fingerprint MUST have write grant.
        if let Some(check) = &auth_check {
            check(false)?;
        } else if !feed_cfg
            .write_sha256
            .iter()
            .any(|fp| fp == peer_fingerprint)
        {
            return Err(ExchangeError::Forbidden(format!(
                "peer certificate is not authorized to write feed {slug:?}"
            )));
        }

        // 2. Validate precondition header combination before touching state.
        #[derive(Clone)]
        enum Mode {
            Create,
            Replace(EntityTagCondition),
        }
        let mode = match (if_none_match, if_match) {
            (None, None) => {
                return Err(ExchangeError::PreconditionRequired(
                    "PUT requires If-None-Match: * (initial creation) or If-Match: \"<etag>\" (replacement)".into(),
                ));
            }
            (Some(_), Some(_)) => {
                return Err(ExchangeError::BadRequest(
                    "cannot specify both If-None-Match and If-Match on PUT".into(),
                ));
            }
            (Some(EntityTagCondition::Any), None) => Mode::Create,
            (Some(EntityTagCondition::Tags(_)), None) => {
                return Err(ExchangeError::BadRequest(
                    "If-None-Match on PUT only permits '*' for initial feed creation".into(),
                ));
            }
            (None, Some(EntityTagCondition::Any)) => {
                return Err(ExchangeError::BadRequest(
                    "If-Match: * wildcard replacement is disallowed; supply exact strong identity ETag".into(),
                ));
            }
            (None, Some(cond @ EntityTagCondition::Tags(_))) => Mode::Replace(cond),
        };

        // 3. Validate exact UTF-8 + independent Draft 2020-12 schema + registry rules.
        let raw_body = String::from_utf8(raw_bytes)
            .map_err(|e| ExchangeError::Unprocessable(format!("body is not valid UTF-8: {e}")))?;
        let val: Value = serde_json::from_str(&raw_body)
            .map_err(|e| ExchangeError::Unprocessable(format!("invalid JSON: {e}")))?;
        let expected_kind = match feed_cfg.kind {
            FeedKind::Incidents => SixDocumentKind::IncidentFeed,
            FeedKind::Resources => SixDocumentKind::ResourceFeed,
        };
        let report = check_expected(expected_kind, Some(raw_body.len()), &val);
        if !report.passed() {
            let mut parts = Vec::new();
            parts.extend(report.schema_errors);
            parts.extend(report.registry_errors);
            return Err(ExchangeError::Unprocessable(parts.join("; ")));
        }

        // 4. Verify envelope bindings match configured feed identity strictly.
        let doc_pub = val["publisher"].as_str().unwrap_or("");
        let doc_agency = val["agency"].as_str().unwrap_or("");
        let doc_feed = val["feed"].as_str().unwrap_or("");
        let doc_gen = val["generation"].as_str().unwrap_or("").to_owned();
        let doc_seq = val["sequence"]
            .as_u64()
            .ok_or_else(|| ExchangeError::Unprocessable("missing integer sequence".into()))?;
        if doc_pub != feed_cfg.publisher || doc_agency != feed_cfg.agency || doc_feed != slug {
            return Err(ExchangeError::Forbidden(format!(
                "document identity ({doc_pub}/{doc_agency}/{doc_feed}) does not match authorized feed ({}/{}/{slug})",
                feed_cfg.publisher, feed_cfg.agency
            )));
        }

        // 5. Precompute exact identity + gzip representations once.
        let id_bytes = raw_body.as_bytes().to_vec();
        let id_etag = identity_etag(&id_bytes);
        let gz_bytes = gzip_deterministic(&id_bytes)
            .map_err(|_| ExchangeError::Backend(BackendError::Unavailable))?;
        let gz_etag = gzip_etag(&gz_bytes);

        // 6. Acquire per-feed owned transaction lock per CAS attempt and transfer
        //    it into the cancellation-safe commit task so request cancellation
        //    cannot let a concurrent writer race or regress the watch head.
        let slot = self
            .feeds
            .get(slug)
            .ok_or_else(|| ExchangeError::UnknownFeed(slug.to_owned()))?;

        for _ in 0..MAX_CAS_RETRIES {
            let slot_guard = slot.lock.clone().lock_owned().await;
            if self.is_degraded() {
                return Err(ExchangeError::DegradedNeedsRecovery);
            }

            let cur_slot = slot.head_tx.borrow().clone();
            let expected_version = cur_slot.version;
            let current_head = cur_slot.head.as_ref();
            let mut retired = current_head
                .map(|c| c.retired_generations.clone())
                .unwrap_or_default();

            let (is_create, is_reset) = match &mode {
                Mode::Create => {
                    if let Some(cur) = current_head {
                        if cur.is_tombstone() {
                            return Err(ExchangeError::PreconditionFailed(format!(
                                "feed {slug:?} is tombstoned after retention expiry; explicit administrative reactivation is required"
                            )));
                        }
                        return Err(ExchangeError::PreconditionFailed(format!(
                            "feed {slug:?} already exists; use If-Match with the current strong identity ETag"
                        )));
                    }
                    (true, false)
                }
                Mode::Replace(cond) => {
                    let Some(cur) = current_head else {
                        return Err(ExchangeError::PreconditionFailed(format!(
                            "feed {slug:?} does not exist yet; create with If-None-Match: *"
                        )));
                    };
                    let ExchangeHeadState::Live {
                        identity_etag: cur_etag,
                        ..
                    } = &cur.body
                    else {
                        return Err(ExchangeError::Conflict(format!(
                            "feed {slug:?} is tombstoned after retention expiry; explicit administrative reactivation is required"
                        )));
                    };
                    if !cond.matches_strong(cur_etag) {
                        return Err(ExchangeError::PreconditionFailed(
                            "If-Match does not strongly match current identity ETag".into(),
                        ));
                    }
                    if doc_gen == cur.generation {
                        if doc_seq <= cur.sequence {
                            return Err(ExchangeError::Conflict(format!(
                                "sequence {doc_seq} must strictly exceed current sequence {} for generation {:?}",
                                cur.sequence, cur.generation
                            )));
                        }
                        (false, false)
                    } else {
                        if let Some(check) = &auth_check {
                            check(true)?;
                        } else if !feed_cfg
                            .reset_sha256
                            .iter()
                            .any(|fp| fp == peer_fingerprint)
                        {
                            return Err(ExchangeError::Forbidden(format!(
                                "peer certificate lacks reset_sha256 grant to start new generation on feed {slug:?}"
                            )));
                        }
                        if retired.contains(&doc_gen) {
                            return Err(ExchangeError::Conflict(format!(
                                "generation {doc_gen:?} was permanently retired and cannot be reused"
                            )));
                        }
                        if doc_seq != 0 {
                            return Err(ExchangeError::Conflict(format!(
                                "generation reset requires sequence 0 (received {doc_seq})"
                            )));
                        }
                        if Uuid::parse_str(&doc_gen).is_err() {
                            return Err(ExchangeError::Conflict(format!(
                                "generation reset requires a fresh UUID generation identifier (received {doc_gen:?})"
                            )));
                        }
                        retired.insert(cur.generation.clone());
                        (false, true)
                    }
                }
            };

            let next_head = ExchangeHead {
                publisher: feed_cfg.publisher.clone(),
                agency: feed_cfg.agency.clone(),
                feed: slug.to_owned(),
                kind: feed_cfg.kind,
                generation: doc_gen.clone(),
                sequence: doc_seq,
                retired_generations: retired.clone(),
                updated_at: now,
                body: ExchangeHeadState::Live {
                    raw_body: raw_body.clone(),
                    identity_etag: id_etag.clone(),
                },
            };

            let stored_rep = StoredFeedRepresentation {
                publisher: feed_cfg.publisher.clone(),
                agency: feed_cfg.agency.clone(),
                feed: slug.to_owned(),
                kind: feed_cfg.kind,
                generation: doc_gen.clone(),
                sequence: doc_seq,
                retired_generations: retired,
                identity_bytes: id_bytes.clone(),
                identity_etag: id_etag.clone(),
                gzip_bytes: gz_bytes.clone(),
                gzip_etag: gz_etag.clone(),
            };

            let auth_epoch_opt = if let Some(check) = &auth_check {
                Some(check(is_reset)?)
            } else {
                None
            };

            let audit_op = if is_create {
                AuditOperation::FeedCreate
            } else if is_reset {
                AuditOperation::GenerationReset
            } else {
                AuditOperation::FeedReplace
            };
            let mut audit_ev = AuditEvent::new(
                now,
                AuditFamily::Publication,
                audit_op,
                AuditOutcome::Succeeded,
            )
            .with_principal(peer_fingerprint)
            .with_feed_scope(&feed_cfg.publisher, slug)
            .with_generation_sequence(&doc_gen, doc_seq)
            .with_status(if is_create { 201 } else { 200 });
            if let Some(ep) = auth_epoch_opt {
                audit_ev = audit_ev.with_auth_epoch(ep);
            }

            match self
                .commit_head_cancellation_safe(
                    slot,
                    slot_guard,
                    expected_version,
                    next_head,
                    Some(stored_rep),
                    vec![audit_ev],
                    false,
                    auth_check.clone().map(|c| (c, is_reset)),
                    auth_gate.clone(),
                )
                .await
            {
                Ok(_) => {
                    return if is_create {
                        Ok(PutOutcome::Created { etag: id_etag })
                    } else {
                        Ok(PutOutcome::Replaced { etag: id_etag })
                    };
                }
                Err(ExchangeError::Backend(BackendError::Conflict { .. })) => {
                    // Re-acquire slot lock to reload authoritative state before retrying.
                    let _reload_guard = slot.lock.clone().lock_owned().await;
                    let _ = self.reload_slot(slot).await?;
                    continue;
                }
                Err(err) => return Err(err),
            }
        }

        Err(ExchangeError::PreconditionFailed(
            "concurrent update conflicted; retry with current strong identity ETag".into(),
        ))
    }

    /// Runs a deterministic retention sweep over all configured Exchange feeds.
    pub async fn sweep(
        &self,
        now: OffsetDateTime,
        policy: &RetentionPolicy,
        dry_run: bool,
    ) -> Result<SweepReport, ExchangeError> {
        self.sweep_feeds(None, now, policy, dry_run).await
    }

    /// Runs a deterministic retention sweep restricted to `only_slugs` when
    /// `Some`, or over all configured Exchange feeds when `None`.
    pub async fn sweep_feeds(
        &self,
        only_slugs: Option<&[String]>,
        now: OffsetDateTime,
        policy: &RetentionPolicy,
        dry_run: bool,
    ) -> Result<SweepReport, ExchangeError> {
        let mut report = SweepReport::empty(now, dry_run);
        let Some(ttl_secs) = policy.exchange_payload_seconds else {
            return Ok(report);
        };
        let ttl = Duration::seconds(ttl_secs);

        for (slug, slot) in &self.feeds {
            if let Some(filter) = only_slugs
                && !filter.iter().any(|s| s == slug)
            {
                continue;
            }
            let mut counted = false;
            for _ in 0..MAX_CAS_RETRIES {
                let slot_guard = slot.lock.clone().lock_owned().await;
                let cur = slot.head_tx.borrow().clone();
                let Some(head) = cur.head.as_ref() else {
                    break;
                };
                let ExchangeHeadState::Live { identity_etag, .. } = &head.body else {
                    break;
                };
                if (now - head.updated_at) < ttl {
                    break;
                }
                if !counted {
                    report.exchange_feeds_tombstoned += 1;
                    counted = true;
                }
                if dry_run {
                    break;
                }
                let mut next_head = head.clone();
                next_head.updated_at = now;
                next_head.body = ExchangeHeadState::Tombstone {
                    expired_at: now,
                    last_identity_etag: identity_etag.clone(),
                };
                let ev = AuditEvent::new(
                    now,
                    AuditFamily::Retention,
                    AuditOperation::FeedTombstoned,
                    AuditOutcome::ProtectiveApplied,
                )
                .with_feed_scope(&slot.feed_key.publisher, slug)
                .with_generation_sequence(&head.generation, head.sequence)
                .mark_protective();

                match self
                    .commit_head_cancellation_safe(
                        slot,
                        slot_guard,
                        cur.version,
                        next_head,
                        None,
                        vec![ev],
                        true,
                        None,
                        None,
                    )
                    .await
                {
                    Ok(_) => break,
                    Err(ExchangeError::Backend(BackendError::Conflict { .. })) => {
                        let _reload_guard = slot.lock.clone().lock_owned().await;
                        let _ = self.reload_slot(slot).await?;
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        Ok(report)
    }

    /// Administratively tombstones a single live Exchange feed while preserving
    /// its generation, sequence, and retired-generation fences.
    pub async fn tombstone_feed(
        &self,
        slug: &str,
        now: OffsetDateTime,
        apply: bool,
    ) -> Result<PurgeReport, ExchangeError> {
        let slot = self
            .feeds
            .get(slug)
            .ok_or_else(|| ExchangeError::UnknownFeed(slug.to_owned()))?;
        let slot_guard = slot.lock.clone().lock_owned().await;
        let cur = slot.head_tx.borrow().clone();
        let is_live = cur.head.as_ref().is_some_and(|h| !h.is_tombstone());

        if !apply || !is_live {
            return Ok(PurgeReport {
                executed_at: now,
                applied: apply && is_live,
                role: PurgeRole::Exchange,
                publisher: slot.feed_key.publisher.clone(),
                feed: slug.to_owned(),
                incidents_affected: 0,
                snapshots_cleared: 0,
                feeds_tombstoned: usize::from(is_live),
                staged_generation: None,
            });
        }

        let head = cur.head.as_ref().expect("live head checked above");
        let last_etag = match &head.body {
            ExchangeHeadState::Live { identity_etag, .. } => identity_etag.clone(),
            ExchangeHeadState::Tombstone {
                last_identity_etag, ..
            } => last_identity_etag.clone(),
        };
        let mut next_head = head.clone();
        next_head.updated_at = now;
        next_head.body = ExchangeHeadState::Tombstone {
            expired_at: now,
            last_identity_etag: last_etag,
        };
        let ev = AuditEvent::new(
            now,
            AuditFamily::Retention,
            AuditOperation::ScopedPurge,
            AuditOutcome::ProtectiveApplied,
        )
        .with_feed_scope(&slot.feed_key.publisher, slug)
        .with_generation_sequence(&head.generation, head.sequence)
        .mark_protective();
        self.commit_head_cancellation_safe(
            slot,
            slot_guard,
            cur.version,
            next_head,
            None,
            vec![ev],
            true,
            None,
            None,
        )
        .await?;

        Ok(PurgeReport {
            executed_at: now,
            applied: true,
            role: PurgeRole::Exchange,
            publisher: slot.feed_key.publisher.clone(),
            feed: slug.to_owned(),
            incidents_affected: 0,
            snapshots_cleared: 0,
            feeds_tombstoned: 1,
            staged_generation: None,
        })
    }

    /// Explicit administrative reactivation of a tombstoned feed using a fresh,
    /// non-retired UUID generation at `sequence = 0`, permanently retiring the
    /// tombstoned generation while preserving all earlier retired generations.
    pub async fn reactivate_feed(
        &self,
        slug: &str,
        raw_bytes: Vec<u8>,
        now: OffsetDateTime,
    ) -> Result<PutOutcome, ExchangeError> {
        if self.is_degraded() {
            return Err(ExchangeError::DegradedNeedsRecovery);
        }
        let slot = self
            .feeds
            .get(slug)
            .ok_or_else(|| ExchangeError::UnknownFeed(slug.to_owned()))?;
        let raw_body = String::from_utf8(raw_bytes)
            .map_err(|e| ExchangeError::Unprocessable(format!("body is not valid UTF-8: {e}")))?;
        let val: Value = serde_json::from_str(&raw_body)
            .map_err(|e| ExchangeError::Unprocessable(format!("invalid JSON: {e}")))?;
        let expected_kind = match slot.kind {
            FeedKind::Incidents => SixDocumentKind::IncidentFeed,
            FeedKind::Resources => SixDocumentKind::ResourceFeed,
        };
        let report = check_expected(expected_kind, Some(raw_body.len()), &val);
        if !report.passed() {
            return Err(ExchangeError::Unprocessable(report.render()));
        }
        let doc_pub = val["publisher"].as_str().unwrap_or("");
        let doc_agency = val["agency"].as_str().unwrap_or("");
        let doc_feed = val["feed"].as_str().unwrap_or("");
        let doc_gen = val["generation"].as_str().unwrap_or("").to_owned();
        let doc_seq = val["sequence"]
            .as_u64()
            .ok_or_else(|| ExchangeError::Unprocessable("missing integer sequence".into()))?;
        if doc_pub != slot.feed_key.publisher || doc_agency != slot.agency || doc_feed != slug {
            return Err(ExchangeError::Forbidden(
                "reactivation document identity does not match configured feed".into(),
            ));
        }
        if doc_seq != 0 || Uuid::parse_str(&doc_gen).is_err() {
            return Err(ExchangeError::Conflict(
                "administrative reactivation requires a fresh UUID generation at sequence 0".into(),
            ));
        }

        let slot_guard = slot.lock.clone().lock_owned().await;
        let cur = slot.head_tx.borrow().clone();
        let Some(prev) = cur.head.as_ref() else {
            return Err(ExchangeError::PreconditionFailed(
                "feed is not tombstoned; use standard PUT If-None-Match: * creation".into(),
            ));
        };
        if !prev.is_tombstone() {
            return Err(ExchangeError::Conflict(
                "feed is currently live; administrative reactivation applies only to tombstoned feeds"
                    .into(),
            ));
        }
        let mut retired = prev.retired_generations.clone();
        retired.insert(prev.generation.clone());
        if retired.contains(&doc_gen) {
            return Err(ExchangeError::Conflict(format!(
                "generation {doc_gen:?} was permanently retired and cannot be reused"
            )));
        }

        let id_bytes = raw_body.as_bytes().to_vec();
        let id_etag = identity_etag(&id_bytes);
        let gz_bytes = gzip_deterministic(&id_bytes)
            .map_err(|_| ExchangeError::Backend(BackendError::Unavailable))?;
        let gz_etag = gzip_etag(&gz_bytes);

        let next_head = ExchangeHead {
            publisher: slot.feed_key.publisher.clone(),
            agency: slot.agency.clone(),
            feed: slug.to_owned(),
            kind: slot.kind,
            generation: doc_gen.clone(),
            sequence: 0,
            retired_generations: retired.clone(),
            updated_at: now,
            body: ExchangeHeadState::Live {
                raw_body,
                identity_etag: id_etag.clone(),
            },
        };
        let rep = StoredFeedRepresentation {
            publisher: slot.feed_key.publisher.clone(),
            agency: slot.agency.clone(),
            feed: slug.to_owned(),
            kind: slot.kind,
            generation: doc_gen.clone(),
            sequence: 0,
            retired_generations: retired,
            identity_bytes: id_bytes,
            identity_etag: id_etag.clone(),
            gzip_bytes: gz_bytes,
            gzip_etag: gz_etag,
        };
        let ev = AuditEvent::new(
            now,
            AuditFamily::Retention,
            AuditOperation::FeedReactivated,
            AuditOutcome::Succeeded,
        )
        .with_feed_scope(&slot.feed_key.publisher, slug)
        .with_generation_sequence(&doc_gen, 0);

        self.commit_head_cancellation_safe(
            slot,
            slot_guard,
            cur.version,
            next_head,
            Some(rep),
            vec![ev],
            false,
            None,
            None,
        )
        .await?;

        Ok(PutOutcome::Replaced { etag: id_etag })
    }

    /// Runs the durable backend CAS commit + monotonic watch update inside a
    /// spawned task owning `slot_guard` and backed by a bounded `spawn_blocking`
    /// permit so once a durable commit starts:
    /// - its lock ownership, durable completion, audit finalization, and cache
    ///   reconciliation survive HTTP request cancellation;
    /// - no concurrent writer can interleave or regress the in-memory watch head;
    /// - best-effort audit delivery runs inside the blocking worker pool rather
    ///   than on Tokio async workers; and
    /// - failed protective persistence (e.g. retention expiry or tombstone)
    ///   immediately suppresses the in-memory representation and enters degraded
    ///   mode while still holding `slot_guard`.
    #[allow(clippy::too_many_arguments)]
    async fn commit_head_cancellation_safe(
        &self,
        slot: &FeedSlot,
        slot_guard: tokio::sync::OwnedMutexGuard<()>,
        expected: CommitVersion,
        next_head: ExchangeHead,
        next_rep: Option<StoredFeedRepresentation>,
        audit_events: Vec<AuditEvent>,
        protective: bool,
        auth_check: Option<(WriteAuthCheck, bool)>,
        auth_gate: Option<Arc<std::sync::RwLock<()>>>,
    ) -> Result<CommitVersion, ExchangeError> {
        let backend = self.backend.clone();
        let feed_key = slot.feed_key.clone();
        let head_tx = slot.head_tx.clone();
        let audit = self.audit.clone();
        let degraded = self.degraded.clone();
        let degraded_tx = self.degraded_tx.clone();
        let permits = self.blocking_permits.clone();

        let join = tokio::spawn(async move {
            let _slot_guard = slot_guard;
            let permit = permits
                .acquire_owned()
                .await
                .map_err(|_| ExchangeError::Backend(BackendError::Unavailable))?;
            let head_for_io = next_head.clone();
            let audit_for_io = audit.clone();
            let events_for_io = audit_events.clone();

            let res = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                // Synchronize with `ServerReloadHandle` ONLY across the auth
                // check + CAS commit, then DROP `_gate_guard` BEFORE audit
                // finalization so a stalled best-effort sink can NEVER block
                // emergency revocation from acquiring the write lock!
                let (receipt, used_outbox) = {
                    let _gate_guard = match &auth_gate {
                        Some(g) => Some(
                            g.read()
                                .map_err(|_| ExchangeError::Backend(BackendError::Unavailable))?,
                        ),
                        None => None,
                    };
                    if let Some((check, needs_reset)) = &auth_check {
                        check(*needs_reset)?;
                    }
                    let commit_audit = match &audit_for_io {
                        Some(am) => am.commit_audit(&events_for_io, protective),
                        None => CommitAudit::BestEffort,
                    };
                    let used_outbox = !matches!(commit_audit, CommitAudit::BestEffort);
                    let receipt = backend
                        .compare_and_swap(&feed_key, expected, &head_for_io, commit_audit)
                        .map_err(|e| match e {
                            BackendError::CommitUnknown => ExchangeError::DegradedNeedsRecovery,
                            BackendError::Audit(AuditError::Full) => {
                                ExchangeError::AuditUnavailable
                            }
                            BackendError::Audit(_) => ExchangeError::AuditUnavailable,
                            other => ExchangeError::Backend(other),
                        })?;
                    (receipt, used_outbox)
                };
                // Finalize audit delivery/counters INSIDE the bounded blocking
                // worker (after releasing `_gate_guard`) so best-effort sink
                // writes/drains never run on Tokio async threads or block reload.
                if let Some(am) = &audit_for_io {
                    am.finish_committed_mutation(
                        &events_for_io,
                        used_outbox,
                        protective,
                        receipt.dropped_audit_events,
                    );
                }
                Ok::<CommitVersion, ExchangeError>(receipt.version)
            })
            .await
            .map_err(|_| ExchangeError::Backend(BackendError::Unavailable))?;

            match res {
                Ok(new_ver) => {
                    head_tx.send_if_modified(|cur| {
                        if new_ver > cur.version {
                            *cur = Arc::new(ExchangeSlotState {
                                version: new_ver,
                                head: Some(next_head),
                                representation: next_rep,
                            });
                            true
                        } else {
                            false
                        }
                    });
                    Ok(new_ver)
                }
                Err(ExchangeError::DegradedNeedsRecovery) => {
                    degraded.store(true, Ordering::Release);
                    // Invalidate cached slot representation and wake all
                    // suspended long-poll waiters immediately so no stale
                    // response is served while degraded!
                    head_tx.send_replace(Arc::new(ExchangeSlotState {
                        version: expected,
                        head: None,
                        representation: None,
                    }));
                    let _ = degraded_tx.send(true);
                    Err(ExchangeError::DegradedNeedsRecovery)
                }
                Err(ExchangeError::AuditUnavailable) => {
                    if protective {
                        // Failed protective expiry/tombstone (including audit
                        // persistence error) MUST suppress expired payloads and
                        // wake waiters with 503 degraded status.
                        degraded.store(true, Ordering::Release);
                        head_tx.send_replace(Arc::new(ExchangeSlotState {
                            version: expected,
                            head: None,
                            representation: None,
                        }));
                        let _ = degraded_tx.send(true);
                        if let Some(am) = &audit {
                            am.note_protective_audit_gap();
                        }
                    } else if let Some(am) = &audit {
                        am.note_outbox_full();
                    }
                    Err(ExchangeError::AuditUnavailable)
                }
                Err(other) => {
                    if protective
                        && !matches!(other, ExchangeError::Backend(BackendError::Conflict { .. }))
                    {
                        // Failed protective expiry/tombstone persistence MUST
                        // immediately suppress any expired live payload in
                        // memory and wake waiters with 503 degraded status.
                        degraded.store(true, Ordering::Release);
                        head_tx.send_replace(Arc::new(ExchangeSlotState {
                            version: expected,
                            head: None,
                            representation: None,
                        }));
                        let _ = degraded_tx.send(true);
                        if let Some(am) = &audit {
                            am.note_protective_audit_gap();
                        }
                    }
                    Err(other)
                }
            }
        });

        join.await
            .map_err(|_| ExchangeError::Backend(BackendError::Unavailable))?
    }
}
