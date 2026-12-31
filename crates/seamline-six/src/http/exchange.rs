//! Durable atomic Exchange store for `PUT /six/v1/feeds/{feed}` and
//! `GET /six/v1/feeds/{feed}` (`spec/http.md §4.2`).
//!
//! Guarantees:
//! - One exclusive [`ProcessLock`] on `state_dir` plus per-feed serialized
//!   async locks so racing writers to the same feed slug never interleave;
//! - One single atomic JSON record file per feed storing exact accepted UTF-8
//!   bytes, `generation`, `sequence`, `identity_etag`, and `retired_generations`
//!   together (zero split-brain between body and metadata);
//! - Directory-fsync failure after rename latches a recovery lock refusing
//!   further writes (`503`) rather than assuming rollback;
//! - Strict RFC 9110 §13.1 preconditions (`If-None-Match: *` creation,
//!   strong `If-Match` replacement, `428` missing, `412` stale/weak, `409`
//!   non-increasing sequence / retired generation / bad reset, `403` auth).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use seamline_check::six::{SixDocumentKind, check_expected};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::config::{FeedConfig, SixConfig};
use crate::http::codec::{EntityTagCondition, gzip_deterministic, gzip_etag, identity_etag};
use crate::model::FeedKind;
use crate::storage::{
    AtomicWriteError, ProcessLock, StorageError, atomic_write_json_bounded, read_optional_json,
};

/// Current on-disk exchange record format version.
pub const EXCHANGE_RECORD_VERSION: u32 = 1;
/// Maximum persisted exchange record file size (24 MiB).
pub const MAX_EXCHANGE_RECORD_BYTES: usize = 24 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ExchangeError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("exchange store degraded after directory fsync failure; operator recovery required")]
    DegradedNeedsRecovery,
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

/// On-disk atomic single-file record combining exact accepted bytes with all
/// generation/sequence/ETag fencing metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedExchangeFeed {
    version: u32,
    publisher: String,
    agency: String,
    feed: String,
    kind: FeedKind,
    generation: String,
    sequence: u64,
    retired_generations: BTreeSet<String>,
    identity_etag: String,
    /// Exact accepted UTF-8 JSON bytes preserved verbatim (RFC 9110 §9.3.4).
    raw_body: String,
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
    fn from_persisted(rec: PersistedExchangeFeed) -> Result<Self, StorageError> {
        let identity_bytes = rec.raw_body.into_bytes();
        let expected_etag = identity_etag(&identity_bytes);
        if expected_etag != rec.identity_etag {
            return Err(StorageError::Io {
                path: PathBuf::from(format!("exchange-feed-{}.json", rec.feed)),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "persisted identity ETag mismatch (corrupt exchange record)",
                ),
            });
        }
        let gzip_bytes =
            gzip_deterministic(&identity_bytes).map_err(|source| StorageError::Io {
                path: PathBuf::from(format!("exchange-feed-{}.json", rec.feed)),
                source,
            })?;
        let gzip_tag = gzip_etag(&gzip_bytes);
        Ok(Self {
            publisher: rec.publisher,
            agency: rec.agency,
            feed: rec.feed,
            kind: rec.kind,
            generation: rec.generation,
            sequence: rec.sequence,
            retired_generations: rec.retired_generations,
            identity_bytes,
            identity_etag: rec.identity_etag,
            gzip_bytes,
            gzip_etag: gzip_tag,
        })
    }
}

/// Outcome of a successful conditional `PUT /six/v1/feeds/{feed}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutOutcome {
    Created { etag: String },
    Replaced { etag: String },
}

struct FeedSlot {
    lock: Arc<Mutex<()>>,
    current: Arc<std::sync::RwLock<Option<StoredFeedRepresentation>>>,
}

/// Durable, serialized multi-feed hosted Exchange store.
pub struct ExchangeStore {
    _process_lock: ProcessLock,
    state_dir: PathBuf,
    degraded: AtomicBool,
    feeds: BTreeMap<String, FeedSlot>,
}

impl ExchangeStore {
    /// Opens the exchange store under `state_dir`, acquiring an exclusive
    /// [`ProcessLock`] and reloading every configured feed's durable record.
    /// Corrupt records fail startup visibly.
    pub fn open(state_dir: &Path, config: &SixConfig) -> Result<Self, StorageError> {
        let lock = ProcessLock::acquire_named(state_dir, "exchange")?;
        let mut feeds = BTreeMap::new();

        for (slug, feed_cfg) in &config.feeds {
            let record_path = feed_record_path(state_dir, slug);
            let loaded = match read_optional_json::<PersistedExchangeFeed>(
                &record_path,
                MAX_EXCHANGE_RECORD_BYTES,
            )? {
                Some(rec) => {
                    if rec.version != EXCHANGE_RECORD_VERSION {
                        return Err(StorageError::UnsupportedVersion {
                            path: record_path,
                            found: rec.version,
                            expected: EXCHANGE_RECORD_VERSION,
                        });
                    }
                    if rec.feed != *slug
                        || rec.publisher != feed_cfg.publisher
                        || rec.agency != feed_cfg.agency
                        || rec.kind != feed_cfg.kind
                    {
                        return Err(StorageError::Io {
                            path: record_path,
                            source: std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!(
                                    "persisted exchange record for {slug:?} does not match configured publisher/agency/kind"
                                ),
                            ),
                        });
                    }
                    Some(StoredFeedRepresentation::from_persisted(rec)?)
                }
                None => None,
            };
            feeds.insert(
                slug.clone(),
                FeedSlot {
                    lock: Arc::new(Mutex::new(())),
                    current: Arc::new(std::sync::RwLock::new(loaded)),
                },
            );
        }

        Ok(Self {
            _process_lock: lock,
            state_dir: state_dir.to_path_buf(),
            degraded: AtomicBool::new(false),
            feeds,
        })
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::Acquire)
    }

    /// Returns the currently committed feed representation for `slug`, if created.
    pub fn get(&self, slug: &str) -> Option<StoredFeedRepresentation> {
        let slot = self.feeds.get(slug)?;
        slot.current.read().ok().and_then(|g| g.clone())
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
        if self.is_degraded() {
            return Err(ExchangeError::DegradedNeedsRecovery);
        }

        // 1. Authorization: peer leaf SHA-256 fingerprint MUST have write grant.
        if !feed_cfg
            .write_sha256
            .iter()
            .any(|fp| fp == peer_fingerprint)
        {
            return Err(ExchangeError::Forbidden(format!(
                "peer certificate is not authorized to write feed {slug:?}"
            )));
        }

        // 2. Validate precondition header combination before touching state.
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

        // 5. Acquire per-feed transaction lock and re-check current head & preconditions.
        let slot = self
            .feeds
            .get(slug)
            .ok_or_else(|| ExchangeError::UnknownFeed(slug.to_owned()))?;
        let _guard = slot.lock.lock().await;

        if self.is_degraded() {
            return Err(ExchangeError::DegradedNeedsRecovery);
        }

        let current_opt = slot.current.read().ok().and_then(|g| g.clone());
        let mut retired = current_opt
            .as_ref()
            .map(|c| c.retired_generations.clone())
            .unwrap_or_default();

        let is_create = match mode {
            Mode::Create => {
                if current_opt.is_some() {
                    return Err(ExchangeError::PreconditionFailed(format!(
                        "feed {slug:?} already exists; use If-Match with the current strong identity ETag"
                    )));
                }
                true
            }
            Mode::Replace(cond) => {
                let Some(cur) = current_opt.as_ref() else {
                    return Err(ExchangeError::PreconditionFailed(format!(
                        "feed {slug:?} does not exist yet; create with If-None-Match: *"
                    )));
                };
                if !cond.matches_strong(&cur.identity_etag) {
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
                } else {
                    // Generation reset: require explicit reset grant, non-retired fresh UUID, sequence 0!
                    if !feed_cfg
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
                }
                false
            }
        };

        let id_bytes = raw_body.as_bytes().to_vec();
        let id_etag = identity_etag(&id_bytes);
        let gz_bytes = gzip_deterministic(&id_bytes).map_err(|source| StorageError::Io {
            path: feed_record_path(&self.state_dir, slug),
            source,
        })?;
        let gz_etag = gzip_etag(&gz_bytes);

        let persisted = PersistedExchangeFeed {
            version: EXCHANGE_RECORD_VERSION,
            publisher: feed_cfg.publisher.clone(),
            agency: feed_cfg.agency.clone(),
            feed: slug.to_owned(),
            kind: feed_cfg.kind,
            generation: doc_gen.clone(),
            sequence: doc_seq,
            retired_generations: retired.clone(),
            identity_etag: id_etag.clone(),
            raw_body,
        };

        let record_path = feed_record_path(&self.state_dir, slug);
        if let Err(err) =
            atomic_write_json_bounded(&record_path, &persisted, MAX_EXCHANGE_RECORD_BYTES, true)
        {
            if matches!(
                err,
                StorageError::AtomicWrite(AtomicWriteError::DirSyncAfterRename { .. })
            ) {
                self.degraded.store(true, Ordering::Release);
                return Err(ExchangeError::DegradedNeedsRecovery);
            }
            return Err(ExchangeError::Storage(err));
        }

        let stored = StoredFeedRepresentation {
            publisher: feed_cfg.publisher.clone(),
            agency: feed_cfg.agency.clone(),
            feed: slug.to_owned(),
            kind: feed_cfg.kind,
            generation: doc_gen,
            sequence: doc_seq,
            retired_generations: retired,
            identity_bytes: id_bytes,
            identity_etag: id_etag.clone(),
            gzip_bytes: gz_bytes,
            gzip_etag: gz_etag,
        };

        if let Ok(mut guard) = slot.current.write() {
            *guard = Some(stored);
        }

        if is_create {
            Ok(PutOutcome::Created { etag: id_etag })
        } else {
            Ok(PutOutcome::Replaced { etag: id_etag })
        }
    }
}

fn feed_record_path(state_dir: &Path, slug: &str) -> PathBuf {
    state_dir.join(format!("exchange-feed-{slug}.json"))
}
