//! Crash-safe filesystem reference implementation (`FsStore`) of the public
//! `ReceiverBackend`, `PublisherBackend`, `PublishedBundleReader`,
//! `IdentityReader`, `ExchangeBackend`, and `AuditOutbox` contracts.
//!
//! Layout under `root`:
//! - `locks/`: exclusive per-scope `ProcessLock` files (strict lock order:
//!   `<scope>` -> `identity-ledger` -> `audit-outbox`);
//! - `receiver/<scope>.json`: durably scrubbed receiver state envelopes;
//! - `publisher/canonical/<scope>.json`: authoritative canonical publisher
//!   state envelopes (including authoritative `published` bundle and
//!   `published_version`);
//! - `publisher/published/<scope>.json`: read-only published bundle projection
//!   reconciled against canonical `published_version` before reads;
//! - `publisher/identities/six--<pub>.json`: publisher-scoped `SIX` incident IDs;
//! - `publisher/identities/eido--<issuer>.json`: issuer-scoped EIDO tracking URNs;
//! - `exchange/<scope>.json`: exact exchange heads and fenced tombstones;
//! - `audit/outbox.json`: bounded local durable audit outbox + crash-recovery
//!   absorption watermark map.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::audit::{
    AuditError, AuditEvent, AuditEventId, AuditOutbox, AuditOutboxLimits, CommitAudit,
};
use crate::receiver::FeedKey;
use crate::storage::contracts::{
    BackendError, CommitReceipt, CommitVersion, ExchangeBackend, ExchangeHead, IdentityReader,
    IdentityRequest, IdentityScope, Loaded, PublishedBundle, PublishedBundleReader,
    PublisherBackend, PublisherChanges, PublisherState, ReceiverBackend, ReceiverChanges,
    ReceiverState, ResolvedIdentity, StoreResult,
};
use crate::storage::{
    AtomicWriteError, ProcessLock, StorageError, atomic_write_bytes, atomic_write_json_bounded,
    read_optional_json,
};

/// On-disk format version for `FsStore` envelopes.
pub const FS_ENVELOPE_VERSION: u32 = 1;
/// Hard ceiling for receiver and publisher state envelopes (64 MiB).
pub const FS_MAX_STATE_BYTES: usize = 64 * 1024 * 1024;
/// Hard ceiling for exchange head envelopes (24 MiB).
pub const FS_MAX_EXCHANGE_BYTES: usize = 24 * 1024 * 1024;
/// Hard ceiling for the outbox metadata file (plus configured `max_bytes`).
const FS_OUTBOX_META_OVERHEAD: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StateEnvelope<T> {
    version: u32,
    commit_version: u64,
    #[serde(default)]
    published_version: u64,
    #[serde(default)]
    has_published: bool,
    state: T,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_audit: Vec<AuditEvent>,
}

/// Lightweight envelope header used during crash-recovery audit scanning.
#[derive(Debug, Deserialize)]
struct EnvelopeAuditHeader {
    version: u32,
    commit_version: u64,
    #[serde(default)]
    pending_audit: Vec<AuditEvent>,
}

/// Lightweight canonical publisher header used to reconcile `published/`
/// against authoritative canonical state before permitting Direct reads.
#[derive(Debug, Deserialize)]
struct EnvelopePubHeader {
    version: u32,
    #[serde(default)]
    published_version: u64,
    #[serde(default)]
    has_published: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdentityLedgerState {
    /// Scope owner (`publisher` for `SixIncident`; `issuer` for `EidoIncident`).
    scope_owner: String,
    /// Maps `(publisher, source_id)` encoded key -> `canonical_id`.
    entries: BTreeMap<String, String>,
    /// Reverse uniqueness index `canonical_id` -> `(publisher, source_id)` key.
    #[serde(default)]
    reverse: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OutboxEntry {
    event: AuditEvent,
    payload_bytes: usize,
    protective: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OutboxFile {
    version: u32,
    entries: Vec<OutboxEntry>,
    /// Tracks the highest `commit_version` absorbed from each state file key so
    /// acknowledged events are never resurrected while crash-orphaned envelope
    /// events are recovered automatically.
    #[serde(default)]
    absorbed_versions: BTreeMap<String, u64>,
}

impl Default for OutboxFile {
    fn default() -> Self {
        Self {
            version: FS_ENVELOPE_VERSION,
            entries: Vec::new(),
            absorbed_versions: BTreeMap::new(),
        }
    }
}

/// Detects unmigrated Phase 2 flat state files (`publisher-feed-*.json`,
/// `identity-ledger-*.json`, `exchange-feed-*.json`, or `receivers/**/*.json`)
/// so upgrading an existing state directory NEVER silently resets identities,
/// replay fences, or Exchange bootstrap state.
fn reject_legacy_phase2_state(root: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(root) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(StorageError::Io {
                path: root.to_path_buf(),
                source,
            });
        }
    }
    let entries = fs::read_dir(root).map_err(|source| StorageError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| StorageError::Io {
            path: root.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".json")
            && (name.starts_with("publisher-feed-")
                || name.starts_with("identity-ledger-")
                || name.starts_with("exchange-feed-"))
        {
            return Err(StorageError::LegacyLayout { path });
        }
    }
    let legacy_receivers = root.join("receivers");
    match fs::symlink_metadata(&legacy_receivers) {
        Ok(meta) if meta.is_dir() => {
            if let Some(found) = find_first_json_recursive(&legacy_receivers)? {
                return Err(StorageError::LegacyLayout { path: found });
            }
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(StorageError::Io {
                path: legacy_receivers,
                source,
            });
        }
    }
    Ok(())
}

fn find_first_json_recursive(dir: &Path) -> Result<Option<PathBuf>, StorageError> {
    let entries = fs::read_dir(dir).map_err(|source| StorageError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| StorageError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|source| StorageError::Io {
            path: p.clone(),
            source,
        })?;
        if meta.is_dir() {
            if let Some(found) = find_first_json_recursive(&p)? {
                return Ok(Some(found));
            }
        } else if p.extension().and_then(|s| s.to_str()) == Some("json") {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

/// Crash-safe filesystem backend implementing all `seamline-six` persistence,
/// read-only identity lookup, and outbox traits.
pub struct FsStore {
    root: PathBuf,
    audit_limits: AuditOutboxLimits,
    /// In-process serialization per lock family paired with cross-process `ProcessLock`.
    inproc_io: Mutex<()>,
    inproc_audit: Mutex<()>,
    startup_orphans_absorbed: AtomicBool,
    protective_audit_gaps: AtomicU64,
}

impl FsStore {
    /// Opens (or initializes) a filesystem store under `root` with default
    /// audit outbox limits. Rejects unmigrated Phase 2 state directories.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StorageError> {
        Self::open_with_audit_limits(root, AuditOutboxLimits::default())
    }

    /// Opens (or initializes) a filesystem store under `root` with explicit
    /// bounded audit outbox limits. Rejects unmigrated Phase 2 state directories.
    pub fn open_with_audit_limits(
        root: impl Into<PathBuf>,
        audit_limits: AuditOutboxLimits,
    ) -> Result<Self, StorageError> {
        let root = root.into();
        reject_legacy_phase2_state(&root)?;
        for sub in [
            "locks",
            "receiver",
            "publisher/canonical",
            "publisher/published",
            "publisher/identities",
            "exchange",
            "audit",
        ] {
            let dir = root.join(sub);
            fs::create_dir_all(&dir).map_err(|source| StorageError::Io { path: dir, source })?;
        }
        let canonical_root = fs::canonicalize(&root).map_err(|source| StorageError::Io {
            path: root.clone(),
            source,
        })?;
        Ok(Self {
            root: canonical_root,
            audit_limits,
            inproc_io: Mutex::new(()),
            inproc_audit: Mutex::new(()),
            startup_orphans_absorbed: AtomicBool::new(false),
            protective_audit_gaps: AtomicU64::new(0),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn audit_limits(&self) -> AuditOutboxLimits {
        self.audit_limits
    }

    /// Number of protective mutations that succeeded while outbox capacity or
    /// durability was unavailable/saturated (audit-gap health signal).
    pub fn protective_audit_gaps(&self) -> u64 {
        self.protective_audit_gaps.load(Ordering::Relaxed)
    }

    fn locks_dir(&self) -> PathBuf {
        self.root.join("locks")
    }

    fn receiver_path(&self, key: &FeedKey) -> PathBuf {
        self.root
            .join("receiver")
            .join(format!("{}.json", feed_scope_file_stem(key)))
    }

    fn publisher_canonical_path(&self, key: &FeedKey) -> PathBuf {
        self.root
            .join("publisher")
            .join("canonical")
            .join(format!("{}.json", feed_scope_file_stem(key)))
    }

    fn publisher_published_path(&self, key: &FeedKey) -> PathBuf {
        self.root
            .join("publisher")
            .join("published")
            .join(format!("{}.json", feed_scope_file_stem(key)))
    }

    fn identity_ledger_stem_and_owner(publisher: &str, scope: &IdentityScope) -> (String, String) {
        match scope {
            IdentityScope::SixIncident => (
                format!("six--{}", single_scope_file_stem(publisher)),
                publisher.to_owned(),
            ),
            IdentityScope::EidoIncident { issuer } => (
                format!("eido--{}", single_scope_file_stem(issuer)),
                issuer.clone(),
            ),
        }
    }

    fn identity_ledger_path(&self, ledger_stem: &str) -> PathBuf {
        self.root
            .join("publisher")
            .join("identities")
            .join(format!("{ledger_stem}.json"))
    }

    fn exchange_path(&self, key: &FeedKey) -> PathBuf {
        self.root
            .join("exchange")
            .join(format!("{}.json", feed_scope_file_stem(key)))
    }

    fn outbox_path(&self) -> PathBuf {
        self.root.join("audit").join("outbox.json")
    }

    fn orphan_marker_path(&self) -> PathBuf {
        self.root.join("audit").join(".needs_orphan_scan")
    }

    fn set_orphan_marker(&self) {
        let marker = self.orphan_marker_path();
        let _ = fs::write(marker, b"1");
    }

    fn clear_orphan_marker(&self) {
        let marker = self.orphan_marker_path();
        let _ = fs::remove_file(marker);
    }

    fn lock_scope(&self, name: &str) -> StoreResult<ProcessLock> {
        ProcessLock::acquire_named(&self.locks_dir(), name).map_err(map_storage_err)
    }

    fn outbox_max_file_bytes(&self) -> usize {
        self.audit_limits
            .max_bytes
            .saturating_mul(2)
            .saturating_add(FS_OUTBOX_META_OVERHEAD)
    }

    fn load_outbox_locked(&self) -> Result<OutboxFile, AuditError> {
        let path = self.outbox_path();
        let Some(file) = read_optional_json::<OutboxFile>(&path, self.outbox_max_file_bytes())
            .map_err(map_audit_storage_err)?
        else {
            return Ok(OutboxFile::default());
        };
        if file.version != FS_ENVELOPE_VERSION {
            return Err(AuditError::Unsupported);
        }
        Ok(file)
    }

    fn save_outbox_locked(&self, outbox: &OutboxFile) -> Result<(), AuditError> {
        let path = self.outbox_path();
        atomic_write_json_bounded(&path, outbox, self.outbox_max_file_bytes(), true)
            .map_err(map_audit_storage_err)
    }

    /// Absorbs `pending_audit` from ONE already-read envelope in O(1) without
    /// scanning any directories.
    fn absorb_single_envelope_events(
        outbox: &mut OutboxFile,
        file_key: &str,
        commit_version: u64,
        events: &[AuditEvent],
    ) -> Result<bool, AuditError> {
        let absorbed = outbox.absorbed_versions.get(file_key).copied().unwrap_or(0);
        if commit_version <= absorbed {
            return Ok(false);
        }
        let mut existing_ids: BTreeSet<String> = outbox
            .entries
            .iter()
            .map(|e| e.event.id.0.clone())
            .collect();
        for ev in events {
            if existing_ids.insert(ev.id.0.clone()) {
                let bytes = ev.to_json_line()?.len();
                outbox.entries.push(OutboxEntry {
                    protective: ev.protective.unwrap_or(false),
                    event: ev.clone(),
                    payload_bytes: bytes,
                });
            }
        }
        outbox
            .absorbed_versions
            .insert(file_key.to_owned(), commit_version);
        Ok(true)
    }

    /// Scans state directories ONLY during startup recovery or when a crash
    /// left `.needs_orphan_scan` behind (never on ordinary steady-state reads).
    fn absorb_orphaned_envelope_audits(&self, outbox: &mut OutboxFile) -> Result<bool, AuditError> {
        let dirs = [
            ("receiver", self.root.join("receiver")),
            ("publisher", self.root.join("publisher").join("canonical")),
            ("identities", self.root.join("publisher").join("identities")),
            ("exchange", self.root.join("exchange")),
        ];
        let mut dirty = false;
        let mut existing_ids: BTreeSet<String> = outbox
            .entries
            .iter()
            .map(|e| e.event.id.0.clone())
            .collect();

        for (prefix, dir) in dirs {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let file_key = format!("{prefix}/{stem}");
                let header: Option<EnvelopeAuditHeader> =
                    match read_optional_json(&path, FS_MAX_STATE_BYTES) {
                        Ok(h) => h,
                        Err(_) => continue,
                    };
                let Some(header) = header else {
                    continue;
                };
                if header.version != FS_ENVELOPE_VERSION {
                    continue;
                }
                let absorbed = outbox
                    .absorbed_versions
                    .get(&file_key)
                    .copied()
                    .unwrap_or(0);
                if header.commit_version > absorbed {
                    for ev in header.pending_audit {
                        if existing_ids.insert(ev.id.0.clone()) {
                            let bytes = ev.to_json_line()?.len();
                            outbox.entries.push(OutboxEntry {
                                protective: ev.protective.unwrap_or(false),
                                event: ev,
                                payload_bytes: bytes,
                            });
                        }
                    }
                    outbox
                        .absorbed_versions
                        .insert(file_key, header.commit_version);
                    dirty = true;
                }
            }
        }
        Ok(dirty)
    }

    /// Runs full orphan absorption ONLY if a crash marker exists or `force_startup`
    /// is set and startup recovery hasn't run yet.
    fn absorb_orphans_if_needed(
        &self,
        outbox: &mut OutboxFile,
        force_startup: bool,
    ) -> Result<bool, AuditError> {
        let marker_present = self.orphan_marker_path().exists();
        let need_startup = force_startup && !self.startup_orphans_absorbed.load(Ordering::Acquire);
        if !marker_present && !need_startup {
            return Ok(false);
        }
        let dirty = self.absorb_orphaned_envelope_audits(outbox)?;
        if dirty {
            self.save_outbox_locked(outbox)?;
        }
        if marker_present {
            self.clear_orphan_marker();
        }
        if force_startup {
            self.startup_orphans_absorbed.store(true, Ordering::Release);
        }
        Ok(dirty)
    }

    /// Validates audit capacity BEFORE committing a state envelope and prepares
    /// the exact events to embed inside the envelope, returning
    /// `(events_to_embed, dropped_audit_events)` WITHOUT mutating gap counters
    /// until the state commit itself succeeds.
    fn prepare_commit_audit(
        &self,
        audit: CommitAudit<'_>,
        outbox: &mut OutboxFile,
    ) -> StoreResult<(Vec<AuditEvent>, u64)> {
        let events = audit.events();
        if events.is_empty() {
            return Ok((Vec::new(), 0));
        }

        let current_events = outbox.entries.len();
        let current_bytes: usize = outbox.entries.iter().map(|e| e.payload_bytes).sum();

        let mut incoming_sizes = Vec::with_capacity(events.len());
        let mut total_incoming_bytes: usize = 0;
        for ev in events {
            let line_len = ev.to_json_line()?.len();
            incoming_sizes.push(line_len);
            total_incoming_bytes = total_incoming_bytes
                .checked_add(line_len)
                .ok_or(BackendError::Audit(AuditError::Full))?;
        }

        let fits = current_events.saturating_add(events.len()) <= self.audit_limits.max_events
            && current_bytes.saturating_add(total_incoming_bytes) <= self.audit_limits.max_bytes;

        match audit {
            CommitAudit::BestEffort => Ok((Vec::new(), 0)),
            CommitAudit::Required(_) => {
                if !fits {
                    return Err(BackendError::Audit(AuditError::Full));
                }
                Ok((events.to_vec(), 0))
            }
            CommitAudit::Protective(_) => {
                if fits {
                    Ok((events.to_vec(), 0))
                } else {
                    let mut kept = Vec::new();
                    let mut used_events = current_events;
                    let mut used_bytes = current_bytes;
                    let mut dropped = 0u64;
                    for (ev, sz) in events.iter().zip(incoming_sizes) {
                        if used_events < self.audit_limits.max_events
                            && used_bytes + sz <= self.audit_limits.max_bytes
                        {
                            used_events += 1;
                            used_bytes += sz;
                            kept.push(ev.clone());
                        } else {
                            dropped += 1;
                        }
                    }
                    Ok((kept, dropped))
                }
            }
        }
    }

    /// Acquires audit lock and prepares transactional `pending_audit` events.
    ///
    /// For [`CommitAudit::Protective`], ANY outbox read/lock/corrupt/persistence
    /// failure is isolated: the dropped count is carried in [`PreparedAudit`]
    /// and recorded ONLY after the protective state commit itself succeeds.
    fn begin_envelope_audit<'a>(
        &'a self,
        file_key: &str,
        prev_pending: Option<(u64, &[AuditEvent])>,
        audit: CommitAudit<'_>,
    ) -> StoreResult<PreparedAudit<'a>> {
        let need_audit = !audit.events().is_empty() || prev_pending.is_some();
        if !need_audit {
            return Ok(PreparedAudit::none());
        }

        let attempt = || -> StoreResult<PreparedAudit<'a>> {
            let inproc = self
                .inproc_audit
                .lock()
                .map_err(|_| BackendError::Audit(AuditError::Unavailable))?;
            let lock = ProcessLock::acquire_named(&self.locks_dir(), "audit-outbox")
                .map_err(|e| BackendError::Audit(map_audit_storage_err(e)))?;
            let mut ob = self.load_outbox_locked().map_err(BackendError::Audit)?;
            let mut ob_dirty = false;
            if let Some((prev_ver, prev_events)) = prev_pending
                && Self::absorb_single_envelope_events(&mut ob, file_key, prev_ver, prev_events)
                    .map_err(BackendError::Audit)?
            {
                ob_dirty = true;
            }
            if self.orphan_marker_path().exists()
                && self
                    .absorb_orphaned_envelope_audits(&mut ob)
                    .map_err(BackendError::Audit)?
            {
                ob_dirty = true;
            }
            if ob_dirty {
                self.save_outbox_locked(&ob).map_err(BackendError::Audit)?;
                self.clear_orphan_marker();
            }
            let (pending, dropped) = self.prepare_commit_audit(audit, &mut ob)?;
            if !pending.is_empty() {
                self.set_orphan_marker();
            }
            Ok(PreparedAudit {
                _inproc: Some(inproc),
                _lock: Some(lock),
                outbox: Some(ob),
                pending_audit: pending,
                dropped_audit_events: dropped,
                extra_gap_signal: false,
            })
        };

        match attempt() {
            Ok(prepared) => Ok(prepared),
            Err(_) if audit.is_protective() => {
                // Protective precedence (Blueprint §3.1): NEVER let broken or
                // corrupt audit ingress prevent a protective security/retention
                // mutation from persisting! Record the dropped count ONLY if
                // the subsequent state commit succeeds.
                let ev_dropped = audit.events().len() as u64;
                Ok(PreparedAudit {
                    _inproc: None,
                    _lock: None,
                    outbox: None,
                    pending_audit: Vec::new(),
                    dropped_audit_events: ev_dropped,
                    extra_gap_signal: ev_dropped == 0,
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Mirrors committed envelope audit events into `outbox.json`, records any
    /// protective dropped-event gaps ONLY after state commit succeeded, and
    /// returns the exact count of dropped audit events for this transaction.
    fn mirror_committed_audit(
        &self,
        prepared: PreparedAudit<'_>,
        file_key: String,
        commit_version: u64,
        protective: bool,
    ) -> u64 {
        let dropped = prepared.dropped_audit_events;
        if dropped > 0 {
            self.protective_audit_gaps
                .fetch_add(dropped, Ordering::Relaxed);
        } else if prepared.extra_gap_signal {
            self.protective_audit_gaps.fetch_add(1, Ordering::Relaxed);
        }
        let Some(mut outbox) = prepared.outbox else {
            return dropped;
        };
        if prepared.pending_audit.is_empty() {
            return dropped;
        }
        let existing: BTreeSet<String> = outbox
            .entries
            .iter()
            .map(|e| e.event.id.0.clone())
            .collect();
        for ev in prepared.pending_audit {
            if !existing.contains(&ev.id.0)
                && let Ok(line) = ev.to_json_line()
            {
                outbox.entries.push(OutboxEntry {
                    event: ev,
                    payload_bytes: line.len(),
                    protective,
                });
            }
        }
        outbox.absorbed_versions.insert(file_key, commit_version);
        if self.save_outbox_locked(&outbox).is_ok() {
            self.clear_orphan_marker();
        }
        dropped
    }

    fn read_envelope<T: for<'de> Deserialize<'de>>(
        path: &Path,
        max_bytes: usize,
    ) -> StoreResult<Option<StateEnvelope<T>>> {
        let Some(env) =
            read_optional_json::<StateEnvelope<T>>(path, max_bytes).map_err(map_storage_err)?
        else {
            return Ok(None);
        };
        if env.version != FS_ENVELOPE_VERSION {
            return Err(BackendError::UnsupportedVersion);
        }
        Ok(Some(env))
    }
}

struct PreparedAudit<'a> {
    _inproc: Option<std::sync::MutexGuard<'a, ()>>,
    _lock: Option<ProcessLock>,
    outbox: Option<OutboxFile>,
    pending_audit: Vec<AuditEvent>,
    dropped_audit_events: u64,
    extra_gap_signal: bool,
}

impl<'a> PreparedAudit<'a> {
    fn none() -> Self {
        Self {
            _inproc: None,
            _lock: None,
            outbox: None,
            pending_audit: Vec::new(),
            dropped_audit_events: 0,
            extra_gap_signal: false,
        }
    }
}

impl ReceiverBackend for FsStore {
    fn load(&self, key: &FeedKey) -> StoreResult<Loaded<ReceiverState>> {
        let _inproc = self
            .inproc_io
            .lock()
            .map_err(|_| BackendError::Unavailable)?;
        let _lock = self.lock_scope(&format!("receiver-{}", feed_scope_file_stem(key)))?;
        let path = self.receiver_path(key);
        match Self::read_envelope::<ReceiverState>(&path, FS_MAX_STATE_BYTES)? {
            Some(env) => Ok(Loaded {
                version: CommitVersion(env.commit_version),
                state: Some(env.state),
            }),
            None => Ok(Loaded {
                version: CommitVersion::UNINITIALIZED,
                state: None,
            }),
        }
    }

    fn commit(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        changes: &ReceiverChanges,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt> {
        let _inproc = self
            .inproc_io
            .lock()
            .map_err(|_| BackendError::Unavailable)?;
        let stem = feed_scope_file_stem(key);
        let _lock = self.lock_scope(&format!("receiver-{stem}"))?;
        let path = self.receiver_path(key);

        let existing = Self::read_envelope::<ReceiverState>(&path, FS_MAX_STATE_BYTES)?;
        let current_version = existing.as_ref().map_or(0, |e| e.commit_version);
        if current_version != expected.0 {
            return Err(BackendError::Conflict {
                actual: CommitVersion(current_version),
            });
        }
        let prev_pending_owned: Vec<AuditEvent> = existing
            .as_ref()
            .map(|e| e.pending_audit.clone())
            .unwrap_or_default();
        let prev_pending = if prev_pending_owned.is_empty() {
            None
        } else {
            Some((current_version, prev_pending_owned.as_slice()))
        };

        let mut next_state = existing.map(|e| e.state).unwrap_or_default();
        next_state.apply_changes(changes);
        let next_version = CommitVersion(current_version).next()?;

        let file_key = format!("receiver/{stem}");
        let prepared = self.begin_envelope_audit(&file_key, prev_pending, audit)?;

        let envelope = StateEnvelope {
            version: FS_ENVELOPE_VERSION,
            commit_version: next_version.0,
            published_version: 0,
            has_published: false,
            state: next_state,
            pending_audit: prepared.pending_audit.clone(),
        };
        atomic_write_json_bounded(&path, &envelope, FS_MAX_STATE_BYTES, true)
            .map_err(map_write_err)?;

        let dropped =
            self.mirror_committed_audit(prepared, file_key, next_version.0, audit.is_protective());
        Ok(CommitReceipt::new(next_version, dropped))
    }
}

impl IdentityReader for FsStore {
    fn lookup_id(
        &self,
        publisher: &str,
        scope: &IdentityScope,
        source_id: &str,
    ) -> StoreResult<Option<String>> {
        let _inproc = self
            .inproc_io
            .lock()
            .map_err(|_| BackendError::Unavailable)?;
        let (ledger_stem, scope_owner) = Self::identity_ledger_stem_and_owner(publisher, scope);
        let _lock = self.lock_scope(&format!("id-ledger-{ledger_stem}"))?;
        let path = self.identity_ledger_path(&ledger_stem);
        let Some(env) = Self::read_envelope::<IdentityLedgerState>(&path, FS_MAX_STATE_BYTES)?
        else {
            return Ok(None);
        };
        if env.state.scope_owner != scope_owner {
            return Err(BackendError::Corrupt);
        }
        let map_key = identity_entry_key(publisher, source_id);
        Ok(env.state.entries.get(&map_key).cloned())
    }
}

impl PublisherBackend for FsStore {
    fn resolve_ids(
        &self,
        requests: &[IdentityRequest],
        audit: CommitAudit<'_>,
    ) -> StoreResult<Vec<ResolvedIdentity>> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let _inproc = self
            .inproc_io
            .lock()
            .map_err(|_| BackendError::Unavailable)?;

        // Group requests by deterministic ledger stem (publisher for SIX IDs;
        // issuer for EIDO URNs so issuer-wide uniqueness is enforced across
        // all publishers!).
        let mut by_ledger: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
        for (idx, req) in requests.iter().enumerate() {
            let key = Self::identity_ledger_stem_and_owner(&req.publisher, &req.scope);
            by_ledger.entry(key).or_default().push(idx);
        }

        let mut results: Vec<Option<ResolvedIdentity>> = vec![None; requests.len()];

        for ((ledger_stem, scope_owner), indices) in by_ledger {
            let _lock = self.lock_scope(&format!("id-ledger-{ledger_stem}"))?;
            let path = self.identity_ledger_path(&ledger_stem);
            let existing = Self::read_envelope::<IdentityLedgerState>(&path, FS_MAX_STATE_BYTES)?;
            let current_version = existing.as_ref().map_or(0, |e| e.commit_version);
            let prev_pending_owned: Vec<AuditEvent> = existing
                .as_ref()
                .map(|e| e.pending_audit.clone())
                .unwrap_or_default();
            let prev_pending = if prev_pending_owned.is_empty() {
                None
            } else {
                Some((current_version, prev_pending_owned.as_slice()))
            };

            let mut ledger = match existing {
                Some(env) => {
                    if env.state.scope_owner != scope_owner {
                        return Err(BackendError::Corrupt);
                    }
                    env.state
                }
                None => IdentityLedgerState {
                    scope_owner: scope_owner.clone(),
                    entries: BTreeMap::new(),
                    reverse: BTreeMap::new(),
                },
            };

            let mut dirty = false;
            for idx in indices {
                let req = &requests[idx];
                let map_key = identity_entry_key(&req.publisher, &req.source_id);

                if let Some(existing_id) = ledger.entries.get(&map_key) {
                    if let Some(proposed) = &req.proposed_id
                        && proposed != existing_id
                    {
                        return Err(BackendError::IdentityConflict);
                    }
                    results[idx] = Some(ResolvedIdentity {
                        publisher: req.publisher.clone(),
                        scope: req.scope.clone(),
                        source_id: req.source_id.clone(),
                        canonical_id: existing_id.clone(),
                        newly_allocated: false,
                    });
                } else {
                    let canonical_id = match &req.proposed_id {
                        Some(proposed) => {
                            if let Some(owner) = ledger.reverse.get(proposed)
                                && owner != &map_key
                            {
                                return Err(BackendError::IdentityConflict);
                            }
                            proposed.clone()
                        }
                        None => match &req.scope {
                            IdentityScope::SixIncident => {
                                let mut id = format!("six-{}", Uuid::new_v4().simple());
                                while ledger.reverse.contains_key(&id) {
                                    id = format!("six-{}", Uuid::new_v4().simple());
                                }
                                id
                            }
                            IdentityScope::EidoIncident { .. } => {
                                return Err(BackendError::IdentityConflict);
                            }
                        },
                    };
                    ledger.entries.insert(map_key.clone(), canonical_id.clone());
                    ledger.reverse.insert(canonical_id.clone(), map_key);
                    dirty = true;
                    results[idx] = Some(ResolvedIdentity {
                        publisher: req.publisher.clone(),
                        scope: req.scope.clone(),
                        source_id: req.source_id.clone(),
                        canonical_id,
                        newly_allocated: true,
                    });
                }
            }

            if dirty {
                let next_version = CommitVersion(current_version).next()?;
                let file_key = format!("identities/{ledger_stem}");
                let prepared = self.begin_envelope_audit(&file_key, prev_pending, audit)?;

                let envelope = StateEnvelope {
                    version: FS_ENVELOPE_VERSION,
                    commit_version: next_version.0,
                    published_version: 0,
                    has_published: false,
                    state: ledger,
                    pending_audit: prepared.pending_audit.clone(),
                };
                atomic_write_json_bounded(&path, &envelope, FS_MAX_STATE_BYTES, true)
                    .map_err(map_write_err)?;

                let _ = self.mirror_committed_audit(
                    prepared,
                    file_key,
                    next_version.0,
                    audit.is_protective(),
                );
            }
        }

        results
            .into_iter()
            .map(|r| r.ok_or(BackendError::Corrupt))
            .collect()
    }

    fn load(&self, key: &FeedKey) -> StoreResult<Loaded<PublisherState>> {
        let _inproc = self
            .inproc_io
            .lock()
            .map_err(|_| BackendError::Unavailable)?;
        let stem = feed_scope_file_stem(key);
        let _lock = self.lock_scope(&format!("publisher-{stem}"))?;
        let path = self.publisher_canonical_path(key);
        match Self::read_envelope::<PublisherState>(&path, FS_MAX_STATE_BYTES)? {
            Some(env) => {
                if env.state.publisher != key.publisher || env.state.feed != key.feed {
                    return Err(BackendError::Corrupt);
                }
                Ok(Loaded {
                    version: CommitVersion(env.commit_version),
                    state: Some(env.state),
                })
            }
            None => Ok(Loaded {
                version: CommitVersion::UNINITIALIZED,
                state: None,
            }),
        }
    }

    fn commit(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        changes: &PublisherChanges,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt> {
        let _inproc = self
            .inproc_io
            .lock()
            .map_err(|_| BackendError::Unavailable)?;
        let stem = feed_scope_file_stem(key);
        let _lock = self.lock_scope(&format!("publisher-{stem}"))?;
        let canonical_path = self.publisher_canonical_path(key);
        let published_path = self.publisher_published_path(key);

        let existing = Self::read_envelope::<PublisherState>(&canonical_path, FS_MAX_STATE_BYTES)?;
        let current_version = existing.as_ref().map_or(0, |e| e.commit_version);
        let prev_published_version = existing.as_ref().map_or(0, |e| e.published_version);
        if current_version != expected.0 {
            return Err(BackendError::Conflict {
                actual: CommitVersion(current_version),
            });
        }
        let prev_pending_owned: Vec<AuditEvent> = existing
            .as_ref()
            .map(|e| e.pending_audit.clone())
            .unwrap_or_default();
        let prev_pending = if prev_pending_owned.is_empty() {
            None
        } else {
            Some((current_version, prev_pending_owned.as_slice()))
        };

        let mut next_state = match existing {
            Some(env) => {
                if env.state.publisher != key.publisher || env.state.feed != key.feed {
                    return Err(BackendError::Corrupt);
                }
                env.state
            }
            None => PublisherState {
                publisher: key.publisher.clone(),
                agency: changes.agency.clone(),
                feed: key.feed.clone(),
                mode: changes.mode,
                generation: changes.generation.clone(),
                next_sequence: changes.next_sequence,
                retired_generations: changes.retired_generations.clone(),
                last_batch_revision: changes.last_batch_revision,
                last_batch_sha256: changes.last_batch_sha256.clone(),
                records: BTreeMap::new(),
                observation_agencies: BTreeMap::new(),
                published: None,
                pending_publication: None,
            },
        };
        next_state.apply_changes(changes);
        let next_version = CommitVersion(current_version).next()?;
        let next_published_version = if changes.published.is_some() {
            next_version.0
        } else {
            prev_published_version
        };
        let has_published = next_state.published.is_some();

        // Pre-validate published bundle serialized size BEFORE touching disk.
        let bundle_bytes = match &changes.published {
            Some(Some(bundle)) => {
                let pub_env = StateEnvelope {
                    version: FS_ENVELOPE_VERSION,
                    commit_version: next_published_version,
                    published_version: next_published_version,
                    has_published: true,
                    state: bundle.clone(),
                    pending_audit: Vec::new(),
                };
                let mut bytes =
                    serde_json::to_vec_pretty(&pub_env).map_err(|_| BackendError::Corrupt)?;
                bytes.push(b'\n');
                if bytes.len() > FS_MAX_STATE_BYTES {
                    return Err(BackendError::LimitExceeded);
                }
                Some(Some(bytes))
            }
            Some(None) => Some(None),
            None => None,
        };

        let file_key = format!("publisher/{stem}");
        let prepared = self.begin_envelope_audit(&file_key, prev_pending, audit)?;

        let envelope = StateEnvelope {
            version: FS_ENVELOPE_VERSION,
            commit_version: next_version.0,
            published_version: next_published_version,
            has_published,
            state: next_state,
            pending_audit: prepared.pending_audit.clone(),
        };
        atomic_write_json_bounded(&canonical_path, &envelope, FS_MAX_STATE_BYTES, true)
            .map_err(map_write_err)?;

        // Synchronize the physically separate read-only projection. Even if a
        // crash interrupts this step, `published()` reconciles against the
        // authoritative canonical envelope before permitting any read.
        if let Some(opt_bytes) = bundle_bytes {
            match opt_bytes {
                Some(bytes) => {
                    if atomic_write_bytes(&published_path, &bytes, true).is_err() {
                        return Err(BackendError::CommitUnknown);
                    }
                }
                None => match fs::remove_file(&published_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(BackendError::CommitUnknown),
                },
            }
        }

        let dropped =
            self.mirror_committed_audit(prepared, file_key, next_version.0, audit.is_protective());
        Ok(CommitReceipt::new(next_version, dropped))
    }

    fn acquire_feed_export_lock(&self, key: &FeedKey) -> StoreResult<Option<Box<dyn Send + Sync>>> {
        let stem = feed_scope_file_stem(key);
        let lock = self.lock_scope(&format!("pub-export-{stem}"))?;
        Ok(Some(Box::new(lock)))
    }

    fn published(&self, key: &FeedKey) -> StoreResult<Option<PublishedBundle>> {
        let _inproc = self
            .inproc_io
            .lock()
            .map_err(|_| BackendError::Unavailable)?;
        let stem = feed_scope_file_stem(key);
        let _lock = self.lock_scope(&format!("publisher-{stem}"))?;
        let canonical_path = self.publisher_canonical_path(key);
        let published_path = self.publisher_published_path(key);

        // Always verify authoritative canonical `published_version` and
        // `has_published` BEFORE serving from `publisher/published/`, healing
        // any crash between canonical commit and projection sync.
        let Some(canon_hdr) =
            read_optional_json::<EnvelopePubHeader>(&canonical_path, FS_MAX_STATE_BYTES)
                .map_err(map_storage_err)?
        else {
            let _ = fs::remove_file(&published_path);
            return Ok(None);
        };
        if canon_hdr.version != FS_ENVELOPE_VERSION {
            return Err(BackendError::UnsupportedVersion);
        }
        if !canon_hdr.has_published {
            let _ = fs::remove_file(&published_path);
            return Ok(None);
        }

        // Fast path: projection exists and matches authoritative `published_version`.
        if let Ok(Some(pub_env)) =
            Self::read_envelope::<PublishedBundle>(&published_path, FS_MAX_STATE_BYTES)
            && pub_env.commit_version == canon_hdr.published_version
            && canon_hdr.published_version > 0
        {
            if pub_env.state.publisher != key.publisher || pub_env.state.feed != key.feed {
                return Err(BackendError::Corrupt);
            }
            return Ok(Some(pub_env.state));
        }

        // Reconcile stale/missing/corrupt projection from authoritative canonical state.
        let Some(canon_env) =
            Self::read_envelope::<PublisherState>(&canonical_path, FS_MAX_STATE_BYTES)?
        else {
            let _ = fs::remove_file(&published_path);
            return Ok(None);
        };
        if canon_env.state.publisher != key.publisher || canon_env.state.feed != key.feed {
            return Err(BackendError::Corrupt);
        }
        match canon_env.state.published {
            Some(bundle) => {
                if bundle.publisher != key.publisher || bundle.feed != key.feed {
                    return Err(BackendError::Corrupt);
                }
                let sync_ver = if canon_env.published_version > 0 {
                    canon_env.published_version
                } else {
                    canon_env.commit_version
                };
                let pub_env = StateEnvelope {
                    version: FS_ENVELOPE_VERSION,
                    commit_version: sync_ver,
                    published_version: sync_ver,
                    has_published: true,
                    state: bundle.clone(),
                    pending_audit: Vec::new(),
                };
                let _ =
                    atomic_write_json_bounded(&published_path, &pub_env, FS_MAX_STATE_BYTES, true);
                Ok(Some(bundle))
            }
            None => {
                let _ = fs::remove_file(&published_path);
                Ok(None)
            }
        }
    }
}

impl PublishedBundleReader for FsStore {
    fn published(&self, key: &FeedKey) -> StoreResult<Option<PublishedBundle>> {
        PublisherBackend::published(self, key)
    }
}

impl ExchangeBackend for FsStore {
    fn load_head(&self, key: &FeedKey) -> StoreResult<Loaded<ExchangeHead>> {
        let _inproc = self
            .inproc_io
            .lock()
            .map_err(|_| BackendError::Unavailable)?;
        let stem = feed_scope_file_stem(key);
        let _lock = self.lock_scope(&format!("exchange-{stem}"))?;
        let path = self.exchange_path(key);
        match Self::read_envelope::<ExchangeHead>(&path, FS_MAX_EXCHANGE_BYTES)? {
            Some(env) => {
                if env.state.publisher != key.publisher || env.state.feed != key.feed {
                    return Err(BackendError::Corrupt);
                }
                Ok(Loaded {
                    version: CommitVersion(env.commit_version),
                    state: Some(env.state),
                })
            }
            None => Ok(Loaded {
                version: CommitVersion::UNINITIALIZED,
                state: None,
            }),
        }
    }

    fn compare_and_swap(
        &self,
        key: &FeedKey,
        expected: CommitVersion,
        next: &ExchangeHead,
        audit: CommitAudit<'_>,
    ) -> StoreResult<CommitReceipt> {
        if next.publisher != key.publisher || next.feed != key.feed {
            return Err(BackendError::Corrupt);
        }
        let _inproc = self
            .inproc_io
            .lock()
            .map_err(|_| BackendError::Unavailable)?;
        let stem = feed_scope_file_stem(key);
        let _lock = self.lock_scope(&format!("exchange-{stem}"))?;
        let path = self.exchange_path(key);

        let existing = Self::read_envelope::<ExchangeHead>(&path, FS_MAX_EXCHANGE_BYTES)?;
        let current_version = existing.as_ref().map_or(0, |e| e.commit_version);
        if current_version != expected.0 {
            return Err(BackendError::Conflict {
                actual: CommitVersion(current_version),
            });
        }
        let prev_pending_owned: Vec<AuditEvent> = existing
            .as_ref()
            .map(|e| e.pending_audit.clone())
            .unwrap_or_default();
        let prev_pending = if prev_pending_owned.is_empty() {
            None
        } else {
            Some((current_version, prev_pending_owned.as_slice()))
        };
        let next_version = CommitVersion(current_version).next()?;

        let file_key = format!("exchange/{stem}");
        let prepared = self.begin_envelope_audit(&file_key, prev_pending, audit)?;

        let envelope = StateEnvelope {
            version: FS_ENVELOPE_VERSION,
            commit_version: next_version.0,
            published_version: 0,
            has_published: false,
            state: next.clone(),
            pending_audit: prepared.pending_audit.clone(),
        };
        atomic_write_json_bounded(&path, &envelope, FS_MAX_EXCHANGE_BYTES, true)
            .map_err(map_write_err)?;

        let dropped =
            self.mirror_committed_audit(prepared, file_key, next_version.0, audit.is_protective());
        Ok(CommitReceipt::new(next_version, dropped))
    }
}

impl AuditOutbox for FsStore {
    fn enqueue(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let _inproc = self
            .inproc_audit
            .lock()
            .map_err(|_| AuditError::Unavailable)?;
        let _lock = ProcessLock::acquire_named(&self.locks_dir(), "audit-outbox")
            .map_err(map_audit_storage_err)?;
        let mut outbox = self.load_outbox_locked()?;
        // Only scan state directories when a prior crash left `.needs_orphan_scan`.
        let _ = self.absorb_orphans_if_needed(&mut outbox, false)?;

        if outbox.entries.iter().any(|e| e.event.id == event.id) {
            return Ok(());
        }

        let payload_bytes = event.to_json_line()?.len();
        let current_bytes: usize = outbox.entries.iter().map(|e| e.payload_bytes).sum();
        if outbox.entries.len().saturating_add(1) > self.audit_limits.max_events
            || current_bytes.saturating_add(payload_bytes) > self.audit_limits.max_bytes
        {
            return Err(AuditError::Full);
        }

        outbox.entries.push(OutboxEntry {
            protective: event.protective.unwrap_or(false),
            event: event.clone(),
            payload_bytes,
        });
        self.save_outbox_locked(&outbox)
    }

    fn pending(&self, limit: usize) -> Result<Vec<AuditEvent>, AuditError> {
        let _inproc = self
            .inproc_audit
            .lock()
            .map_err(|_| AuditError::Unavailable)?;
        let _lock = ProcessLock::acquire_named(&self.locks_dir(), "audit-outbox")
            .map_err(map_audit_storage_err)?;
        let mut outbox = self.load_outbox_locked()?;
        let _ = self.absorb_orphans_if_needed(&mut outbox, true)?;
        Ok(outbox
            .entries
            .into_iter()
            .take(limit)
            .map(|e| e.event)
            .collect())
    }

    fn acknowledge(&self, id: AuditEventId) -> Result<(), AuditError> {
        let _inproc = self
            .inproc_audit
            .lock()
            .map_err(|_| AuditError::Unavailable)?;
        let _lock = ProcessLock::acquire_named(&self.locks_dir(), "audit-outbox")
            .map_err(map_audit_storage_err)?;
        let mut outbox = self.load_outbox_locked()?;
        let _ = self.absorb_orphans_if_needed(&mut outbox, false)?;
        let before = outbox.entries.len();
        outbox.entries.retain(|e| e.event.id != id);
        if outbox.entries.len() != before {
            self.save_outbox_locked(&outbox)?;
        }
        Ok(())
    }
}

fn identity_entry_key(publisher: &str, source_id: &str) -> String {
    format!("{}:{}:{}", publisher.len(), publisher, source_id)
}

fn sanitize_component(raw: &str) -> String {
    raw.chars()
        .take(40)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn feed_scope_file_stem(key: &FeedKey) -> String {
    let mut h = Sha256::new();
    h.update(key.publisher.as_bytes());
    h.update([0u8]);
    h.update(key.feed.as_bytes());
    let digest = hex::encode(h.finalize());
    format!(
        "{}--{}--{}",
        sanitize_component(&key.publisher),
        sanitize_component(&key.feed),
        &digest[..12]
    )
}

fn single_scope_file_stem(value: &str) -> String {
    let digest = hex::encode(Sha256::digest(value.as_bytes()));
    format!("{}--{}", sanitize_component(value), &digest[..12])
}

fn map_storage_err(err: StorageError) -> BackendError {
    match err {
        StorageError::TooLarge { .. } => BackendError::LimitExceeded,
        StorageError::Json { .. } => BackendError::Corrupt,
        StorageError::UnsupportedVersion { .. } | StorageError::LegacyLayout { .. } => {
            BackendError::UnsupportedVersion
        }
        StorageError::AtomicWrite(AtomicWriteError::DirSyncAfterRename { .. }) => {
            BackendError::CommitUnknown
        }
        StorageError::AtomicWrite(AtomicWriteError::BeforeCommit { .. }) => {
            BackendError::NotCommitted
        }
        StorageError::Io { .. } | StorageError::Busy { .. } => BackendError::Unavailable,
    }
}

fn map_write_err(err: StorageError) -> BackendError {
    match err {
        StorageError::TooLarge { .. } => BackendError::LimitExceeded,
        StorageError::AtomicWrite(AtomicWriteError::DirSyncAfterRename { .. }) => {
            BackendError::CommitUnknown
        }
        StorageError::AtomicWrite(AtomicWriteError::BeforeCommit { .. }) => {
            BackendError::NotCommitted
        }
        StorageError::Json { .. } => BackendError::Corrupt,
        StorageError::UnsupportedVersion { .. } | StorageError::LegacyLayout { .. } => {
            BackendError::UnsupportedVersion
        }
        StorageError::Io { .. } | StorageError::Busy { .. } => BackendError::NotCommitted,
    }
}

fn map_audit_storage_err(err: StorageError) -> AuditError {
    match err {
        StorageError::TooLarge { .. } => AuditError::Full,
        StorageError::Json { .. } => AuditError::Corrupt,
        StorageError::UnsupportedVersion { .. } | StorageError::LegacyLayout { .. } => {
            AuditError::Unsupported
        }
        StorageError::Io { .. } | StorageError::AtomicWrite(_) | StorageError::Busy { .. } => {
            AuditError::PersistenceFailed
        }
    }
}
