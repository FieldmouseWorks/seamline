//! `seamline six` CLI subcommands (`check`, `adapt`, `serve`, `push`, `pull`,
//! `eido`, `retention`).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use seamline_check::six::{self, DEFAULT_MAX_FEED_BYTES, SixReport};
use seamline_map::six::{SourceRosterBatch, adapt_source_incident, adapt_source_roster_batch};
use seamline_map::{Mapping, SourceIncident};
use seamline_six::config::{DirectSource, StorageBackendKind, validate_slug};
use seamline_six::http::{
    ExchangeStore, FetchDetailResponse, FetchFeedOptions, FetchFeedResponse, PutPrecondition,
    SixClient, SixServer,
};
use seamline_six::storage::{
    ExchangeBackend, FsStore, IdentityReader, ProcessLock, PublishedBundleReader, PublisherBackend,
    ReadOnlyIdentityHandle, ReadOnlyPublishedHandle, ReceiverBackend, StorageError,
    atomic_write_bytes, read_bounded_file,
};
use seamline_six::{
    ApplyOutcome, AuditEvent, AuditFamily, AuditManager, AuditOperation, AuditOutbox, AuditOutcome,
    AuditSink, AuthorizedIncident, CommitAudit, Discipline, DurableReceiver, FeedConfig, FeedKey,
    FeedKind, IncidentDetail, IncidentFeed, IncidentKey, JsonlAuditSink, NullAuditSink,
    PublisherStore, PurgeRole, ReceiverEngine, ServerMode, SixConfig, SourceMode,
    detail_contains_prohibited_withheld_content, detail_exceeds_roster_ceiling,
    parse_incident_detail, parse_incident_feed,
};
use seamline_six_eido::{
    DirectEidoResolver, Fidelity, compile_incident, issue_or_lookup_tracking_id,
};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;

use crate::OutputFormat;

#[derive(Subcommand)]
pub(crate) enum SixAction {
    /// Independently validate SIX v0.1 JSON documents against Draft 2020-12 schemas and US registries
    Check {
        /// File path(s) to check, or '-' to read one document from stdin
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Output format: human-readable text or machine-readable JSON
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Adapt a SourceIncident snapshot (or explicit --roster batch) into a policy-projected SIX v0.1 feed
    Adapt(AdaptArgs),
    /// Run a TLS 1.3 mTLS SIX v0.1 HTTP server (direct publisher or hosted exchange mode)
    Serve {
        /// Path to the strict TOML configuration file
        #[arg(long)]
        config: PathBuf,
    },
    /// Push a validated SIX v0.1 feed (file or managed published bundle) via conditional PUT
    Push(PushArgs),
    /// Pull a SIX v0.1 feed (or single incident detail) over TLS 1.3 mTLS and reconcile durable state
    Pull(PullArgs),
    /// Conditionally compile one authorized SIX v0.1 incident into a validated NENA EIDO 1.0 document
    Eido(EidoArgs),
    /// Run deterministic retention sweeps or explicit scoped administrative purges
    Retention {
        #[command(subcommand)]
        action: RetentionAction,
    },
}

#[derive(Subcommand)]
pub(crate) enum RetentionAction {
    /// Run a deterministic retention sweep (closed retention, observation aging, exchange TTL tombstones)
    Sweep(SweepArgs),
    /// Plan or apply a scoped administrative purge while preserving ordering/replay watermarks
    Purge(PurgeArgs),
}

#[derive(Args)]
pub(crate) struct AdaptArgs {
    /// Input JSON file (SourceIncident snapshot, or SourceRosterBatch when --roster is set)
    input: PathBuf,
    /// Path to the strict TOML configuration file
    #[arg(long)]
    config: PathBuf,
    /// Configured feed slug to publish
    #[arg(long)]
    feed: String,
    /// Optional output path for an atomic SIX v0.1 feed JSON export (omit for managed storage publication)
    #[arg(long)]
    out: Option<PathBuf>,
    /// Stable caller-assigned incident lifetime key (required in observation mode)
    #[arg(long, conflicts_with = "roster", requires = "source_revision")]
    source_id: Option<String>,
    /// Monotonically increasing source incident revision >= 1 (required in observation mode)
    #[arg(long, conflicts_with = "roster", requires = "source_id")]
    source_revision: Option<i64>,
    /// Treat INPUT as an explicit complete roster batch envelope (mode=roster, coverage=complete)
    #[arg(long, conflicts_with_all = ["source_id", "source_revision"])]
    roster: bool,
    /// Durably stage a fresh generation UUID with sequence=0 before emitting
    #[arg(long)]
    new_generation: bool,
}

#[derive(Args)]
pub(crate) struct PushArgs {
    /// Validated SIX v0.1 feed file to send via PUT (omit to send the managed committed publication)
    file: Option<PathBuf>,
    /// Path to the strict TOML configuration file
    #[arg(long)]
    config: PathBuf,
    /// Target feed slug on the remote exchange
    #[arg(long)]
    feed: String,
    /// Initial feed creation (sends If-None-Match: *)
    #[arg(long, conflicts_with = "if_match")]
    create: bool,
    /// Conditional replacement against the current strong identity ETag
    #[arg(long, conflicts_with = "create")]
    if_match: Option<String>,
    /// Local operator safeguard confirming a staged sequence-0 generation reset (requires --if-match)
    #[arg(long, requires = "if_match", conflicts_with = "create")]
    reset_generation: bool,
}

#[derive(Args)]
pub(crate) struct PullArgs {
    /// Path to the strict TOML configuration file
    #[arg(long)]
    config: PathBuf,
    /// Target feed slug to fetch
    #[arg(long)]
    feed: String,
    /// Continuously poll (or long-poll when supported) until Ctrl-C
    #[arg(long, conflicts_with = "incident")]
    watch: bool,
    /// Optional RFC 7240 `Prefer: wait=<N>` long-poll wait seconds in --watch mode
    #[arg(long, conflicts_with = "incident")]
    wait: Option<u64>,
    /// Fetch a single incident detail document (requires server detail capability)
    #[arg(long, conflicts_with = "watch")]
    incident: Option<String>,
    /// Request uncompressed identity bytes (exposes strong identity ETag for publication recovery)
    #[arg(long)]
    identity: bool,
    /// Output format: human-readable text or machine-readable JSON
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Args)]
pub(crate) struct EidoArgs {
    /// Path to the strict TOML configuration file
    #[arg(long)]
    config: PathBuf,
    /// Configured feed slug containing the authorized incident
    #[arg(long)]
    feed: String,
    /// Canonical SIX incident identifier to compile
    #[arg(long)]
    incident: String,
    /// Output path for the atomically written validated EIDO 1.0 JSON file
    #[arg(long)]
    out: PathBuf,
    /// Output format for the separate fidelity/diagnostic report
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Args)]
pub(crate) struct SweepArgs {
    /// Path to the strict TOML configuration file
    #[arg(long)]
    config: PathBuf,
    /// Optional specific feed slug to sweep (defaults to all configured feeds)
    #[arg(long)]
    feed: Option<String>,
    /// Preview sweep counts without mutating durable state
    #[arg(long)]
    dry_run: bool,
    /// Output format: human-readable text or machine-readable JSON
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum CliPurgeRole {
    Receiver,
    Publisher,
    Exchange,
}

impl From<CliPurgeRole> for PurgeRole {
    fn from(value: CliPurgeRole) -> Self {
        match value {
            CliPurgeRole::Receiver => PurgeRole::Receiver,
            CliPurgeRole::Publisher => PurgeRole::Publisher,
            CliPurgeRole::Exchange => PurgeRole::Exchange,
        }
    }
}

#[derive(Args)]
pub(crate) struct PurgeArgs {
    /// Path to the strict TOML configuration file
    #[arg(long)]
    config: PathBuf,
    /// Configured feed slug to purge
    #[arg(long)]
    feed: String,
    /// Target durable store role
    #[arg(long, value_enum)]
    role: CliPurgeRole,
    /// Optional single incident ID to purge (receiver role only)
    #[arg(long)]
    incident: Option<String>,
    /// Include aged observations when purging receiver state
    #[arg(long)]
    include_aged_observations: bool,
    /// Execute destructive purge (omitting --apply outputs a dry-run plan only)
    #[arg(long)]
    apply: bool,
    /// Output format: human-readable text or machine-readable JSON
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

struct StorageHandles {
    receiver: Arc<dyn ReceiverBackend>,
    publisher: Arc<dyn PublisherBackend>,
    published_reader: Arc<dyn PublishedBundleReader>,
    identity_reader: Arc<dyn IdentityReader>,
    exchange: Arc<dyn ExchangeBackend>,
    audit: Arc<AuditManager>,
    exchange_lock_dir: PathBuf,
}

fn acquire_exchange_owner_lock(lock_dir: &Path) -> Result<ProcessLock> {
    match ProcessLock::try_acquire_named(lock_dir, "exchange-live-owner") {
        Ok(lock) => Ok(lock),
        Err(StorageError::Busy { .. }) => bail!(
            "exchange store is actively owned by a running server; stop the server before running offline exchange retention or purge"
        ),
        Err(err) => Err(anyhow::Error::from(err)),
    }
}

fn open_storage_handles(cfg: &SixConfig) -> Result<StorageHandles> {
    let limits = cfg.audit.outbox_limits();

    struct BackendSet {
        receiver: Arc<dyn ReceiverBackend>,
        publisher: Arc<dyn PublisherBackend>,
        published_reader: Arc<dyn PublishedBundleReader>,
        identity_reader: Arc<dyn IdentityReader>,
        exchange: Arc<dyn ExchangeBackend>,
        outbox: Arc<dyn AuditOutbox>,
        exchange_lock_dir: PathBuf,
    }

    let set = match cfg.storage.backend {
        StorageBackendKind::Fs => {
            let state_dir = cfg.require_state_dir()?;
            let fs = Arc::new(FsStore::open_with_audit_limits(state_dir, limits)?);
            let reader: Arc<dyn PublishedBundleReader> =
                Arc::new(ReadOnlyPublishedHandle::new(fs.clone()));
            let id_reader: Arc<dyn IdentityReader> =
                Arc::new(ReadOnlyIdentityHandle::new(fs.clone()));
            BackendSet {
                receiver: fs.clone(),
                publisher: fs.clone(),
                published_reader: reader,
                identity_reader: id_reader,
                exchange: fs.clone(),
                outbox: fs,
                exchange_lock_dir: state_dir.join("locks"),
            }
        }
        StorageBackendKind::Sqlite => {
            #[cfg(feature = "sqlite")]
            {
                let path = cfg
                    .storage
                    .path
                    .as_deref()
                    .context("storage.path is required when storage.backend = \"sqlite\"")?;
                let sql = Arc::new(
                    seamline_six_sqlite::SqliteStore::open_with_audit_limits(path, limits)
                        .map_err(|e| anyhow::anyhow!("cannot open SQLite store: {e}"))?,
                );
                let reader: Arc<dyn PublishedBundleReader> =
                    Arc::new(ReadOnlyPublishedHandle::new(sql.clone()));
                let id_reader: Arc<dyn IdentityReader> =
                    Arc::new(ReadOnlyIdentityHandle::new(sql.clone()));
                let lock_dir = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf();
                BackendSet {
                    receiver: sql.clone(),
                    publisher: sql.clone(),
                    published_reader: reader,
                    identity_reader: id_reader,
                    exchange: sql.clone(),
                    outbox: sql,
                    exchange_lock_dir: lock_dir,
                }
            }
            #[cfg(not(feature = "sqlite"))]
            {
                bail!(
                    "storage.backend = \"sqlite\" requires building seamline-cli with `--features sqlite` (no silent fallback to filesystem)"
                );
            }
        }
    };
    let BackendSet {
        receiver,
        publisher,
        published_reader,
        identity_reader,
        exchange,
        outbox,
        exchange_lock_dir,
    } = set;

    let (outbox_opt, sink): (Option<Arc<dyn AuditOutbox>>, Arc<dyn AuditSink>) =
        match &cfg.audit.journal {
            Some(path) => (
                Some(outbox),
                Arc::new(JsonlAuditSink::open(path).map_err(|e| {
                    anyhow::anyhow!("cannot open audit journal {}: {e}", path.display())
                })?),
            ),
            // Never attach a no-op sink to an existing durable outbox; doing so
            // would silently acknowledge and discard queued required audit events.
            None => (None, Arc::new(NullAuditSink)),
        };
    let audit = Arc::new(
        AuditManager::new(cfg.audit.mode, outbox_opt, sink)
            .map_err(|e| anyhow::anyhow!("invalid audit configuration: {e}"))?,
    );

    Ok(StorageHandles {
        receiver,
        publisher,
        published_reader,
        identity_reader,
        exchange,
        audit,
        exchange_lock_dir,
    })
}

#[derive(Serialize)]
struct SixCheckJsonOutput {
    passed: bool,
    files: Vec<SixCheckFileJson>,
}

#[derive(Serialize)]
struct SixCheckFileJson {
    file: String,
    bytes: usize,
    passed: bool,
    report: SixReport,
}

pub(crate) fn run_six(action: SixAction) -> Result<bool> {
    match action {
        SixAction::Check { files, format } => run_check(&files, format),
        SixAction::Adapt(args) => run_adapt(args),
        SixAction::Serve { config } => run_serve(&config),
        SixAction::Push(args) => run_push(args),
        SixAction::Pull(args) => run_pull(args),
        SixAction::Eido(args) => run_eido(args),
        SixAction::Retention { action } => match action {
            RetentionAction::Sweep(args) => run_retention_sweep(args),
            RetentionAction::Purge(args) => run_retention_purge(args),
        },
    }
}

fn read_input_bytes(path: &Path) -> Result<(String, Vec<u8>)> {
    let cap = (DEFAULT_MAX_FEED_BYTES as u64).saturating_add(1);
    if path == Path::new("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .take(cap)
            .read_to_end(&mut buf)
            .context("failed reading SIX document from stdin")?;
        return Ok(("<stdin>".to_owned(), buf));
    }
    let file =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok((path.display().to_string(), buf))
}

fn run_check(files: &[PathBuf], format: OutputFormat) -> Result<bool> {
    let mut all_passed = true;
    let mut json_files = Vec::new();

    for path in files {
        let (label, bytes) = read_input_bytes(path)?;
        let report = if bytes.len() > DEFAULT_MAX_FEED_BYTES {
            SixReport {
                kind: None,
                bytes: Some(bytes.len()),
                schema_errors: vec![format!(
                    "document exceeds SIX v0.1 maximum feed ceiling of {DEFAULT_MAX_FEED_BYTES} bytes"
                )],
                registry_errors: Vec::new(),
                unverified_registries: Vec::new(),
            }
        } else {
            let val: Value =
                serde_json::from_slice(&bytes).with_context(|| format!("{label}: invalid JSON"))?;
            six::check_bytes(bytes.len(), &val)
        };
        let passed = report.passed();
        all_passed &= passed;

        if format == OutputFormat::Text {
            println!("{label}: {}", if passed { "PASS" } else { "FAIL" });
            print!("{}", report.render());
        } else {
            json_files.push(SixCheckFileJson {
                file: label,
                bytes: bytes.len(),
                passed,
                report,
            });
        }
    }

    if format == OutputFormat::Json {
        let out = SixCheckJsonOutput {
            passed: all_passed,
            files: json_files,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    }

    Ok(all_passed)
}

fn run_adapt(args: AdaptArgs) -> Result<bool> {
    if !args.roster && (args.source_id.is_none() || args.source_revision.is_none()) {
        bail!("adapt requires either (--source-id <ID> --source-revision <N>) or --roster");
    }

    struct DrainOnDrop(Arc<AuditManager>);
    impl Drop for DrainOnDrop {
        fn drop(&mut self) {
            let _ = self.0.drain_all(64);
        }
    }

    let cfg = SixConfig::load(&args.config)?;
    let handles = open_storage_handles(&cfg)?;
    // Drain any previously queued events on startup AND unconditionally on exit
    // (including failure exits) so tight outbox limits do not wedge retries.
    let _ = handles.audit.drain_all(64);
    let _drain_guard = DrainOnDrop(handles.audit.clone());
    let mapping_path = cfg
        .mapping
        .as_deref()
        .context("mapping path is required in config for `seamline six adapt`")?;
    let mapping_text = std::fs::read_to_string(mapping_path)
        .with_context(|| format!("cannot read mapping {}", mapping_path.display()))?;
    let mapping = Mapping::from_toml(&mapping_text)
        .with_context(|| format!("invalid mapping {}", mapping_path.display()))?;

    validate_slug(&args.feed)?;
    let feed_cfg = cfg.feed(&args.feed)?.clone();
    if let Some(configured_mode) = feed_cfg.mode {
        let requested_mode = if args.roster {
            SourceMode::Roster
        } else {
            SourceMode::Observations
        };
        if configured_mode != requested_mode {
            bail!(
                "feeds.{}.mode is configured as {:?}, incompatible with {:?}",
                args.feed,
                configured_mode,
                requested_mode
            );
        }
    }
    let mut store = PublisherStore::with_backend(
        handles.publisher,
        &feed_cfg.publisher,
        &feed_cfg.agency,
        &args.feed,
        Some(handles.audit.clone()),
    )?;
    if args.new_generation {
        let new_gen = store.stage_new_generation()?;
        let _ = handles.audit.drain_all(64);
        eprintln!("staged new generation {new_gen} (next sequence = 0)");
    }

    let input_bytes = read_bounded_file(&args.input, DEFAULT_MAX_FEED_BYTES)?;
    let now = OffsetDateTime::now_utc();

    let result = if args.roster {
        let batch: SourceRosterBatch = serde_json::from_slice(&input_bytes)
            .with_context(|| format!("invalid roster batch JSON in {}", args.input.display()))?;
        let (canonical_batch, diags) =
            adapt_source_roster_batch(&batch, &mapping).map_err(anyhow::Error::msg)?;
        for d in diags {
            eprintln!("diagnostic: {d}");
        }
        store.publish_roster_batch(
            canonical_batch,
            &feed_cfg.policy,
            now,
            args.out.as_deref(),
            feed_cfg.details_dir.as_deref(),
        )?
    } else {
        let source_id = args.source_id.expect("validated above");
        let source_revision = args.source_revision.expect("validated above");
        let source: SourceIncident = serde_json::from_slice(&input_bytes)
            .with_context(|| format!("invalid SourceIncident JSON in {}", args.input.display()))?;
        let adapted =
            adapt_source_incident(source_id, source_revision, &source, &mapping, None, None);
        for d in adapted.diagnostics {
            eprintln!("diagnostic: {d}");
        }
        store.publish_observation(
            adapted.canonical,
            &feed_cfg.policy,
            now,
            args.out.as_deref(),
            feed_cfg.details_dir.as_deref(),
        )?
    };
    let _ = handles.audit.drain_all(64);

    let dest = args
        .out
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "<managed-storage>".to_owned());
    println!(
        "published feed={} generation={} sequence={} incidents={} -> {}",
        result.feed.feed,
        result.feed.generation,
        result.feed.sequence,
        result.feed.incidents.len(),
        dest
    );
    Ok(true)
}

fn run_serve(config_path: &Path) -> Result<bool> {
    let cfg = SixConfig::load(config_path)?;
    let srv_cfg = cfg.require_server()?.clone();
    let ret_policy = cfg.effective_retention_policy();
    let sweep_secs = ret_policy.sweep_seconds.max(1);
    let feed_names: Vec<String> = cfg.feeds.keys().cloned().collect();

    let has_eido_feeds =
        srv_cfg.mode == ServerMode::Direct && cfg.feeds.values().any(|f| f.eido.enabled);
    let has_storage_path = cfg.state_dir.is_some() || cfg.storage.path.is_some();
    let needs_storage = srv_cfg.mode == ServerMode::Exchange
        || cfg
            .feeds
            .values()
            .any(|f| f.direct_source == DirectSource::Published)
        || cfg.audit.journal.is_some()
        || (has_eido_feeds && has_storage_path);
    let handles = if needs_storage {
        Some(open_storage_handles(&cfg)?)
    } else {
        None
    };

    // Build optional Direct-mode EIDO resolver if any feed enables EIDO export,
    // attaching a strictly read-only `IdentityReader` so tracking URNs issued
    // via `seamline six eido` resolve over HTTP GET without ever allocating.
    let eido_resolver = if has_eido_feeds {
        let mut bindings = BTreeMap::new();
        for (slug, feed_cfg) in &cfg.feeds {
            if !feed_cfg.eido.enabled {
                continue;
            }
            let profile_path = feed_cfg
                .eido
                .profile
                .as_deref()
                .with_context(|| format!("feeds.{slug}.eido.profile missing"))?;
            let schema_path = feed_cfg
                .eido
                .schema
                .as_deref()
                .with_context(|| format!("feeds.{slug}.eido.schema missing"))?;
            let mut binding = DirectEidoResolver::load_binding(
                profile_path,
                schema_path,
                feed_cfg.eido.require_crew_agents,
                feed_cfg.eido.compatibility_advisory,
            )?;
            if let Some(h) = &handles {
                binding = binding.with_identity_reader(h.identity_reader.clone());
            }
            bindings.insert(slug.clone(), binding);
        }
        Some(Arc::new(DirectEidoResolver::new(bindings)))
    } else {
        None
    };

    let cfg_path_owned = config_path.to_path_buf();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;

    rt.block_on(async move {
        let mut builder = SixServer::builder(cfg.clone());
        let audit_for_drain = handles.as_ref().map(|h| h.audit.clone());
        if let Some(h) = handles {
            if srv_cfg.mode == ServerMode::Exchange {
                let owner_lock = acquire_exchange_owner_lock(&h.exchange_lock_dir)?;
                let ex = ExchangeStore::with_backend(h.exchange, &cfg, Some(h.audit.clone()))?
                    .with_exclusive_lock(owner_lock);
                builder = builder.with_exchange(Arc::new(ex));
            } else {
                builder = builder.with_published_reader(h.published_reader);
            }
            builder = builder.with_audit(h.audit);
        }
        if let Some(resolver) = eido_resolver {
            builder = builder.with_eido(resolver);
        }

        let server = builder.bind().await?;
        let addr = server.local_addr();
        let reload_handle = server.reload_handle();
        let exchange_ref = server.exchange();

        // Startup retention sweep BEFORE serving recovered Exchange payloads.
        if let Some(ex) = &exchange_ref {
            ex.sweep(OffsetDateTime::now_utc(), &ret_policy, false)
                .await
                .context("startup Exchange retention sweep failed")?;
        }

        // Background retention sweeper & audit drainer.
        let (bg_stop_tx, mut bg_stop_rx) = tokio::sync::watch::channel(false);
        let bg_handle = tokio::spawn(async move {
            let mut sweep_tick = tokio::time::interval(Duration::from_secs(sweep_secs));
            let mut audit_tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = bg_stop_rx.changed() => break,
                    _ = sweep_tick.tick() => {
                        if let Some(ex) = &exchange_ref
                            && let Err(err) = ex.sweep(OffsetDateTime::now_utc(), &ret_policy, false).await
                        {
                            eprintln!(
                                "ERROR: periodic Exchange retention sweep failed (expired payload suppressed; operator recovery required): {err}"
                            );
                        }
                    }
                    _ = audit_tick.tick() => {
                        if let Some(am) = &audit_for_drain {
                            let am_bg = am.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = am_bg.drain_once(64);
                            })
                            .await;
                        }
                    }
                }
            }
        });

        // Unix SIGHUP atomic PEM + grant reload handler.
        #[cfg(unix)]
        let sighup_handle = {
            let mut stop_rx = bg_stop_tx.subscribe();
            let rh = reload_handle.clone();
            let path = cfg_path_owned.clone();
            tokio::spawn(async move {
                if let Ok(mut sig) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                {
                    loop {
                        tokio::select! {
                            _ = stop_rx.changed() => break,
                            _ = sig.recv() => {
                                let rh_bg = rh.clone();
                                let path_bg = path.clone();
                                match tokio::task::spawn_blocking(move || rh_bg.reload_from_config_file(&path_bg)).await {
                                    Ok(Ok(epoch)) => eprintln!("reloaded TLS credentials and feed grants (auth epoch {epoch})"),
                                    Ok(Err(err)) => eprintln!("reload failed (previous valid state preserved): {err}"),
                                    Err(err) => eprintln!("reload worker failed (previous valid state preserved): {err}"),
                                }
                            }
                        }
                    }
                }
            })
        };

        println!(
            "Serving SIX v0.1 ({:?}) over TLS 1.3 mTLS on https://{addr} (feeds: {})",
            srv_cfg.mode,
            if feed_names.is_empty() {
                "<none>".to_owned()
            } else {
                feed_names.join(", ")
            }
        );

        server
            .serve(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;

        let _ = bg_stop_tx.send(true);
        let _ = bg_handle.await;
        #[cfg(unix)]
        let _ = sighup_handle.await;
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(true)
}

fn run_push(args: PushArgs) -> Result<bool> {
    validate_slug(&args.feed)?;
    let precondition = match (args.create, args.if_match) {
        (true, None) => PutPrecondition::Create,
        (false, Some(etag)) => PutPrecondition::IfMatch(etag),
        _ => bail!("push requires exactly one of --create or --if-match <ETAG>"),
    };

    let cfg = SixConfig::load(&args.config)?;
    let remote = cfg.require_remote()?.to_owned();
    let tls = cfg.require_tls()?.clone();
    let feed_cfg = cfg.feeds.get(&args.feed).cloned();
    let policy = feed_cfg.as_ref().map(|f| f.policy.clone());

    let raw_bytes = match &args.file {
        Some(path) => read_bounded_file(path, DEFAULT_MAX_FEED_BYTES)?,
        None => {
            let expected = feed_cfg.as_ref().with_context(|| {
                format!(
                    "feed {:?} must be configured in {} when pushing managed storage publication without a file",
                    args.feed,
                    args.config.display()
                )
            })?;
            let handles = open_storage_handles(&cfg)?;
            let bundle = handles
                .published_reader
                .published(&FeedKey::new(&expected.publisher, &args.feed))
                .map_err(|e| anyhow::anyhow!("failed loading managed published bundle: {e}"))?
                .with_context(|| {
                    format!(
                        "no managed publication committed for feed {:?}; run `seamline six adapt` first",
                        args.feed
                    )
                })?;
            bundle.feed_bytes
        }
    };

    if let Some(expected) = &feed_cfg {
        let probe: Value = serde_json::from_slice(&raw_bytes).context("invalid JSON feed bytes")?;
        let actual_kind = match probe.get("kind").and_then(Value::as_str) {
            Some("resources") => Some(FeedKind::Resources),
            Some("incidents") => Some(FeedKind::Incidents),
            _ => None,
        };
        if probe.get("publisher").and_then(Value::as_str) != Some(expected.publisher.as_str())
            || probe.get("agency").and_then(Value::as_str) != Some(expected.agency.as_str())
            || actual_kind != Some(expected.kind)
        {
            bail!(
                "local feed identity/kind does not match configured feeds.{} ({}/{}/{:?})",
                args.feed,
                expected.publisher,
                expected.agency,
                expected.kind
            );
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;

    let pushed = rt.block_on(async move {
        let client = SixClient::new(remote, &tls)?;
        client
            .push_feed(
                &args.feed,
                &raw_bytes,
                precondition,
                args.reset_generation,
                policy.as_ref(),
            )
            .await
            .map_err(anyhow::Error::from)
    })?;

    // Print the returned quoted strong ETag to stdout for shell scripting.
    println!("{}", pushed.etag);
    Ok(true)
}

fn run_pull(args: PullArgs) -> Result<bool> {
    validate_slug(&args.feed)?;
    let cfg = SixConfig::load(&args.config)?;
    let handles = open_storage_handles(&cfg)?;
    let remote = cfg.require_remote()?.to_owned();
    let tls = cfg.require_tls()?.clone();
    let poll_secs = cfg.receiver.poll_seconds.max(1);
    let receiver_cfg = cfg.receiver.clone();
    let ret_policy = cfg.effective_retention_policy();
    let expected_feed = cfg.feed(&args.feed)?.clone();
    let home_agency = expected_feed.agency.clone();
    let feed_key = FeedKey::new(&expected_feed.publisher, &args.feed);

    let mut durable = DurableReceiver::open(
        handles.receiver,
        feed_key.clone(),
        receiver_cfg.clone(),
        Some(handles.audit.clone()),
    )
    .map_err(|e| anyhow::anyhow!("cannot load durable receiver state: {e}"))?;

    // Startup retention sweep before processing incoming feeds (surface errors loudly).
    durable
        .sweep(OffsetDateTime::now_utc(), &ret_policy, false)
        .map_err(|e| anyhow::anyhow!("startup receiver retention sweep failed: {e}"))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;

    rt.block_on(async move {
        let client = SixClient::new(remote, &tls)?;

        if let Some(inc_id) = args.incident {
            if expected_feed.kind != FeedKind::Incidents {
                bail!(
                    "feed {:?} is configured as kind={:?}, not incidents",
                    args.feed,
                    expected_feed.kind
                );
            }
            let disc = client.fetch_discovery().await?;
            let detail_enabled = disc
                .capabilities
                .as_ref()
                .and_then(|c| c.detail)
                .unwrap_or(false);
            if !detail_enabled {
                bail!("remote server does not advertise detail capability (capabilities.detail != true)");
            }
            match client.fetch_detail(&args.feed, &inc_id, None).await? {
                FetchDetailResponse::Ok { etag, detail, .. } => {
                    let detail = *detail;
                    if detail.publisher != expected_feed.publisher {
                        bail!(
                            "detail publisher {:?} does not match configured feeds.{}.publisher {:?}",
                            detail.publisher,
                            args.feed,
                            expected_feed.publisher
                        );
                    }
                    let key = IncidentKey::new(&detail.publisher, &detail.feed, &detail.id);
                    let now = OffsetDateTime::now_utc();
                    let outcome = durable
                        .apply_detail(detail, now)
                        .map_err(|e| anyhow::anyhow!("durable receiver commit failed: {e}"))?;
                    let _ = handles.audit.drain_all(64);
                    if outcome != ApplyOutcome::Applied {
                        bail!(
                            "detail {}/{inc_id} was not accepted by receiver reconciliation: {outcome:?}",
                            args.feed
                        );
                    }
                    let accepted = durable
                        .engine()
                        .detail(&key)
                        .context("accepted detail projection unavailable")?;
                    if args.format == OutputFormat::Json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "etag": etag,
                                "outcome": outcome,
                                "detail": accepted,
                            }))?
                        );
                    } else {
                        println!(
                            "detail {}/{inc_id}: rev={} detailRev={} timeline={} outcome={outcome:?}",
                            args.feed,
                            accepted.revision,
                            accepted.detail_revision,
                            accepted.timeline.len()
                        );
                    }
                }
                FetchDetailResponse::NotModified { .. } => {
                    bail!(
                        "server returned unsolicited HTTP 304 Not Modified for detail {}/{inc_id}",
                        args.feed
                    );
                }
            }
            return Ok::<(), anyhow::Error>(());
        }

        // Discover optional Exchange `Prefer: wait` support in --watch mode.
        let mut watch_wait_secs: Option<u64> = None;
        if args.watch {
            let max_safe_wait = u64::try_from((receiver_cfg.stale_seconds - 5).max(1)).unwrap_or(1);
            if let Ok(disc) = client.fetch_discovery().await
                && disc
                    .capabilities
                    .as_ref()
                    .and_then(|c| c.long_poll)
                    .unwrap_or(false)
            {
                let srv_max = disc
                    .capabilities
                    .as_ref()
                    .and_then(|c| c.max_wait_seconds)
                    .map(u64::from)
                    .unwrap_or(30);
                let desired = args.wait.unwrap_or(20);
                let clamped = desired.min(srv_max).min(max_safe_wait);
                if clamped > 0 {
                    watch_wait_secs = Some(clamped);
                }
            } else if let Some(explicit) = args.wait
                && explicit > 0
            {
                watch_wait_secs = Some(explicit.min(max_safe_wait));
            }
        }

        let mut last_etag: Option<String> = None;
        let mut last_kind: FeedKind = expected_feed.kind;
        let mut consecutive_failures: u32 = 0;

        // Independent periodic retention sweep timer that continues firing even
        // while a `Prefer: wait` long-poll request or backoff sleep is active.
        let sweep_period = Duration::from_secs(ret_policy.sweep_seconds.max(1));
        let mut sweep_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + sweep_period,
            sweep_period,
        );
        sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        'watch_loop: loop {
            // Only send Prefer: wait once we hold a concrete ETag from a previous accepted feed.
            let prefer_wait = if args.watch && last_etag.is_some() {
                watch_wait_secs
            } else {
                None
            };

            let fetch_res = {
                let fetch_fut = client.fetch_feed_with_options(
                    &args.feed,
                    FetchFeedOptions {
                        if_none_match: last_etag.as_deref(),
                        prefer_identity: args.identity,
                        prefer_wait_seconds: prefer_wait,
                    },
                );
                tokio::pin!(fetch_fut);

                if args.watch {
                    loop {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => break 'watch_loop,
                            _ = sweep_tick.tick() => {
                                durable
                                    .sweep(OffsetDateTime::now_utc(), &ret_policy, false)
                                    .map_err(|e| anyhow::anyhow!("periodic receiver retention sweep failed: {e}"))?;
                                let _ = handles.audit.drain_once(64);
                            }
                            r = &mut fetch_fut => break r,
                        }
                    }
                } else {
                    fetch_fut.await
                }
            };

            let resp = match fetch_res {
                Ok(r) => {
                    consecutive_failures = 0;
                    r
                }
                Err(err) if args.watch => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    let backoff_secs = (1u64 << consecutive_failures.min(5)).min(30);
                    eprintln!(
                        "pull --watch fetch failed for feed {:?} (retry in {}s): {err}",
                        args.feed, backoff_secs
                    );
                    let sleep_until =
                        tokio::time::Instant::now() + Duration::from_secs(backoff_secs);
                    let sleep_fut = tokio::time::sleep_until(sleep_until);
                    tokio::pin!(sleep_fut);
                    loop {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => break 'watch_loop,
                            _ = sweep_tick.tick() => {
                                durable
                                    .sweep(OffsetDateTime::now_utc(), &ret_policy, false)
                                    .map_err(|e| anyhow::anyhow!("periodic receiver retention sweep failed: {e}"))?;
                                let _ = handles.audit.drain_once(64);
                            }
                            _ = &mut sleep_fut => break,
                        }
                    }
                    continue 'watch_loop;
                }
                Err(err) => return Err(err.into()),
            };

            // Record transport arrival timestamp AFTER response returns (Blueprint §6).
            let now = OffsetDateTime::now_utc();
            let honored_wait = resp.preference_applied().is_some();

            match resp {
                FetchFeedResponse::Incidents {
                    etag,
                    raw_json,
                    feed,
                    ..
                } => {
                    let feed = *feed;
                    if expected_feed.kind != FeedKind::Incidents
                        || feed.publisher != expected_feed.publisher
                        || feed.agency != expected_feed.agency
                    {
                        bail!(
                            "received incident feed ({}/{}) does not match configured feeds.{} ({}/{}/{:?})",
                            feed.publisher,
                            feed.agency,
                            args.feed,
                            expected_feed.publisher,
                            expected_feed.agency,
                            expected_feed.kind
                        );
                    }
                    let outcome = durable
                        .apply_feed(&raw_json, feed, now)
                        .map_err(|e| anyhow::anyhow!("durable receiver commit failed: {e}"))?;
                    durable
                        .sweep(now, &ret_policy, false)
                        .map_err(|e| anyhow::anyhow!("receiver retention sweep failed: {e}"))?;
                    let _ = handles.audit.drain_once(64);
                    if matches!(outcome, ApplyOutcome::Applied | ApplyOutcome::Duplicate) {
                        last_etag = etag.clone();
                        last_kind = FeedKind::Incidents;
                    }
                    render_pull_output(
                        durable.engine(),
                        now,
                        Some(&home_agency),
                        etag.as_deref(),
                        &outcome,
                        args.format,
                    )?;
                }
                FetchFeedResponse::Resources {
                    etag,
                    raw_json,
                    feed,
                    ..
                } => {
                    let feed = *feed;
                    if expected_feed.kind != FeedKind::Resources
                        || feed.publisher != expected_feed.publisher
                        || feed.agency != expected_feed.agency
                    {
                        bail!(
                            "received resource feed ({}/{}) does not match configured feeds.{} ({}/{}/{:?})",
                            feed.publisher,
                            feed.agency,
                            args.feed,
                            expected_feed.publisher,
                            expected_feed.agency,
                            expected_feed.kind
                        );
                    }
                    let outcome = durable
                        .apply_resource_feed(&raw_json, feed, now)
                        .map_err(|e| anyhow::anyhow!("durable receiver commit failed: {e}"))?;
                    let _ = handles.audit.drain_once(64);
                    if matches!(outcome, ApplyOutcome::Applied | ApplyOutcome::Duplicate) {
                        last_etag = etag.clone();
                        last_kind = FeedKind::Resources;
                    }
                    render_resource_pull_output(
                        durable.engine(),
                        etag.as_deref(),
                        &outcome,
                        args.format,
                    )?;
                }
                FetchFeedResponse::NotModified { etag, .. } => {
                    if last_etag.is_none() {
                        bail!(
                            "server returned unsolicited HTTP 304 Not Modified without a prior accepted ETag for feed {:?}",
                            args.feed
                        );
                    }
                    let outcome = durable
                        .record_not_modified(now)
                        .map_err(|e| anyhow::anyhow!("durable receiver sync failed: {e}"))?;
                    // Quiet 304-only feeds MUST still run deterministic retention sweeps!
                    durable
                        .sweep(now, &ret_policy, false)
                        .map_err(|e| anyhow::anyhow!("receiver retention sweep failed: {e}"))?;
                    let _ = handles.audit.drain_once(64);
                    let display_etag = etag.as_deref().or(last_etag.as_deref());
                    match last_kind {
                        FeedKind::Incidents => render_pull_output(
                            durable.engine(),
                            now,
                            Some(&home_agency),
                            display_etag,
                            &outcome,
                            args.format,
                        )?,
                        FeedKind::Resources => render_resource_pull_output(
                            durable.engine(),
                            display_etag,
                            &outcome,
                            args.format,
                        )?,
                    }
                }
            }

            if !args.watch {
                break;
            }
            // Skip ordinary poll sleep right after an honored Prefer: wait request.
            if !honored_wait {
                let sleep_fut = tokio::time::sleep(Duration::from_secs(poll_secs));
                tokio::pin!(sleep_fut);
                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => break 'watch_loop,
                        _ = sweep_tick.tick() => {
                            durable
                                .sweep(OffsetDateTime::now_utc(), &ret_policy, false)
                                .map_err(|e| anyhow::anyhow!("periodic receiver retention sweep failed: {e}"))?;
                            let _ = handles.audit.drain_once(64);
                        }
                        _ = &mut sleep_fut => break,
                    }
                }
            }
        }

        let _ = handles.audit.drain_all(64);
        Ok::<(), anyhow::Error>(())
    })?;

    Ok(true)
}

fn run_eido(args: EidoArgs) -> Result<bool> {
    validate_slug(&args.feed)?;
    let cfg = SixConfig::load(&args.config)?;
    let feed_cfg = cfg.feed(&args.feed)?.clone();
    if feed_cfg.kind != FeedKind::Incidents {
        bail!("feed {:?} is not an incident feed", args.feed);
    }

    let profile_path = feed_cfg
        .eido
        .profile
        .as_deref()
        .with_context(|| format!("feeds.{}.eido.profile is required", args.feed))?;
    let schema_path = feed_cfg
        .eido
        .schema
        .as_deref()
        .with_context(|| format!("feeds.{}.eido.schema is required", args.feed))?;
    let binding = DirectEidoResolver::load_binding(
        profile_path,
        schema_path,
        feed_cfg.eido.require_crew_agents,
        feed_cfg.eido.compatibility_advisory,
    )?;

    let (roster_feed, opt_detail, handles) =
        load_feed_and_detail_for_cli(&cfg, &args.feed, &feed_cfg, &args.incident)?;
    let roster_inc = roster_feed
        .incidents
        .iter()
        .find(|i| i.id == args.incident)
        .with_context(|| {
            format!(
                "incident {:?} not found in current authorized feed {:?}",
                args.incident, args.feed
            )
        })?;

    // Explicit CLI issuance honoring configured required/best-effort audit mode.
    let issued_urn = if roster_inc.tracking_id.is_none() && binding.profile.allow_identity_issuance
    {
        let h = handles.as_ref().with_context(
            || "EIDO tracking URN issuance requires configured state_dir or storage.path",
        )?;
        let ev = AuditEvent::new(
            OffsetDateTime::now_utc(),
            AuditFamily::Publication,
            AuditOperation::IdentityAllocated,
            AuditOutcome::Succeeded,
        )
        .with_principal("local-operator")
        .with_feed_scope(&roster_feed.publisher, &args.feed)
        .with_incident_id(&roster_inc.id)
        .with_count(1);
        let events = [ev];
        let commit_audit = h.audit.commit_audit(&events, false);
        let used_outbox = !matches!(commit_audit, CommitAudit::BestEffort);
        let (urn, newly_allocated) = issue_or_lookup_tracking_id(
            h.publisher.as_ref(),
            &binding.profile,
            &roster_feed.publisher,
            &roster_inc.id,
            commit_audit,
        )
        .map_err(|e| anyhow::anyhow!("failed reserving EIDO tracking URN: {e}"))?;
        if newly_allocated {
            h.audit
                .finish_committed_mutation(&events, used_outbox, false, 0);
            let _ = h.audit.drain_all(64);
        }
        Some(urn)
    } else {
        None
    };

    let auth = AuthorizedIncident {
        publisher: &roster_feed.publisher,
        agency: &roster_feed.agency,
        feed: &args.feed,
        published_at: roster_feed.published_at,
        registries: &roster_feed.registries,
        agencies: &roster_feed.agencies,
        feed_critical_extensions: &roster_feed.critical_extensions,
        incident: roster_inc,
        detail: opt_detail.as_ref(),
    };
    let result = compile_incident(
        &auth,
        &binding.profile,
        issued_urn.as_deref(),
        &binding.schema,
    );

    let succeeded = result.fidelity != Fidelity::Blocked && result.json_bytes.is_some();
    if let Some(bytes) = &result.json_bytes {
        atomic_write_bytes(&args.out, bytes, true)
            .with_context(|| format!("failed writing EIDO to {}", args.out.display()))?;
    }

    if args.format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "feed": args.feed,
                "incident": args.incident,
                "out": if succeeded { Some(args.out.display().to_string()) } else { None },
                "fidelity": result.fidelity,
                "subsetExact": result.subset_exact,
                "diagnostics": result.diagnostics,
            }))?
        );
    } else {
        println!(
            "eido {}/{}: fidelity={:?} subsetExact={} diagnostics={}",
            args.feed,
            args.incident,
            result.fidelity,
            result.subset_exact,
            result.diagnostics.len()
        );
        for d in &result.diagnostics {
            println!("  [{:?}] {:?} ({})", d.severity, d.code, d.path);
        }
        if succeeded {
            println!("wrote {}", args.out.display());
        }
    }

    Ok(succeeded)
}

fn load_feed_and_detail_for_cli(
    cfg: &SixConfig,
    slug: &str,
    feed_cfg: &FeedConfig,
    incident_id: &str,
) -> Result<(IncidentFeed, Option<IncidentDetail>, Option<StorageHandles>)> {
    let (feed_bytes, detail_bytes_opt, handles) = match feed_cfg.direct_source {
        DirectSource::File => {
            let feed_path = feed_cfg
                .file
                .as_deref()
                .with_context(|| format!("feeds.{slug}.file is required for direct_source=file"))?;
            let fb = read_bounded_file(feed_path, DEFAULT_MAX_FEED_BYTES)?;
            let db = match feed_cfg.details_dir.as_deref() {
                Some(dir) => {
                    let p = dir.join(format!("{incident_id}.json"));
                    match std::fs::read(&p) {
                        Ok(b) => Some(b),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e) => {
                            return Err(anyhow::Error::from(e))
                                .with_context(|| format!("cannot read detail {}", p.display()));
                        }
                    }
                }
                None => None,
            };
            let handles = if cfg.state_dir.is_some() || cfg.storage.path.is_some() {
                Some(open_storage_handles(cfg)?)
            } else {
                None
            };
            (fb, db, handles)
        }
        DirectSource::Published => {
            let handles = open_storage_handles(cfg)?;
            let bundle = handles
                .published_reader
                .published(&FeedKey::new(&feed_cfg.publisher, slug))
                .map_err(|e| anyhow::anyhow!("failed reading managed bundle: {e}"))?
                .with_context(|| format!("no committed publication found for feed {slug:?}"))?;
            let db = bundle.details.get(incident_id).map(|d| d.raw_bytes.clone());
            (bundle.feed_bytes, db, Some(handles))
        }
    };

    let (_, roster_feed) = parse_incident_feed(&feed_bytes)?;
    if roster_feed.publisher != feed_cfg.publisher
        || roster_feed.agency != feed_cfg.agency
        || roster_feed.feed != slug
    {
        bail!(
            "feed identity ({}/{}/{}) does not match configured feeds.{} ({}/{}/{})",
            roster_feed.publisher,
            roster_feed.agency,
            roster_feed.feed,
            slug,
            feed_cfg.publisher,
            feed_cfg.agency,
            slug
        );
    }
    feed_cfg.policy.verify_feed(&roster_feed)?;

    let bound_detail = match (
        roster_feed
            .incidents
            .iter()
            .find(|i| i.id == incident_id)
            .and_then(|i| i.detail_revision),
        detail_bytes_opt,
    ) {
        (Some(expected_drev), Some(dbytes)) => {
            let (_, det) = parse_incident_detail(&dbytes)?;
            feed_cfg.policy.verify_detail(&det)?;
            let roster_inc = roster_feed
                .incidents
                .iter()
                .find(|i| i.id == incident_id)
                .expect("found above");
            if detail_exceeds_roster_ceiling(roster_inc, &det) {
                bail!(
                    "detail for incident {incident_id:?} exceeds authorized roster disclosure ceiling"
                );
            }
            if detail_contains_prohibited_withheld_content(roster_inc, &det) {
                bail!(
                    "detail for incident {incident_id:?} contains content in a domain marked withheld"
                );
            }
            if det.publisher == roster_feed.publisher
                && det.feed == slug
                && det.id == incident_id
                && det.revision == roster_inc.revision
                && det.detail_revision == expected_drev
            {
                Some(det)
            } else {
                None
            }
        }
        _ => None,
    };

    Ok((roster_feed, bound_detail, handles))
}

fn run_retention_sweep(args: SweepArgs) -> Result<bool> {
    let cfg = SixConfig::load(&args.config)?;
    let handles = open_storage_handles(&cfg)?;
    let policy = cfg.effective_retention_policy();
    let now = OffsetDateTime::now_utc();

    let slugs: Vec<String> = match args.feed {
        Some(slug) => {
            validate_slug(&slug)?;
            let _ = cfg.feed(&slug)?;
            vec![slug]
        }
        None => cfg.feeds.keys().cloned().collect(),
    };

    let mut reports = Vec::new();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;

    for slug in &slugs {
        let feed_cfg = cfg.feed(slug)?;
        let fkey = FeedKey::new(&feed_cfg.publisher, slug);
        let mut recv = DurableReceiver::open(
            handles.receiver.clone(),
            fkey.clone(),
            cfg.receiver.clone(),
            Some(handles.audit.clone()),
        )
        .map_err(|e| anyhow::anyhow!("receiver sweep open failed: {e}"))?;
        let r_rep = recv
            .sweep(now, &policy, args.dry_run)
            .map_err(|e| anyhow::anyhow!("receiver sweep failed: {e}"))?;

        let mut pub_store = PublisherStore::with_backend(
            handles.publisher.clone(),
            &feed_cfg.publisher,
            &feed_cfg.agency,
            slug,
            Some(handles.audit.clone()),
        )?;
        let p_rep = pub_store.sweep(now, &policy, args.dry_run)?;

        reports.push(serde_json::json!({
            "feed": slug,
            "receiver": r_rep,
            "publisher": p_rep,
        }));
    }

    let exchange_report = if cfg
        .server
        .as_ref()
        .is_some_and(|s| s.mode == ServerMode::Exchange)
    {
        let _owner_lock = if !args.dry_run {
            Some(acquire_exchange_owner_lock(&handles.exchange_lock_dir)?)
        } else {
            None
        };
        let ex = ExchangeStore::with_backend(
            handles.exchange.clone(),
            &cfg,
            Some(handles.audit.clone()),
        )?;
        // Pass ONLY the selected feed slug(s) so `--feed NAME` never tombstones unrelated feeds!
        Some(rt.block_on(ex.sweep_feeds(Some(&slugs), now, &policy, args.dry_run))?)
    } else {
        None
    };

    if !args.dry_run {
        let _ = handles.audit.drain_all(64);
    }

    if args.format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dryRun": args.dry_run,
                "feeds": reports,
                "exchange": exchange_report,
            }))?
        );
    } else {
        println!(
            "retention sweep (dry_run={}): {} feed(s) checked",
            args.dry_run,
            slugs.len()
        );
        if let Some(ex) = exchange_report {
            println!("  exchange tombstoned: {}", ex.exchange_feeds_tombstoned);
        }
    }
    Ok(true)
}

fn run_retention_purge(args: PurgeArgs) -> Result<bool> {
    validate_slug(&args.feed)?;
    let cfg = SixConfig::load(&args.config)?;
    let feed_cfg = cfg.feed(&args.feed)?.clone();
    let handles = open_storage_handles(&cfg)?;
    let now = OffsetDateTime::now_utc();
    let role: PurgeRole = args.role.into();
    if role != PurgeRole::Receiver && (args.incident.is_some() || args.include_aged_observations) {
        bail!(
            "--incident and --include-aged-observations are only valid with `--role receiver` (refusing to silently run a whole-feed purge)"
        );
    }
    let fkey = FeedKey::new(&feed_cfg.publisher, &args.feed);

    let report = match role {
        PurgeRole::Receiver => {
            let mut recv = DurableReceiver::open(
                handles.receiver,
                fkey,
                cfg.receiver.clone(),
                Some(handles.audit.clone()),
            )
            .map_err(|e| anyhow::anyhow!("receiver open failed: {e}"))?;
            recv.purge(
                args.incident.as_deref(),
                args.include_aged_observations,
                now,
                args.apply,
            )
            .map_err(|e| anyhow::anyhow!("receiver purge failed: {e}"))?
        }
        PurgeRole::Publisher => {
            let mut pub_store = PublisherStore::with_backend(
                handles.publisher,
                &feed_cfg.publisher,
                &feed_cfg.agency,
                &args.feed,
                Some(handles.audit.clone()),
            )?;
            pub_store.purge_observations_plan(now, args.apply)?
        }
        PurgeRole::Exchange => {
            let _owner_lock = if args.apply {
                Some(acquire_exchange_owner_lock(&handles.exchange_lock_dir)?)
            } else {
                None
            };
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("failed to start async runtime")?;
            let ex =
                ExchangeStore::with_backend(handles.exchange, &cfg, Some(handles.audit.clone()))?;
            rt.block_on(ex.tombstone_feed(&args.feed, now, args.apply))?
        }
    };
    if args.apply {
        let _ = handles.audit.drain_all(64);
    }

    if args.format == OutputFormat::Json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "retention purge ({:?}, applied={}): feed={} incidents={} snapshots={} tombstoned={}",
            report.role,
            report.applied,
            report.feed,
            report.incidents_affected,
            report.snapshots_cleared,
            report.feeds_tombstoned,
        );
        if let Some(g) = &report.staged_generation {
            println!("  staged generation: {g} (next sequence = 0)");
        }
        if !report.applied {
            println!("  (dry-run plan only; re-run with --apply to execute)");
        }
    }
    Ok(true)
}

fn render_resource_pull_output(
    engine: &ReceiverEngine,
    etag: Option<&str>,
    outcome: &ApplyOutcome,
    format: OutputFormat,
) -> Result<()> {
    let resources: Vec<_> = engine.resources().values().collect();
    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "etag": etag,
                "outcome": outcome,
                "resources": resources,
            }))?
        );
    } else {
        println!(
            "outcome={outcome:?} etag={} resources={}",
            etag.unwrap_or("<none>"),
            resources.len(),
        );
        for res in resources {
            println!(
                "  [{}] {}/{} status={} rev={}",
                res.callsign, res.agency, res.id, res.status.local, res.revision
            );
        }
    }
    Ok(())
}

fn render_pull_output(
    engine: &ReceiverEngine,
    now: OffsetDateTime,
    home_agency: Option<&str>,
    etag: Option<&str>,
    outcome: &ApplyOutcome,
    format: OutputFormat,
) -> Result<()> {
    let view = engine.view(now, home_agency, Discipline::Fire);
    if format == OutputFormat::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "etag": etag,
                "outcome": outcome,
                "holding": view.holding,
                "active": view.active,
                "recentlyClosed": view.recently_closed,
            }))?
        );
    } else {
        println!(
            "outcome={outcome:?} etag={} holding={} active={} recently_closed={}",
            etag.unwrap_or("<none>"),
            view.holding.len(),
            view.active.len(),
            view.recently_closed.len()
        );
        for item in view
            .holding
            .iter()
            .chain(view.active.iter())
            .chain(view.recently_closed.iter())
        {
            println!(
                "  [{:?}] {} ({}) type={} loc={} stale(t={},s={})",
                item.incident.status.queue,
                item.incident.id,
                item.incident.number.as_deref().unwrap_or("-"),
                item.incident.incident_type.local,
                item.incident
                    .location
                    .text
                    .as_deref()
                    .or(item.incident.location.place_name.as_deref())
                    .unwrap_or("-"),
                !item.freshness.transport_fresh,
                !item.freshness.source_fresh,
            );
        }
    }
    Ok(())
}
