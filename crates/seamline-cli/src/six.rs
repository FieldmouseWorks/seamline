//! `seamline six` CLI subcommands (`check`, `adapt`, `serve`, `push`, `pull`).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use seamline_check::six::{self, DEFAULT_MAX_FEED_BYTES, SixReport};
use seamline_map::six::{SourceRosterBatch, adapt_source_incident, adapt_source_roster_batch};
use seamline_map::{Mapping, SourceIncident};
use seamline_six::config::validate_slug;
use seamline_six::http::{
    FetchDetailResponse, FetchFeedResponse, PutPrecondition, SixClient, SixServer,
};
use seamline_six::storage::{ProcessLock, read_bounded_file};
use seamline_six::{
    ApplyOutcome, Discipline, FeedKey, FeedKind, IncidentKey, PublisherStore, ReceiverEngine,
    SixConfig, SourceMode,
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
    /// Push a validated SIX v0.1 feed file to an exchange via conditional PUT (prints strong ETag)
    Push(PushArgs),
    /// Pull a SIX v0.1 feed (or single incident detail) over TLS 1.3 mTLS and reconcile durable state
    Pull(PullArgs),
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
    /// Output path for the atomic SIX v0.1 feed JSON file
    #[arg(long)]
    out: PathBuf,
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
    /// Validated SIX v0.1 feed file whose exact bytes will be sent via PUT
    file: PathBuf,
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
    /// Continuously poll the feed at the configured interval until Ctrl-C
    #[arg(long, conflicts_with = "incident")]
    watch: bool,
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

    let cfg = SixConfig::load(&args.config)?;
    let state_dir = cfg.require_state_dir()?;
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
    let mut store =
        PublisherStore::open(state_dir, &feed_cfg.publisher, &feed_cfg.agency, &args.feed)?;
    if args.new_generation {
        let new_gen = store.stage_new_generation()?;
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
            Some(&args.out),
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
            Some(&args.out),
            feed_cfg.details_dir.as_deref(),
        )?
    };

    println!(
        "published feed={} generation={} sequence={} incidents={} -> {}",
        result.feed.feed,
        result.feed.generation,
        result.feed.sequence,
        result.feed.incidents.len(),
        args.out.display()
    );
    Ok(true)
}

fn run_serve(config_path: &Path) -> Result<bool> {
    let cfg = SixConfig::load(config_path)?;
    let srv_cfg = cfg.require_server()?.clone();
    let feed_names: Vec<String> = cfg.feeds.keys().cloned().collect();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;

    rt.block_on(async move {
        let server = SixServer::bind(cfg).await?;
        let addr = server.local_addr();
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
    let raw_bytes = read_bounded_file(&args.file, DEFAULT_MAX_FEED_BYTES)?;

    if let Some(expected) = &feed_cfg {
        let probe: Value = serde_json::from_slice(&raw_bytes)
            .with_context(|| format!("invalid JSON in {}", args.file.display()))?;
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
                "local feed file identity/kind does not match configured feeds.{} ({}/{}/{:?})",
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
    let remote = cfg.require_remote()?.to_owned();
    let tls = cfg.require_tls()?.clone();
    let state_dir = cfg.require_state_dir()?.to_path_buf();
    let poll_secs = cfg.receiver.poll_seconds.max(1);
    let receiver_cfg = cfg.receiver.clone();
    let expected_feed = cfg.feeds.get(&args.feed).cloned();
    let home_agency = expected_feed.as_ref().map(|f| f.agency.clone());

    // Partition receiver checkpoints by (publisher, feed) in a subdirectory so
    // reconfiguring the same feed slug to a different publisher never mixes
    // publishers into one ReceiverEngine or view.
    let scope_dir = match &expected_feed {
        Some(f) => state_dir.join("receivers").join(&f.publisher),
        None => state_dir.join("receivers").join("_unbound"),
    };
    let _lock = ProcessLock::acquire_named(&scope_dir, &format!("receiver-{}", args.feed))?;
    let cp_path = scope_dir.join(format!("{}.json", args.feed));
    let mut engine = ReceiverEngine::load_checkpoint(&cp_path, receiver_cfg)?;
    if let Some(expected) = &expected_feed
        && let Some(bad) = engine
            .feed_keys()
            .find(|k| k.publisher != expected.publisher || k.feed != args.feed)
    {
        bail!(
            "receiver checkpoint {} belongs to {}/{}, expected {}/{}",
            cp_path.display(),
            bad.publisher,
            bad.feed,
            expected.publisher,
            args.feed
        );
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;

    rt.block_on(async move {
        let client = SixClient::new(remote, &tls)?;

        if let Some(inc_id) = args.incident {
            if let Some(expected) = &expected_feed
                && expected.kind != FeedKind::Incidents
            {
                bail!(
                    "feed {:?} is configured as kind={:?}, not incidents",
                    args.feed,
                    expected.kind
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
                    if let Some(expected) = &expected_feed
                        && detail.publisher != expected.publisher
                    {
                        bail!(
                            "detail publisher {:?} does not match configured feeds.{}.publisher {:?}",
                            detail.publisher,
                            args.feed,
                            expected.publisher
                        );
                    }
                    let key = IncidentKey::new(&detail.publisher, &detail.feed, &detail.id);
                    let now = OffsetDateTime::now_utc();
                    let outcome = engine.apply_detail(detail, now);
                    engine.save_checkpoint(&cp_path)?;
                    if outcome != ApplyOutcome::Applied {
                        bail!(
                            "detail {}/{inc_id} was not accepted by receiver reconciliation: {outcome:?}",
                            args.feed
                        );
                    }
                    let accepted = engine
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

        let mut last_etag: Option<String> = None;
        let mut last_feed_key: Option<FeedKey> = None;
        let mut last_kind: FeedKind = expected_feed
            .as_ref()
            .map_or(FeedKind::Incidents, |f| f.kind);

        loop {
            let now = OffsetDateTime::now_utc();
            match client
                .fetch_feed(&args.feed, last_etag.as_deref(), args.identity)
                .await?
            {
                FetchFeedResponse::Incidents {
                    etag,
                    raw_json,
                    feed,
                    ..
                } => {
                    let feed = *feed;
                    if let Some(expected) = &expected_feed
                        && (expected.kind != FeedKind::Incidents
                            || feed.publisher != expected.publisher
                            || feed.agency != expected.agency)
                    {
                        bail!(
                            "received incident feed ({}/{}) does not match configured feeds.{} ({}/{}/{:?})",
                            feed.publisher,
                            feed.agency,
                            args.feed,
                            expected.publisher,
                            expected.agency,
                            expected.kind
                        );
                    }
                    if let Some(bad) = engine
                        .feed_keys()
                        .find(|k| k.publisher != feed.publisher || k.feed != args.feed)
                    {
                        bail!(
                            "receiver checkpoint {} belongs to {}/{}, refusing to mix with {}/{}",
                            cp_path.display(),
                            bad.publisher,
                            bad.feed,
                            feed.publisher,
                            args.feed
                        );
                    }
                    let fkey = FeedKey::new(&feed.publisher, &feed.feed);
                    let outcome = engine.apply_feed(&raw_json, feed, now);
                    engine.save_checkpoint(&cp_path)?;
                    if matches!(outcome, ApplyOutcome::Applied | ApplyOutcome::Duplicate) {
                        last_etag = etag.clone();
                        last_feed_key = Some(fkey);
                        last_kind = FeedKind::Incidents;
                    }
                    render_pull_output(
                        &engine,
                        now,
                        home_agency.as_deref(),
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
                    if let Some(expected) = &expected_feed
                        && (expected.kind != FeedKind::Resources
                            || feed.publisher != expected.publisher
                            || feed.agency != expected.agency)
                    {
                        bail!(
                            "received resource feed ({}/{}) does not match configured feeds.{} ({}/{}/{:?})",
                            feed.publisher,
                            feed.agency,
                            args.feed,
                            expected.publisher,
                            expected.agency,
                            expected.kind
                        );
                    }
                    if let Some(bad) = engine
                        .feed_keys()
                        .find(|k| k.publisher != feed.publisher || k.feed != args.feed)
                    {
                        bail!(
                            "receiver checkpoint {} belongs to {}/{}, refusing to mix with {}/{}",
                            cp_path.display(),
                            bad.publisher,
                            bad.feed,
                            feed.publisher,
                            args.feed
                        );
                    }
                    let fkey = FeedKey::new(&feed.publisher, &feed.feed);
                    let outcome = engine.apply_resource_feed(&raw_json, feed, now);
                    engine.save_checkpoint(&cp_path)?;
                    if matches!(outcome, ApplyOutcome::Applied | ApplyOutcome::Duplicate) {
                        last_etag = etag.clone();
                        last_feed_key = Some(fkey);
                        last_kind = FeedKind::Resources;
                    }
                    render_resource_pull_output(&engine, etag.as_deref(), &outcome, args.format)?;
                }
                FetchFeedResponse::NotModified { etag } => {
                    let (Some(_), Some(fkey)) = (&last_etag, &last_feed_key) else {
                        bail!(
                            "server returned unsolicited HTTP 304 Not Modified without a prior accepted ETag for feed {:?}",
                            args.feed
                        );
                    };
                    let outcome = engine.record_not_modified(fkey, now);
                    engine.save_checkpoint(&cp_path)?;
                    let display_etag = etag.as_deref().or(last_etag.as_deref());
                    match last_kind {
                        FeedKind::Incidents => render_pull_output(
                            &engine,
                            now,
                            home_agency.as_deref(),
                            display_etag,
                            &outcome,
                            args.format,
                        )?,
                        FeedKind::Resources => render_resource_pull_output(
                            &engine,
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
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                _ = tokio::time::sleep(Duration::from_secs(poll_secs)) => {}
            }
        }

        Ok::<(), anyhow::Error>(())
    })?;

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
