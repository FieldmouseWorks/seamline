//! `seamline`: simulate a CAD feed, convert it to EIDO, check the result.

mod board;
mod convey;
mod six;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use seamline_check::{Report, Schema, Status, mutate};
use seamline_eido::registry;
use seamline_map::{Mapping, SourceIncident, adapter};
use seamline_sim::scenario;
use seamline_ticketscad::{
    EmittedSnapshot, ListenerConfig, NormalizeConfig, TicketsCadClient, normalize_incident,
    run_listener,
};
use serde::Serialize;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

const DEFAULT_SCHEMA: &str = "vendor-nena/openapi.yaml";
const DEFAULT_MAPPING: &str = "fixtures/mappings/harlow-county-911.toml";
const DEFAULT_TICKETSCAD_MAPPING: &str = "fixtures/mappings/ticketscad-demo.toml";
const DEFAULT_RECEIVED: &str = "2026-03-14T02:38:12-05:00";

#[derive(Parser)]
#[command(
    name = "seamline",
    version,
    about = "Open reference implementation of NENA EIDO (STA-021.1b) and STA-024 mTLS multi-agency CAD conveyance"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum ScenarioKind {
    /// Structure fire dispatched by Harlow County 911 (Fire + EMS)
    Fire,
    /// Multi-discipline freeway overpass crash (State Patrol + City PD + Fire + EMS)
    Overpass,
}

impl ScenarioKind {
    fn stages(self, seed: u64, received: OffsetDateTime) -> Vec<SourceIncident> {
        match self {
            Self::Fire => scenario::structure_fire(seed, received),
            Self::Overpass => scenario::freeway_overpass_crash(seed, received),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Fire => "structure fire",
            Self::Overpass => "multi-discipline freeway overpass crash",
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Write the snapshots of an invented incident, in a made-up CAD's own format
    Sim {
        /// Folder to write one JSON file per snapshot into
        #[arg(long)]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = ScenarioKind::Fire)]
        scenario: ScenarioKind,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// When the first call was received (RFC 3339)
        #[arg(long, default_value = DEFAULT_RECEIVED)]
        received: String,
    },
    /// Convert one snapshot from the local format to EIDO, using a mapping file
    Adapt {
        /// A snapshot written by `seamline sim`
        input: PathBuf,
        #[arg(long, default_value = DEFAULT_MAPPING)]
        mapping: PathBuf,
        /// Where to write the EIDO; standard output when omitted
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Check EIDO files against NENA's schema and the rules from the standard's text
    Check {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// NENA's openapi.yaml; defaults to vendor-nena/openapi.yaml when present
        #[arg(long, conflicts_with = "no_schema")]
        schema: Option<PathBuf>,
        /// Explicitly run rules only without NENA's OpenAPI schema
        #[arg(long)]
        no_schema: bool,
        /// Output format: human-readable text or machine-readable JSON
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Also break each file on purpose and confirm every break is reported
        #[arg(long)]
        self_test: bool,
    },
    /// Run the whole loop: simulate, convert, check every snapshot, then test the checker
    Demo {
        #[arg(long, value_enum, default_value_t = ScenarioKind::Fire)]
        scenario: ScenarioKind,
        #[arg(long, default_value = DEFAULT_MAPPING)]
        mapping: PathBuf,
        #[arg(long, conflicts_with = "no_schema")]
        schema: Option<PathBuf>,
        /// Explicitly run rules only without NENA's OpenAPI schema
        #[arg(long)]
        no_schema: bool,
        /// Folder to keep the local snapshots and EIDOs in
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
    /// List valid values from the embedded EIDO Chapter 3 registries
    Codes {
        /// Registry slug or NENA name (omit to list every registry)
        registry: Option<String>,
        /// Show only values containing this text (case-insensitive)
        #[arg(long)]
        filter: Option<String>,
    },
    /// Pull or stream live incidents from unmodified TicketsCAD v4 into EIDO
    Ticketscad {
        #[command(subcommand)]
        action: TicketsCadAction,
    },
    /// Move EIDOs between systems using NENA-STA-024 over mutual TLS
    Convey {
        #[command(subcommand)]
        action: convey::ConveyAction,
    },
    /// Run the view-only multi-agency shared incident board
    Board {
        #[command(subcommand)]
        action: board::BoardAction,
    },
    /// Validate, adapt, serve, push, and pull Seamline Incident Exchange (SIX) v0.1 feeds
    Six {
        #[command(subcommand)]
        action: six::SixAction,
    },
}

#[derive(Subcommand)]
enum TicketsCadAction {
    /// Fetch one TicketsCAD incident via External API v1 and convert it to EIDO
    Pull {
        /// TicketsCAD base URL (e.g. http://127.0.0.1:18081)
        #[arg(long, env = "TICKETSCAD_URL")]
        url: String,
        /// External API v1 Bearer token (prefer TICKETSCAD_TOKEN env var)
        #[arg(long, env = "TICKETSCAD_TOKEN", hide_env_values = true)]
        token: String,
        /// Numeric TicketsCAD ticket ID to fetch
        #[arg(long)]
        incident: i64,
        #[arg(long, default_value = DEFAULT_TICKETSCAD_MAPPING)]
        mapping: PathBuf,
        /// Fixed UTC offset for TicketsCAD's naive MySQL datetimes (e.g. -05:00 or +00:00)
        #[arg(long, default_value = "+00:00", allow_hyphen_values = true)]
        source_offset: String,
        /// Fallback `[agencies.<CODE>]` entry when responder `org_id` has no `ORG-<id>` key
        #[arg(long, default_value = "DEFAULT")]
        default_agency: String,
        /// Where to write the EIDO; standard output when omitted
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Listen for signed TicketsCAD v4 webhooks, fetch authoritative REST state, emit and check EIDOs
    Listen {
        /// Address to bind the webhook HTTP server on
        #[arg(long, default_value = "0.0.0.0:18082")]
        bind: SocketAddr,
        /// TicketsCAD base URL (e.g. http://127.0.0.1:18081)
        #[arg(long, env = "TICKETSCAD_URL")]
        url: String,
        /// External API v1 Bearer token (prefer TICKETSCAD_TOKEN env var)
        #[arg(long, env = "TICKETSCAD_TOKEN", hide_env_values = true)]
        token: String,
        /// Shared HMAC-SHA256 webhook secret (prefer TICKETSCAD_WEBHOOK_SECRET env var)
        #[arg(long, env = "TICKETSCAD_WEBHOOK_SECRET", hide_env_values = true)]
        secret: String,
        #[arg(long, default_value = DEFAULT_TICKETSCAD_MAPPING)]
        mapping: PathBuf,
        /// Fixed UTC offset for TicketsCAD's naive MySQL datetimes (e.g. -05:00 or +00:00)
        #[arg(long, default_value = "+00:00", allow_hyphen_values = true)]
        source_offset: String,
        /// Fallback `[agencies.<CODE>]` entry when responder `org_id` has no `ORG-<id>` key
        #[arg(long, default_value = "DEFAULT")]
        default_agency: String,
        /// Maximum allowed webhook timestamp drift in seconds
        #[arg(long, default_value_t = 300)]
        replay_tolerance: i64,
        /// Folder to write each emitted .local.json and .eido.json snapshot into
        #[arg(long)]
        out: Option<PathBuf>,
        /// NENA's openapi.yaml; defaults to vendor-nena/openapi.yaml when present
        #[arg(long, conflicts_with = "no_schema")]
        schema: Option<PathBuf>,
        /// Explicitly run rules only without NENA's OpenAPI schema
        #[arg(long)]
        no_schema: bool,
        /// Exit cleanly once an EIDO snapshot for a Closed incident has been emitted
        #[arg(long)]
        stop_after_close: bool,
    },
}

#[derive(Serialize)]
struct CheckJsonOutput {
    schema: Option<SchemaInfo>,
    passed: bool,
    files: Vec<FileCheckJson>,
}

#[derive(Serialize)]
struct SchemaInfo {
    path: String,
    sha256: String,
    external_references_skipped: usize,
}

#[derive(Serialize)]
struct FileCheckJson {
    file: String,
    bytes: usize,
    passed: bool,
    report: Report,
    #[serde(skip_serializing_if = "Option::is_none")]
    self_test: Option<Vec<mutate::Outcome>>,
}

pub(crate) fn load_schema(
    given: Option<&Path>,
    no_schema: bool,
    quiet: bool,
) -> Result<Option<(PathBuf, Schema)>> {
    if no_schema {
        if !quiet {
            println!("Schema skipped (--no-schema): only the rules will run.");
        }
        return Ok(None);
    }
    let path = match given {
        Some(path) => path.to_path_buf(),
        None if Path::new(DEFAULT_SCHEMA).exists() => PathBuf::from(DEFAULT_SCHEMA),
        None => {
            bail!(
                "schema file {DEFAULT_SCHEMA} not found. Run scripts/fetch-nena-schema.sh, \
                 pass --schema <path>, or pass --no-schema to run rules only."
            );
        }
    };
    let schema = Schema::load(&path)?;
    if !quiet {
        println!("Schema {}  sha256 {}", path.display(), schema.sha256);
        if schema.external_references > 0 {
            println!(
                "  {} reference(s) to NIEM files were not followed; person and vehicle content is not validated",
                schema.external_references
            );
        }
    }
    Ok(Some((path, schema)))
}

fn load_mapping(path: &Path) -> Result<Mapping> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    Mapping::from_toml(&text).with_context(|| path.display().to_string())
}

fn write_json(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    std::fs::write(path, text).with_context(|| format!("cannot write {}", path.display()))
}

pub(crate) fn summary(report: &Report) -> String {
    let schema = match &report.schema_errors {
        None => "schema skipped".to_owned(),
        Some(errors) if errors.is_empty() => "schema pass".to_owned(),
        Some(errors) => format!("schema {} error(s)", errors.len()),
    };
    format!(
        "{schema}; rules: {} pass, {} fail, {} warn, {} n/a",
        report.count(Status::Pass),
        report.count(Status::Fail),
        report.count(Status::Warn),
        report.count(Status::NotApplicable)
    )
}

fn self_test_passed(outcomes: &[mutate::Outcome], has_schema: bool) -> bool {
    outcomes.iter().all(|outcome| {
        if !outcome.applied {
            return true;
        }
        let needs_schema = matches!(outcome.expected, "schema" | "S8") && !has_schema;
        needs_schema || outcome.as_expected()
    })
}

/// Prints each planted defect outcome and returns whether every applicable break was reported.
fn print_self_test(outcomes: &[mutate::Outcome], has_schema: bool) -> bool {
    for outcome in outcomes {
        let needs_schema = matches!(outcome.expected, "schema" | "S8") && !has_schema;
        let verdict = if !outcome.applied {
            "SKIPPED     "
        } else if needs_schema && !outcome.as_expected() {
            "NEEDS SCHEMA"
        } else if outcome.as_expected() {
            "DETECTED    "
        } else if outcome.detected() {
            "WRONG RULE  "
        } else {
            "MISSED      "
        };
        println!(
            "  {verdict} {:<54} expected {:<6} reported by {}",
            outcome.name,
            outcome.expected,
            if outcome.reported_by.is_empty() {
                "nothing".to_owned()
            } else {
                outcome.reported_by.join(", ")
            }
        );
    }
    let applied = outcomes.iter().filter(|outcome| outcome.applied).count();
    let skipped = outcomes.len() - applied;
    let detected = outcomes
        .iter()
        .filter(|outcome| outcome.applied && outcome.as_expected())
        .count();
    if skipped == 0 {
        println!("  {detected} of {applied} planted defects reported by the expected check");
    } else {
        println!(
            "  {detected} of {applied} applied defects reported by the expected check ({skipped} skipped)"
        );
    }
    self_test_passed(outcomes, has_schema)
}

fn run_codes(query: Option<&str>, filter: Option<&str>) -> Result<bool> {
    let Some(query) = query else {
        println!("{:<24} {:<36} {:<7} VALUES", "SLUG", "REGISTRY", "SECTION");
        for info in registry::REGISTRIES {
            println!(
                "{:<24} {:<36} {:<7} {}",
                info.slug,
                info.name,
                info.section,
                info.values.len()
            );
        }
        return Ok(true);
    };
    let Some(info) = registry::find_registry(query) else {
        let slugs: Vec<&str> = registry::REGISTRIES.iter().map(|r| r.slug).collect();
        bail!(
            "unknown registry {query:?}. Available: {}",
            slugs.join(", ")
        );
    };
    let needle = filter.map(str::to_ascii_lowercase);
    let mut matched = 0usize;
    for value in info.values {
        if needle
            .as_deref()
            .is_none_or(|q| value.to_ascii_lowercase().contains(q))
        {
            println!("{value}");
            matched += 1;
        }
    }
    eprintln!(
        "{} (section {}): {matched} of {} value(s)",
        info.name,
        info.section,
        info.values.len()
    );
    Ok(true)
}

fn run(cli: Cli) -> Result<bool> {
    match cli.command {
        Command::Sim {
            out,
            scenario: kind,
            seed,
            received,
        } => {
            let received = OffsetDateTime::parse(&received, &Rfc3339)
                .context("--received is not an RFC 3339 time")?;
            std::fs::create_dir_all(&out)?;
            for (index, stage) in kind.stages(seed, received).iter().enumerate() {
                let path = out.join(format!(
                    "{}-{}.local.json",
                    index + 1,
                    stage.status.to_lowercase()
                ));
                write_json(&path, stage)?;
                println!("wrote {}", path.display());
            }
            Ok(true)
        }
        Command::Adapt {
            input,
            mapping,
            out,
        } => {
            let mapping = load_mapping(&mapping)?;
            let text = std::fs::read_to_string(&input)
                .with_context(|| format!("cannot read {}", input.display()))?;
            let local: SourceIncident =
                serde_json::from_str(&text).with_context(|| input.display().to_string())?;
            let eido = adapter::to_eido(&local, &mapping)?;
            match out {
                Some(path) => write_json(&path, &eido)?,
                None => println!("{}", serde_json::to_string_pretty(&eido)?),
            }
            Ok(true)
        }
        Command::Check {
            files,
            schema,
            no_schema,
            format,
            self_test: with_self_test,
        } => {
            let quiet = format == OutputFormat::Json;
            let loaded_schema = load_schema(schema.as_deref(), no_schema, quiet)?;
            let schema_ref = loaded_schema.as_ref().map(|(_, s)| s);
            let mut all_passed = true;
            let mut json_files = Vec::new();
            for file in &files {
                let bytes = std::fs::read(file)
                    .with_context(|| format!("cannot read {}", file.display()))?;
                let eido: Value =
                    serde_json::from_slice(&bytes).with_context(|| file.display().to_string())?;
                let report = seamline_check::check_bytes(bytes.len(), &eido, schema_ref);
                let mut file_passed = report.passed();
                let mut outcomes_opt = None;
                if format == OutputFormat::Text {
                    println!(
                        "\n{}: {}",
                        file.display(),
                        if report.passed() { "PASS" } else { "FAIL" }
                    );
                    print!("{}", report.render());
                }
                if with_self_test {
                    if !report.passed() {
                        bail!("the self-test needs a file that passes to start from");
                    }
                    let outcomes = mutate::run(&eido, schema_ref);
                    if format == OutputFormat::Text {
                        println!("\nSelf-test on {}:", file.display());
                        file_passed &= print_self_test(&outcomes, schema_ref.is_some());
                    } else {
                        file_passed &= self_test_passed(&outcomes, schema_ref.is_some());
                    }
                    outcomes_opt = Some(outcomes);
                }
                all_passed &= file_passed;
                if format == OutputFormat::Json {
                    json_files.push(FileCheckJson {
                        file: file.display().to_string(),
                        bytes: bytes.len(),
                        passed: file_passed,
                        report,
                        self_test: outcomes_opt,
                    });
                }
            }
            if format == OutputFormat::Json {
                let payload = CheckJsonOutput {
                    schema: loaded_schema.map(|(path, s)| SchemaInfo {
                        path: path.display().to_string(),
                        sha256: s.sha256,
                        external_references_skipped: s.external_references,
                    }),
                    passed: all_passed,
                    files: json_files,
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
            }
            Ok(all_passed)
        }
        Command::Demo {
            scenario: kind,
            mapping,
            schema,
            no_schema,
            out,
            seed,
        } => {
            let mapping = load_mapping(&mapping)?;
            let loaded_schema = load_schema(schema.as_deref(), no_schema, false)?;
            let schema_ref = loaded_schema.as_ref().map(|(_, s)| s);
            let received = OffsetDateTime::parse(DEFAULT_RECEIVED, &Rfc3339)?;
            if let Some(out) = &out {
                std::fs::create_dir_all(out)?;
            }
            let stages = kind.stages(seed, received);
            let agency_names: Vec<&str> = mapping
                .agencies
                .values()
                .map(|agency| agency.name.as_str())
                .collect();
            println!(
                "\nA made-up {} at {}, incident {}, in {} snapshots (mapped agencies: {}):",
                kind.label(),
                mapping.source.name,
                stages[0].incident_number,
                stages.len(),
                agency_names.join(", ")
            );
            let mut all_passed = true;
            let mut last = None;
            for (index, stage) in stages.iter().enumerate() {
                let eido = serde_json::to_value(adapter::to_eido(stage, &mapping)?)?;
                let report = seamline_check::check(&eido, schema_ref);
                println!(
                    "  {} {:<3} {}  {} unit(s), {} note(s)  ->  {}  ({})",
                    index + 1,
                    stage.status,
                    stage.updated_at.format(&Rfc3339)?,
                    stage.units.len(),
                    stage.notes.len(),
                    if report.passed() { "PASS" } else { "FAIL" },
                    summary(&report)
                );
                if !report.passed() {
                    print!("{}", report.render());
                }
                all_passed &= report.passed();
                if let Some(out) = &out {
                    let name = format!("{}-{}", index + 1, stage.status.to_lowercase());
                    write_json(&out.join(format!("{name}.local.json")), stage)?;
                    write_json(&out.join(format!("{name}.eido.json")), &eido)?;
                }
                last = Some((report, eido));
            }
            if let Some((report, eido)) = last {
                println!("\nThe last snapshot, rule by rule:");
                print!("{}", report.render());
                println!("\nThe same snapshot, broken on purpose one way at a time:");
                let outcomes = mutate::run(&eido, schema_ref);
                all_passed &= print_self_test(&outcomes, schema_ref.is_some());
            }
            if let Some(out) = &out {
                println!("\nSnapshots and EIDOs are in {}", out.display());
            }
            Ok(all_passed)
        }
        Command::Codes { registry, filter } => run_codes(registry.as_deref(), filter.as_deref()),
        Command::Ticketscad { action } => run_ticketscad(action),
        Command::Convey { action } => convey::run_convey(action),
        Command::Board { action } => board::run_board(action),
        Command::Six { action } => six::run_six(action),
    }
}

fn parse_utc_offset(raw: &str) -> Result<UtcOffset> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("z") || trimmed.eq_ignore_ascii_case("utc") {
        return Ok(UtcOffset::UTC);
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() != 6 || bytes[3] != b':' || !matches!(bytes[0], b'+' | b'-') {
        bail!("--source-offset {raw:?} must be \"Z\" or \"±HH:MM\" (e.g. \"-05:00\", \"+00:00\")");
    }
    let sign: i8 = if bytes[0] == b'-' { -1 } else { 1 };
    let hours: i8 = trimmed[1..3]
        .parse()
        .with_context(|| format!("invalid hours in --source-offset {raw:?}"))?;
    let minutes: i8 = trimmed[4..6]
        .parse()
        .with_context(|| format!("invalid minutes in --source-offset {raw:?}"))?;
    UtcOffset::from_hms(sign * hours, sign * minutes, 0)
        .with_context(|| format!("out-of-range --source-offset {raw:?}"))
}

pub(crate) fn sanitize_slug(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}

fn run_ticketscad(action: TicketsCadAction) -> Result<bool> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;

    match action {
        TicketsCadAction::Pull {
            url,
            token,
            incident,
            mapping,
            source_offset,
            default_agency,
            out,
        } => {
            let mapping = load_mapping(&mapping)?;
            let offset = parse_utc_offset(&source_offset)?;
            let client = TicketsCadClient::new(url, &token)?;
            let ticket = rt.block_on(client.get_incident(incident))?;
            let config = NormalizeConfig {
                source_offset: offset,
                default_agency,
            };
            let norm = normalize_incident(&ticket, None, &mapping, &config);
            for warning in &norm.warnings {
                eprintln!("warning: {warning}");
            }
            let eido = adapter::to_eido(&norm.incident, &mapping)?;
            match out {
                Some(path) => {
                    write_json(&path, &eido)?;
                    println!("wrote {}", path.display());
                }
                None => println!("{}", serde_json::to_string_pretty(&eido)?),
            }
            Ok(true)
        }
        TicketsCadAction::Listen {
            bind,
            url,
            token,
            secret,
            mapping,
            source_offset,
            default_agency,
            replay_tolerance,
            out,
            schema,
            no_schema,
            stop_after_close,
        } => {
            let mapping = load_mapping(&mapping)?;
            let offset = parse_utc_offset(&source_offset)?;
            let loaded_schema = load_schema(schema.as_deref(), no_schema, false)?;
            let schema_arc: Option<Arc<Schema>> = loaded_schema.map(|(_, s)| Arc::new(s));

            if let Some(dir) = &out {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("cannot create {}", dir.display()))?;
            }

            let client = TicketsCadClient::new(&url, &token)?;
            let mut config = ListenerConfig::new(bind, secret);
            config.replay_tolerance_secs = replay_tolerance;
            config.normalize = NormalizeConfig {
                source_offset: offset,
                default_agency,
            };

            let all_passed = Arc::new(AtomicBool::new(true));
            let emitted = Arc::new(AtomicUsize::new(0));
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let stop_tx = Arc::new(std::sync::Mutex::new(Some(stop_tx)));

            println!(
                "Listening for signed TicketsCAD v4 webhooks on http://{bind}/webhook (API: {url})"
            );
            if let Some(dir) = &out {
                println!("Writing emitted snapshots to {}", dir.display());
            }

            let out_dir = out.clone();
            let all_passed_cb = Arc::clone(&all_passed);
            let emitted_cb = Arc::clone(&emitted);
            let stop_tx_cb = Arc::clone(&stop_tx);

            let on_snapshot = move |snap: EmittedSnapshot| {
                emitted_cb.fetch_add(1, Ordering::Relaxed);
                let json = match serde_json::to_value(&snap.eido) {
                    Ok(v) => v,
                    Err(err) => {
                        eprintln!(
                            "error serializing EIDO for ticket #{}: {err}",
                            snap.ticket_id
                        );
                        all_passed_cb.store(false, Ordering::Relaxed);
                        return;
                    }
                };
                let pretty = match serde_json::to_string_pretty(&json) {
                    Ok(mut s) => {
                        s.push('\n');
                        s
                    }
                    Err(err) => {
                        eprintln!(
                            "error formatting EIDO for ticket #{}: {err}",
                            snap.ticket_id
                        );
                        all_passed_cb.store(false, Ordering::Relaxed);
                        return;
                    }
                };

                let report =
                    seamline_check::check_bytes(pretty.len(), &json, schema_arc.as_deref());
                let passed = report.passed();
                if !passed {
                    all_passed_cb.store(false, Ordering::Relaxed);
                }

                println!(
                    "  #{} [{}] ticket={} ({}) status={} units={} notes={}  ->  {}  ({})",
                    snap.sequence,
                    snap.event_type,
                    snap.ticket_id,
                    snap.source_incident.incident_number,
                    snap.source_incident.status,
                    snap.source_incident.units.len(),
                    snap.source_incident.notes.len(),
                    if passed { "PASS" } else { "FAIL" },
                    summary(&report),
                );
                if !passed {
                    print!("{}", report.render());
                }
                for warning in &snap.warnings {
                    println!("    warning: {warning}");
                }

                if let Some(dir) = &out_dir {
                    let slug = sanitize_slug(&snap.event_type);
                    let base = format!("incident-{}-{:02}-{slug}", snap.ticket_id, snap.sequence);
                    let local_path = dir.join(format!("{base}.local.json"));
                    let eido_path = dir.join(format!("{base}.eido.json"));
                    if let Err(err) = write_json(&local_path, &snap.source_incident) {
                        eprintln!("error writing {}: {err:#}", local_path.display());
                        all_passed_cb.store(false, Ordering::Relaxed);
                    }
                    if let Err(err) = std::fs::write(&eido_path, &pretty) {
                        eprintln!("error writing {}: {err}", eido_path.display());
                        all_passed_cb.store(false, Ordering::Relaxed);
                    }
                }

                if stop_after_close
                    && snap.source_incident.status == "Closed"
                    && let Ok(mut guard) = stop_tx_cb.lock()
                    && let Some(tx) = guard.take()
                {
                    let _ = tx.send(());
                }
            };

            let shutdown = async move {
                let ctrl_c = async {
                    let _ = tokio::signal::ctrl_c().await;
                };
                tokio::select! {
                    _ = ctrl_c => {},
                    _ = stop_rx => {},
                }
            };

            rt.block_on(run_listener(client, mapping, config, on_snapshot, shutdown))?;
            let count = emitted.load(Ordering::Relaxed);
            println!("Listener stopped after emitting {count} EIDO snapshot(s).");
            Ok(all_passed.load(Ordering::Relaxed))
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}
