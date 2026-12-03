//! CLI subcommands for NENA-STA-024.1.1-2025 EIDO conveyance over mutual TLS:
//! `seamline convey (init-ca | serve | publish | subscribe | get)`.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use seamline_check::Schema;
use seamline_convey::audit::AuditLog;
use seamline_convey::client::{RetrievalClient, SubscribeOptions, Subscriber, SubscriberEvent};
use seamline_convey::server::{ConveyServer, ServerConfig};
use seamline_convey::store::{EidoValidator, IncidentStore};
use seamline_convey::tls::{MtlsConfig, generate_dev_pki};
use serde_json::Value;

use crate::{load_schema, sanitize_slug, summary};

#[derive(Args, Clone)]
pub struct MtlsArgs {
    /// CA certificate bundle (PEM) trusted for mutual TLS peer verification
    #[arg(long)]
    pub ca: PathBuf,
    /// This peer's X.509 certificate chain (PEM)
    #[arg(long)]
    pub cert: PathBuf,
    /// This peer's X.509 private key (PEM)
    #[arg(long)]
    pub key: PathBuf,
}

impl MtlsArgs {
    fn to_config(&self) -> MtlsConfig {
        MtlsConfig {
            ca_cert_pem: self.ca.clone(),
            cert_pem: self.cert.clone(),
            key_pem: self.key.clone(),
        }
    }
}

#[derive(Subcommand)]
pub enum ConveyAction {
    /// Generate a local self-signed test CA plus server and client PEM certs for mTLS
    InitCa {
        /// Folder to write ca.pem, server.{pem,key}, and client.{pem,key} into
        #[arg(long)]
        out: PathBuf,
        /// Server DNS identity embedded in server.pem SAN/CN
        #[arg(long, default_value = "idx.harlowcounty911.example")]
        server_dns: String,
        /// Client DNS identity embedded in client.pem SAN/CN
        #[arg(long, default_value = "board.pinecrest911.example")]
        client_dns: String,
    },
    /// Run a mutual-TLS NENA-STA-024 notifier (WebSocket subscribe/notify + Retrieval API)
    Serve {
        /// Address to bind the mTLS server on
        #[arg(long, default_value = "127.0.0.1:18443")]
        bind: SocketAddr,
        #[command(flatten)]
        mtls: MtlsArgs,
        /// Element domain used in transactionId and STA-024 log event URNs
        #[arg(long, default_value = "idx.harlowcounty911.example")]
        element_id: String,
        /// Optional JSONL file path for STA-024 section 3.14 audit records
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Optional floor (seconds) for negotiated minRate keep-alives
        #[arg(long)]
        min_rate_floor: Option<u64>,
        /// Optional floor (seconds) for negotiated maxRate coalescing
        #[arg(long)]
        max_rate_floor: Option<u64>,
        /// NENA's openapi.yaml; defaults to vendor-nena/openapi.yaml when present
        #[arg(long, conflicts_with = "no_schema")]
        schema: Option<PathBuf>,
        /// Explicitly validate ingested EIDOs with rules only (skip OpenAPI schema)
        #[arg(long)]
        no_schema: bool,
    },
    /// Publish one or more EIDO JSON files to a running mTLS STA-024 notifier
    Publish {
        /// Base HTTPS URL of the notifier (e.g. https://localhost:18443)
        #[arg(long, default_value = "https://localhost:18443")]
        url: String,
        #[command(flatten)]
        mtls: MtlsArgs,
        /// Pause in milliseconds between publishing consecutive files
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        /// One or more EIDO JSON files to publish in order
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Subscribe over mTLS WebSocket (`emergency-ent1.1`), validate and acknowledge every EIDO
    Subscribe {
        /// WebSocket URL of the notifier (e.g. wss://localhost:18443/IncidentData/subscribe)
        #[arg(long, default_value = "wss://localhost:18443/IncidentData/subscribe")]
        url: String,
        #[command(flatten)]
        mtls: MtlsArgs,
        /// Subscribe to one specific Incident Tracking Identifier instead of "new"
        #[arg(long)]
        incident: Option<String>,
        /// Keep-alive minimum notification interval in seconds (STA-024 minRate)
        #[arg(long)]
        min_rate: Option<u64>,
        /// Coalescing maximum rate interval in seconds (STA-024 maxRate)
        #[arg(long)]
        max_rate: Option<u64>,
        /// Requested subscription lifetime in seconds
        #[arg(long, default_value_t = 1800)]
        expires: u64,
        /// Do NOT automatically open a "single" subscription for newly discovered active incidents
        #[arg(long)]
        no_follow: bool,
        /// Folder to write each delivered EIDO JSON file into
        #[arg(long)]
        out: Option<PathBuf>,
        /// NENA's openapi.yaml; defaults to vendor-nena/openapi.yaml when present
        #[arg(long, conflicts_with = "no_schema")]
        schema: Option<PathBuf>,
        /// Explicitly check received EIDOs with rules only (skip OpenAPI schema)
        #[arg(long)]
        no_schema: bool,
        /// Unsubscribe and exit cleanly after receiving this many EIDO payloads
        #[arg(long)]
        stop_after: Option<usize>,
    },
    /// Fetch one EIDO over mTLS via the STA-024 Retrieval Service (/IncidentData/v1/incidents/{id})
    Get {
        /// Base HTTPS URL of the Retrieval Service (e.g. https://localhost:18443)
        #[arg(long, default_value = "https://localhost:18443")]
        url: String,
        #[command(flatten)]
        mtls: MtlsArgs,
        /// Incident Tracking Identifier URN (`$id`) to fetch
        #[arg(long)]
        incident: String,
        /// Where to write the fetched EIDO; stdout when omitted
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn build_validator(schema: Option<Arc<Schema>>) -> EidoValidator {
    Arc::new(move |bytes: &[u8], json: &Value| {
        let report = seamline_check::check_bytes(bytes.len(), json, schema.as_deref());
        if report.passed() {
            Ok(())
        } else {
            Err(report.render())
        }
    })
}

fn incident_is_closed(eido: &Value) -> bool {
    eido.get("incidentComponent")
        .and_then(|inc| inc.get("incidentStatusCommonRegistryText"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|v| {
                v.as_str()
                    .is_some_and(|s| s == "Closed" || s == "Cancelled")
            })
        })
}

fn incident_label(eido: &Value) -> (String, String, String) {
    let id = eido
        .get("$id")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let local_num = eido
        .get("incidentComponent")
        .and_then(|i| i.get("internalIncidentId"))
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_owned();
    let status = eido
        .get("incidentComponent")
        .and_then(|i| i.get("incidentStatusCommonRegistryText"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "?".to_owned());
    (id, local_num, status)
}

fn write_pretty_eido(
    dir: &Path,
    seq: usize,
    local_num: &str,
    status: &str,
    eido: &Value,
) -> Result<PathBuf> {
    let slug = format!(
        "{:03}-{}-{}",
        seq,
        sanitize_slug(local_num),
        sanitize_slug(status)
    );
    let path = dir.join(format!("{slug}.eido.json"));
    let mut text = serde_json::to_string_pretty(eido)?;
    text.push('\n');
    std::fs::write(&path, text).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(path)
}

pub fn run_convey(action: ConveyAction) -> Result<bool> {
    if let ConveyAction::InitCa {
        out,
        server_dns,
        client_dns,
    } = action
    {
        let pki = generate_dev_pki(&out, &server_dns, &client_dns)?;
        println!(
            "Generated local synthetic test CA and mTLS credentials in {}:",
            out.display()
        );
        println!("  CA cert:     {}", pki.ca_cert.display());
        println!(
            "  Server cert: {} (key: {})",
            pki.server_cert.display(),
            pki.server_key.display()
        );
        println!(
            "  Client cert: {} (key: {})",
            pki.client_cert.display(),
            pki.client_key.display()
        );
        println!(
            "Note: test-only local CA; real NG9-1-1 / PCA PEM credentials drop into the same --ca/--cert/--key flags."
        );
        return Ok(true);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;

    match action {
        ConveyAction::InitCa { .. } => unreachable!(),
        ConveyAction::Serve {
            bind,
            mtls,
            element_id,
            audit_log,
            min_rate_floor,
            max_rate_floor,
            schema,
            no_schema,
        } => {
            let loaded_schema = load_schema(schema.as_deref(), no_schema, false)?;
            let schema_arc = loaded_schema.map(|(_, s)| Arc::new(s));
            let store = IncidentStore::new(Some(build_validator(schema_arc)));
            let mut cfg = ServerConfig::new(bind, mtls.to_config(), element_id);
            cfg.min_rate_floor_secs = min_rate_floor;
            cfg.max_rate_floor_secs = max_rate_floor;
            if let Some(path) = audit_log {
                cfg.audit_log = AuditLog::to_file(&path)
                    .with_context(|| format!("cannot open audit log {}", path.display()))?;
            }

            rt.block_on(async move {
                let server = ConveyServer::bind(cfg, store).await?;
                let addr = server.local_addr();
                println!("NENA-STA-024 mTLS notifier listening on https://{addr}");
                println!("  WebSocket subscribe: wss://{addr}/IncidentData/subscribe (emergency-ent1.1 / 1.0)");
                println!("  Retrieval API:       https://{addr}/IncidentData/v1/incidents/{{incidentID}}");
                println!("  Versions API:        https://{addr}/IncidentData/Versions");
                println!("  Publish ingest:      https://{addr}/publish (mTLS required)");
                server
                    .serve(async {
                        let _ = tokio::signal::ctrl_c().await;
                    })
                    .await?;
                println!("Notifier stopped cleanly.");
                Ok::<bool, anyhow::Error>(true)
            })
        }
        ConveyAction::Publish {
            url,
            mtls,
            delay_ms,
            files,
        } => {
            let client = RetrievalClient::new(&url, &mtls.to_config())?;
            rt.block_on(async move {
                for (idx, file) in files.iter().enumerate() {
                    let bytes = std::fs::read(file)
                        .with_context(|| format!("cannot read {}", file.display()))?;
                    let resp = client.publish_eido_bytes(bytes).await?;
                    println!(
                        "published {} -> incidentId={} closed={} ({} bytes)",
                        file.display(),
                        resp["incidentId"].as_str().unwrap_or("?"),
                        resp["closed"].as_bool().unwrap_or(false),
                        resp["bytes"].as_u64().unwrap_or(0),
                    );
                    if delay_ms > 0 && idx + 1 < files.len() {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }
                Ok::<bool, anyhow::Error>(true)
            })
        }
        ConveyAction::Subscribe {
            url,
            mtls,
            incident,
            min_rate,
            max_rate,
            expires,
            no_follow,
            out,
            schema,
            no_schema,
            stop_after,
        } => {
            let loaded_schema = load_schema(schema.as_deref(), no_schema, false)?;
            let schema_arc = loaded_schema.map(|(_, s)| Arc::new(s));
            if let Some(dir) = &out {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("cannot create {}", dir.display()))?;
            }

            rt.block_on(async move {
                let mut sub = Subscriber::connect(&url, &mtls.to_config()).await?;
                println!(
                    "Connected to {url} over mTLS (negotiated {})",
                    sub.negotiated_protocol()
                );

                let opts = SubscribeOptions {
                    min_rate,
                    max_rate,
                    expires: Some(expires),
                };
                let primary_req = match &incident {
                    Some(id) => sub.send_subscribe_single(id, &opts).await?,
                    None => sub.send_subscribe_new(&opts).await?,
                };
                let mut primary_sub_id: Option<String> = None;
                let mut followed_incidents: BTreeSet<String> = BTreeSet::new();
                let mut active_sub_ids: BTreeSet<String> = BTreeSet::new();
                let mut delivered_count = 0usize;
                let mut all_passed = true;

                loop {
                    let ev = tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            println!("Received interrupt; unsubscribing cleanly...");
                            break;
                        }
                        next = sub.next_event() => next?,
                    };

                    match ev {
                        SubscriberEvent::SubscribeResponse(resp) => {
                            if resp.status_code != 200 {
                                bail!(
                                    "subscription {} rejected: {} {}",
                                    resp.request_id,
                                    resp.status_code,
                                    resp.status_text
                                );
                            }
                            if let Some(sid) = resp.subscription_id {
                                if resp.request_id == primary_req {
                                    primary_sub_id = Some(sid.clone());
                                }
                                active_sub_ids.insert(sid.clone());
                                println!(
                                    "  subscribed id={sid} expires={}s minRate={:?} maxRate={:?}",
                                    resp.expires.unwrap_or(0),
                                    resp.min_rate,
                                    resp.max_rate
                                );
                            }
                        }
                        SubscriberEvent::Event(del) => {
                            if del.eidos.is_empty() {
                                println!(
                                    "  heartbeat sub={} tx={} (0 EIDOs)",
                                    del.subscription_id, del.transaction_id
                                );
                                sub.ack_event(&del.transaction_id, 200, "OK").await?;
                                continue;
                            }

                            let mut batch_ok = true;
                            let mut newly_discovered = Vec::new();
                            for eido in &del.eidos {
                                delivered_count += 1;
                                let raw_bytes = serde_json::to_vec(eido)?.len();
                                let report = seamline_check::check_bytes(
                                    raw_bytes,
                                    eido,
                                    schema_arc.as_deref(),
                                );
                                let passed = report.passed();
                                all_passed &= passed;
                                batch_ok &= passed;

                                let (inc_id, local_num, status) = incident_label(eido);
                                println!(
                                    "  #{} [{}] {} ({}) status={} -> {} ({})",
                                    delivered_count,
                                    del.subscription_id,
                                    local_num,
                                    inc_id,
                                    status,
                                    if passed { "PASS" } else { "FAIL" },
                                    summary(&report)
                                );
                                if !passed {
                                    print!("{}", report.render());
                                }
                                if let Some(dir) = &out {
                                    let _ = write_pretty_eido(
                                        dir,
                                        delivered_count,
                                        &local_num,
                                        &status,
                                        eido,
                                    )?;
                                }

                                // Genuine STA-024 two-level flow: when subscribed to "new",
                                // open a "single" subscription on the SAME WebSocket for each
                                // newly discovered active incident so we receive all its updates.
                                if incident.is_none()
                                    && !no_follow
                                    && primary_sub_id.as_deref()
                                        == Some(del.subscription_id.as_str())
                                    && !incident_is_closed(eido)
                                    && followed_incidents.insert(inc_id.clone())
                                {
                                    newly_discovered.push(inc_id);
                                }
                            }

                            if batch_ok {
                                sub.ack_event(&del.transaction_id, 200, "OK").await?;
                            } else {
                                sub.ack_event(
                                    &del.transaction_id,
                                    400,
                                    "Bad Request: EIDO failed validation",
                                )
                                .await?;
                            }

                            for inc_id in newly_discovered {
                                let follow_opts = SubscribeOptions {
                                    min_rate: None,
                                    max_rate,
                                    expires: Some(expires),
                                };
                                let _ = sub.send_subscribe_single(inc_id, &follow_opts).await?;
                            }

                            if let Some(limit) = stop_after
                                && delivered_count >= limit
                            {
                                break;
                            }
                        }
                        SubscriberEvent::Terminated {
                            request_id,
                            subscription_id,
                        } => {
                            println!("  terminated sub={subscription_id}");
                            active_sub_ids.remove(&subscription_id);
                            sub.ack_terminate(&request_id, &subscription_id, 200, "OK")
                                .await?;
                            if incident.is_some() && active_sub_ids.is_empty() {
                                break;
                            }
                        }
                        SubscriberEvent::UnsubscribeResponse(resp) => {
                            active_sub_ids.remove(&resp.subscription_id);
                        }
                        SubscriberEvent::UnsupportedResponse(resp) => {
                            eprintln!(
                                "warning: server responded {} {}",
                                resp.status_code, resp.status_text
                            );
                        }
                        SubscriberEvent::Closed => {
                            println!("WebSocket closed by notifier.");
                            break;
                        }
                    }
                }

                for sid in active_sub_ids {
                    let _ = sub.send_unsubscribe(&sid).await;
                }
                let _ = sub.close().await;
                println!("Subscriber finished after receiving {delivered_count} EIDO(s).");
                Ok::<bool, anyhow::Error>(all_passed)
            })
        }
        ConveyAction::Get {
            url,
            mtls,
            incident,
            out,
        } => {
            let client = RetrievalClient::new(&url, &mtls.to_config())?;
            rt.block_on(async move {
                let versions = client.versions().await?;
                eprintln!("Retrieval service versions: {versions:?}");
                let eido = client.get_incident(&incident).await?;
                match out {
                    Some(path) => {
                        let mut text = serde_json::to_string_pretty(&eido)?;
                        text.push('\n');
                        std::fs::write(&path, text)
                            .with_context(|| format!("cannot write {}", path.display()))?;
                        println!("wrote {}", path.display());
                    }
                    None => println!("{}", serde_json::to_string_pretty(&eido)?),
                }
                Ok::<bool, anyhow::Error>(true)
            })
        }
    }
}
