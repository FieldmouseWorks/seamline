//! CLI subcommands for `seamline board` (view-only multi-agency incident board).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use seamline_board::{
    BoardConfig, BoardServer, DEFAULT_MIN_RATE_SECS, DEFAULT_STALE_AFTER_SECS, SourceFeedConfig,
};
use seamline_convey::{
    ConveyServer, IncidentStore, MtlsConfig, RetrievalClient, ServerConfig, generate_dev_pki,
};
use seamline_map::{Mapping, to_eido};
use seamline_sim::scenario;
use seamline_ticketscad::model::{ApiEnvelope, Responder, Ticket, WebhookEnvelope};
use seamline_ticketscad::normalize::{NormalizeConfig, normalize_incident};
use seamline_ticketscad::state::IncidentStore as TicketsCadStore;
use seamline_ticketscad::webhook::parse_webhook_event;
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::oneshot;

#[derive(Subcommand)]
pub enum BoardAction {
    /// Serve the view-only browser board subscribed to one or more STA-024 mTLS notifiers
    Serve {
        /// Address to bind the view-only HTTP board server on
        #[arg(long, default_value = "127.0.0.1:18080")]
        bind: SocketAddr,
        /// Source feed specification: `id=wss://...` or `id=Display Name=wss://...` (repeatable)
        #[arg(long = "source", required = true)]
        sources: Vec<String>,
        /// PEM CA certificate trusted for all upstream STA-024 notifiers
        #[arg(long)]
        ca: PathBuf,
        /// Client PEM certificate for mutual TLS
        #[arg(long)]
        cert: PathBuf,
        /// Client PEM private key for mutual TLS
        #[arg(long)]
        key: PathBuf,
        /// Requested STA-024 minRate keep-alive interval in seconds
        #[arg(long, default_value_t = DEFAULT_MIN_RATE_SECS)]
        min_rate: u64,
        /// Seconds without a source pulse before flagging that feed STALE
        #[arg(long, default_value_t = DEFAULT_STALE_AFTER_SECS)]
        stale_after: u64,
    },
    /// Run a self-contained local demo with two independent mTLS STA-024 agencies (Harlow + Pinecrest)
    Demo {
        /// Address to bind the view-only HTTP board server on
        #[arg(long, default_value = "127.0.0.1:18080")]
        bind: SocketAddr,
        /// Folder for generated synthetic local test CA + server/client certs
        #[arg(long, default_value = "out/board-demo-pki")]
        pki_dir: PathBuf,
        /// Requested STA-024 minRate keep-alive interval in seconds
        #[arg(long, default_value_t = DEFAULT_MIN_RATE_SECS)]
        min_rate: u64,
        /// Seconds without a source pulse before flagging that feed STALE
        #[arg(long, default_value_t = DEFAULT_STALE_AFTER_SECS)]
        stale_after: u64,
        /// Optional: stop Pinecrest's STA-024 notifier after N seconds to demonstrate live staleness
        #[arg(long)]
        drop_pinecrest_after: Option<u64>,
        /// Stream live incident lifecycle updates over mTLS STA-024 after startup
        #[arg(long)]
        live: bool,
        /// Interval in seconds between staged updates when --live is enabled
        #[arg(long, default_value_t = 8)]
        step_secs: u64,
    },
}

pub fn run_board(action: BoardAction) -> Result<bool> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;

    match action {
        BoardAction::Serve {
            bind,
            sources,
            ca,
            cert,
            key,
            min_rate,
            stale_after,
        } => {
            let mtls = MtlsConfig {
                ca_cert_pem: ca,
                cert_pem: cert,
                key_pem: key,
            };
            let mut feed_configs = Vec::with_capacity(sources.len());
            for raw in sources {
                let mut cfg = parse_source_spec(&raw, mtls.clone())?;
                cfg.min_rate_secs = min_rate.max(1);
                cfg.stale_after_secs = stale_after.max(1);
                feed_configs.push(cfg);
            }

            let mut board_cfg = BoardConfig::new(bind, feed_configs);
            board_cfg.stale_after_secs = stale_after.max(1);

            rt.block_on(async move {
                let server = BoardServer::start(board_cfg)
                    .await
                    .context("failed to start view-only board server")?;
                println!(
                    "Seamline view-only board listening on http://{}",
                    server.addr()
                );
                println!("  Pulse minRate: {min_rate}s · Stale threshold: {stale_after}s");
                println!("  Press Ctrl-C to stop.");
                let _ = tokio::signal::ctrl_c().await;
                println!("\nShutting down board...");
                server.shutdown().await;
                Ok(true)
            })
        }
        BoardAction::Demo {
            bind,
            pki_dir,
            min_rate,
            stale_after,
            drop_pinecrest_after,
            live,
            step_secs,
        } => rt.block_on(run_demo(
            bind,
            pki_dir,
            min_rate,
            stale_after,
            drop_pinecrest_after,
            live,
            step_secs,
        )),
    }
}

fn parse_source_spec(raw: &str, mtls: MtlsConfig) -> Result<SourceFeedConfig> {
    let parts: Vec<&str> = raw.splitn(3, '=').collect();
    let (id, name, ws_url) = match parts.as_slice() {
        [id, url] if url.starts_with("wss://") => (id.trim(), id.trim(), url.trim()),
        [id, name, url] if url.starts_with("wss://") => (id.trim(), name.trim(), url.trim()),
        _ => bail!(
            "invalid --source {raw:?}: expected `id=wss://...` or `id=Display Name=wss://...`"
        ),
    };
    if id.is_empty() || name.is_empty() {
        bail!("--source {raw:?} requires a non-empty id and name");
    }
    Ok(SourceFeedConfig::new(id, name, ws_url, mtls))
}

async fn run_demo(
    bind: SocketAddr,
    pki_dir: PathBuf,
    min_rate: u64,
    stale_after: u64,
    drop_pinecrest_after: Option<u64>,
    live: bool,
    step_secs: u64,
) -> Result<bool> {
    let pki = generate_dev_pki(&pki_dir, "idx.seamline.example", "board.seamline.example")
        .with_context(|| format!("failed to generate demo PKI in {}", pki_dir.display()))?;

    let server_mtls = MtlsConfig {
        ca_cert_pem: pki.ca_cert.clone(),
        cert_pem: pki.server_cert.clone(),
        key_pem: pki.server_key.clone(),
    };
    let client_mtls = MtlsConfig {
        ca_cert_pem: pki.ca_cert,
        cert_pem: pki.client_cert,
        key_pem: pki.client_key,
    };

    // 1. Start two independent mTLS STA-024 notifiers: Harlow County 911 and Pinecrest Metro 911.
    let harlow_cfg = ServerConfig::new(
        "127.0.0.1:0".parse()?,
        server_mtls.clone(),
        "cad.harlowcounty911.example",
    );
    let harlow_srv = ConveyServer::bind(harlow_cfg, IncidentStore::new(None))
        .await
        .context("failed to bind Harlow STA-024 notifier")?;
    let harlow_addr = harlow_srv.local_addr();
    let (harlow_stop_tx, harlow_stop_rx) = oneshot::channel::<()>();
    let harlow_task = tokio::spawn(async move {
        let _ = harlow_srv
            .serve(async {
                let _ = harlow_stop_rx.await;
            })
            .await;
    });

    let pinecrest_cfg = ServerConfig::new(
        "127.0.0.1:0".parse()?,
        server_mtls,
        "cad.pinecrest911.example",
    );
    let pinecrest_srv = ConveyServer::bind(pinecrest_cfg, IncidentStore::new(None))
        .await
        .context("failed to bind Pinecrest STA-024 notifier")?;
    let pinecrest_addr = pinecrest_srv.local_addr();
    let (pinecrest_stop_tx, pinecrest_stop_rx) = oneshot::channel::<()>();
    let pinecrest_task = tokio::spawn(async move {
        let _ = pinecrest_srv
            .serve(async {
                let _ = pinecrest_stop_rx.await;
            })
            .await;
    });

    // 2. Start the view-only board subscribed to BOTH mTLS feeds.
    let mut harlow_feed = SourceFeedConfig::new(
        "harlow",
        "Harlow County 911",
        format!(
            "wss://localhost:{}/IncidentData/subscribe",
            harlow_addr.port()
        ),
        client_mtls.clone(),
    );
    harlow_feed.min_rate_secs = min_rate.max(1);
    harlow_feed.stale_after_secs = stale_after.max(1);

    let mut pinecrest_feed = SourceFeedConfig::new(
        "pinecrest",
        "Pinecrest Metro 911",
        format!(
            "wss://localhost:{}/IncidentData/subscribe",
            pinecrest_addr.port()
        ),
        client_mtls.clone(),
    );
    pinecrest_feed.min_rate_secs = min_rate.max(1);
    pinecrest_feed.stale_after_secs = stale_after.max(1);

    let mut board_cfg = BoardConfig::new(bind, vec![harlow_feed, pinecrest_feed]);
    board_cfg.stale_after_secs = stale_after.max(1);
    let board = BoardServer::start(board_cfg)
        .await
        .context("failed to start board server")?;

    // 3. Publish realistic current-time EIDOs to BOTH independent STA-024 notifiers over mTLS.
    let now = OffsetDateTime::now_utc();
    let harlow_mapping = Mapping::from_toml(include_str!(
        "../../../fixtures/mappings/harlow-county-911.toml"
    ))?;
    let pinecrest_mapping = Mapping::from_toml(include_str!(
        "../../../fixtures/mappings/pinecrest-metro-911.toml"
    ))?;
    let tcad_mapping = Mapping::from_toml(include_str!(
        "../../../fixtures/mappings/ticketscad-demo.toml"
    ))?;

    let harlow_pub = RetrievalClient::new(
        format!("https://localhost:{}", harlow_addr.port()),
        &client_mtls,
    )?;
    let pinecrest_pub = RetrievalClient::new(
        format!("https://localhost:{}", pinecrest_addr.port()),
        &client_mtls,
    )?;

    // Harlow incident 1: Holding structure fire (stage 0 = PND, unassigned)
    let harlow_fire = scenario::structure_fire(1, now - time::Duration::minutes(3));
    harlow_pub
        .publish_eido_bytes(serde_json::to_vec(&to_eido(
            &harlow_fire[0],
            &harlow_mapping,
        )?)?)
        .await?;

    // Harlow incident 2: Active 4-agency freeway overpass crash (stage 4 = partial clear + 3D GPS)
    let harlow_overpass = scenario::freeway_overpass_crash(1, now - time::Duration::minutes(24));
    harlow_pub
        .publish_eido_bytes(serde_json::to_vec(&to_eido(
            &harlow_overpass[4],
            &harlow_mapping,
        )?)?)
        .await?;

    // Harlow incident 3: Recently closed structure fire (seed 2, stage 5 = CLO)
    let harlow_closed = scenario::structure_fire(2, now - time::Duration::minutes(95));
    harlow_pub
        .publish_eido_bytes(serde_json::to_vec(&to_eido(
            &harlow_closed[5],
            &harlow_mapping,
        )?)?)
        .await?;

    // Harlow incident 4: Captured TicketsCAD v4 fire with 120-byte truncated note -> INCOMPLETE NARRATIVE badge!
    let tcad_eido = build_demo_ticketscad_truncated_eido(&tcad_mapping, now)?;
    harlow_pub
        .publish_eido_bytes(serde_json::to_vec(&tcad_eido)?)
        .await?;

    // Pinecrest incidents (using completely different local ten-codes!)
    let (pine_holding, pine_fire) =
        scenario::pinecrest_incidents(1, now - time::Duration::minutes(2));
    pinecrest_pub
        .publish_eido_bytes(serde_json::to_vec(&to_eido(
            &pine_holding,
            &pinecrest_mapping,
        )?)?)
        .await?;
    pinecrest_pub
        .publish_eido_bytes(serde_json::to_vec(&to_eido(
            &pine_fire[2],
            &pinecrest_mapping,
        )?)?)
        .await?;

    println!("Seamline M3 Multi-Agency Board Demo (VIEW-ONLY)");
    println!("  Board UI:          http://{}", board.addr());
    println!(
        "  Harlow STA-024:    wss://localhost:{}/IncidentData/subscribe",
        harlow_addr.port()
    );
    println!(
        "  Pinecrest STA-024: wss://localhost:{}/IncidentData/subscribe",
        pinecrest_addr.port()
    );
    println!("  Pulse minRate:     {min_rate}s · Stale threshold: {stale_after}s");
    if live {
        println!(
            "  Live playback:     streaming lifecycle transitions over mTLS every {}s",
            step_secs.max(1)
        );
    }
    if let Some(drop_secs) = drop_pinecrest_after {
        println!(
            "  Fault injection:   stopping Pinecrest feed after {drop_secs}s to show STALE/FEED LOST handling"
        );
    }
    println!(
        "  Tip: click any call for narrative & raw EIDO; press L for local codes, C for closed calls."
    );
    println!("  Press Ctrl-C to stop.");

    let (live_stop_tx, mut live_stop_rx) = oneshot::channel::<()>();
    let live_task = if live {
        let interval = Duration::from_secs(step_secs.max(1));
        let steps: Vec<(bool, &'static str, seamline_map::SourceIncident)> = vec![
            (
                true,
                "Harlow F2026-004417 -> DSP (4 units dispatched; Holding -> Active)",
                harlow_fire[1].clone(),
            ),
            (
                true,
                "Harlow F2026-004417 -> ENR (units en route)",
                harlow_fire[2].clone(),
            ),
            (
                false,
                "Pinecrest P2026-011201 -> DONE (fire extinguished; Active -> Closed)",
                pine_fire[3].clone(),
            ),
            (
                true,
                "Harlow F2026-004417 -> ONS (E41 & BC4 on scene; new narrative note)",
                harlow_fire[3].clone(),
            ),
            (
                true,
                "Harlow M2026-008801 -> CLO (4-agency overpass crash cleared & closed)",
                harlow_overpass[5].clone(),
            ),
            (
                true,
                "Harlow F2026-004417 -> UC (fire under control; searches clear)",
                harlow_fire[4].clone(),
            ),
        ];
        Some(tokio::spawn(async move {
            for (is_harlow, label, stage) in steps {
                tokio::select! {
                    _ = &mut live_stop_rx => return,
                    _ = tokio::time::sleep(interval) => {}
                }
                let stamped = stamp_for_live(stage, OffsetDateTime::now_utc());
                let (pub_client, mapping) = if is_harlow {
                    (&harlow_pub, &harlow_mapping)
                } else {
                    (&pinecrest_pub, &pinecrest_mapping)
                };
                match to_eido(&stamped, mapping)
                    .map_err(anyhow::Error::from)
                    .and_then(|eido| serde_json::to_vec(&eido).map_err(anyhow::Error::from))
                {
                    Ok(bytes) => match pub_client.publish_eido_bytes(bytes).await {
                        Ok(_) => println!("[demo/live] {label}"),
                        Err(_) => println!(
                            "[demo/live] skipped ({label}) — upstream notifier unavailable"
                        ),
                    },
                    Err(err) => eprintln!("[demo/live] failed to build EIDO: {err}"),
                }
            }
            println!("[demo/live] All scripted transitions delivered over mTLS.");
        }))
    } else {
        None
    };

    let mut pinecrest_stop_opt = Some(pinecrest_stop_tx);
    if let Some(drop_secs) = drop_pinecrest_after {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = tokio::time::sleep(Duration::from_secs(drop_secs)) => {
                if let Some(tx) = pinecrest_stop_opt.take() {
                    println!("\n[demo] Stopping Pinecrest STA-024 notifier — watch Pinecrest calls turn FEED LOST while staying visible...");
                    let _ = tx.send(());
                }
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }

    println!("\nShutting down board demo...");
    let _ = live_stop_tx.send(());
    if let Some(task) = live_task {
        let _ = task.await;
    }
    board.shutdown().await;
    let _ = harlow_stop_tx.send(());
    if let Some(tx) = pinecrest_stop_opt {
        let _ = tx.send(());
    }
    let _ = harlow_task.await;
    let _ = pinecrest_task.await;
    Ok(true)
}

fn stamp_for_live(
    mut stage: seamline_map::SourceIncident,
    now: OffsetDateTime,
) -> seamline_map::SourceIncident {
    stage.updated_at = now;
    if stage.created_at > now {
        stage.created_at = now;
    }
    if let Some(at) = stage.location_updated_at
        && at > now
    {
        stage.location_updated_at = Some(now);
    }
    for unit in &mut stage.units {
        if unit.dispatched_at > now {
            unit.dispatched_at = now;
        }
        if unit.status_at > now {
            unit.status_at = now;
        }
    }
    for note in &mut stage.notes {
        if note.at > now {
            note.at = now;
        }
    }
    stage
}

fn build_demo_ticketscad_truncated_eido(
    mapping: &Mapping,
    now: OffsetDateTime,
) -> Result<serde_json::Value> {
    let opened = now - time::Duration::minutes(11);
    let opened_str = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        opened.year(),
        opened.month() as u8,
        opened.day(),
        opened.hour(),
        opened.minute(),
        opened.second()
    );
    let updated_str = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );

    let ticket_json = serde_json::json!({
        "ok": true,
        "data": {
            "id": 4,
            "in_types_id": 3,
            "street": "902 S Mill St",
            "address_about": "South loading dock",
            "city": "Riverbend",
            "state": "KS",
            "lat": 38.4945,
            "lng": -98.2481,
            "date": opened_str,
            "problemstart": opened_str,
            "updated": updated_str,
            "scope": "902 S Mill St - Commercial fire alarm / smoke odor",
            "description": "Caller reports light smoke near south boiler room.",
            "comments": "",
            "status": 2,
            "severity": 2,
            "_by": 3,
            "org_id": 1,
            "incident_number": "TCAD-26-0005",
            "in_type_name": "Structure Fire"
        }
    });
    let ticket: Ticket = serde_json::from_value::<ApiEnvelope<Ticket>>(ticket_json)?
        .data
        .context("missing demo TicketsCAD ticket")?;

    let mut store = TicketsCadStore::new();
    let e41: Responder = serde_json::from_value(serde_json::json!({
        "id": 5, "name": "Engine 41", "callsign": "E41", "handle": "E41",
        "org_id": 1, "type_name": "Engine", "status_name": "On Scene"
    }))?;
    store.cache_responder(e41);

    let assign_env: WebhookEnvelope = serde_json::from_value(serde_json::json!({
        "event_type": "assign.created",
        "timestamp": now.format(&time::format_description::well_known::Rfc3339)?,
        "data": {
            "target_id": 10,
            "actor_id": 3,
            "actor_name": "admin",
            "ticket_id": 4,
            "details": { "assign_id": 10, "ticket_id": 4, "responder_id": 5, "status": "on_scene" }
        }
    }))?;
    store.apply_event(&parse_webhook_event(&assign_env), now);

    // 120-byte truncated note_preview reproducing real TicketsCAD v4 External API v1 behavior (G-30).
    let trunc_env: WebhookEnvelope = serde_json::from_value(serde_json::json!({
        "event_type": "incident.note_added",
        "timestamp": now.format(&time::format_description::well_known::Rfc3339)?,
        "data": {
            "target_id": 21,
            "actor_id": 3,
            "actor_name": "admin",
            "ticket_id": 4,
            "details": {
                "ticket_id": 4,
                "note_preview": "Engine 41 on scene establishing Mill Command; light smoke from south boiler motor housing, building evacuated, checking f"
            }
        }
    }))?;
    store.apply_event(&parse_webhook_event(&trunc_env), now);

    let norm = normalize_incident(
        &ticket,
        store.incident(4),
        mapping,
        &NormalizeConfig {
            source_offset: UtcOffset::UTC,
            default_agency: "DEFAULT".to_owned(),
        },
    );
    Ok(serde_json::to_value(to_eido(&norm.incident, mapping)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_for_live_clamps_future_timestamps_and_preserves_past_opened() {
        let opened = OffsetDateTime::now_utc() - time::Duration::minutes(3);
        let future_stage = scenario::structure_fire(1, opened)[4].clone();
        let now = OffsetDateTime::now_utc();
        let stamped = stamp_for_live(future_stage, now);
        assert_eq!(stamped.created_at, opened);
        assert_eq!(stamped.updated_at, now);
        assert!(stamped.units.iter().all(|u| u.status_at <= now));
        assert!(stamped.notes.iter().all(|n| n.at <= now));
    }
}
