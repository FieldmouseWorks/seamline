//! Mutual-TLS `NENA-STA-024.1.1-2025` source feed subscriber & pulse supervisor.
//!
//! Each configured agency feed runs in its own supervised task:
//! 1. Connects via `seamline_convey::Subscriber` using mutual TLS.
//! 2. Opens an STA-024 `"new"` subscription with `minRate` heartbeats (default
//!    10s, inside the dispatcher's 30s staleness window) and renews before expiry.
//! 3. Automatically opens `"single"` subscriptions on the same WebSocket for
//!    each active incident so live updates stream until `Close` + `terminate`.
//! 4. Updates the board's pulse clock on every valid STA-024 notification
//!    (including empty `minRate` keep-alives) and preserves last-known calls
//!    across disconnects while reconnecting with capped backoff.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use seamline_convey::{MtlsConfig, SubscribeOptions, Subscriber, SubscriberEvent};
use tokio::sync::watch;

use crate::state::BoardState;

/// Default STA-024 `minRate` heartbeat interval (seconds).
pub const DEFAULT_MIN_RATE_SECS: u64 = 10;
/// Default staleness threshold (seconds) — dispatcher judgement (2026-12-03).
pub const DEFAULT_STALE_AFTER_SECS: u64 = 30;
/// Default STA-024 subscription lifetime before auto-renewal (seconds).
pub const DEFAULT_EXPIRES_SECS: u64 = 3600;

/// Configuration for one STA-024 mTLS EIDO feed watched by the board.
#[derive(Debug, Clone)]
pub struct SourceFeedConfig {
    /// Short stable identifier (e.g. `harlow`, `pinecrest`).
    pub id: String,
    /// Display name shown on the board (e.g. `Harlow County 911`).
    pub name: String,
    /// `wss://.../IncidentData/subscribe` endpoint URL.
    pub ws_url: String,
    /// Mutual-TLS CA + client certificate + client private key.
    pub mtls: MtlsConfig,
    /// Requested STA-024 `minRate` keep-alive interval in seconds.
    pub min_rate_secs: u64,
    /// Silence threshold in seconds before this feed is flagged STALE.
    pub stale_after_secs: u64,
    /// STA-024 subscription `expires` window in seconds (auto-renewed).
    pub expires_secs: u64,
    /// Initial reconnect backoff in milliseconds (capped at 10s).
    pub reconnect_base_ms: u64,
}

impl SourceFeedConfig {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        ws_url: impl Into<String>,
        mtls: MtlsConfig,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            ws_url: ws_url.into(),
            mtls,
            min_rate_secs: DEFAULT_MIN_RATE_SECS,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            expires_secs: DEFAULT_EXPIRES_SECS,
            reconnect_base_ms: 1000,
        }
    }
}

/// Runs the supervised reconnect + subscribe loop for a single STA-024 feed
/// until `shutdown` signals `true`.
pub async fn run_feed_supervisor(
    cfg: SourceFeedConfig,
    state: BoardState,
    mut shutdown: watch::Receiver<bool>,
) {
    let base_backoff = Duration::from_millis(cfg.reconnect_base_ms.max(100));
    let max_backoff = Duration::from_secs(10);
    let mut backoff = base_backoff;

    loop {
        if *shutdown.borrow() {
            break;
        }

        match run_once(&cfg, &state, &mut shutdown).await {
            Ok(()) => {
                // Clean shutdown requested.
                break;
            }
            Err(err) => {
                state.mark_disconnected(&cfg.id, err).await;
                if *shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                }
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}

async fn run_once(
    cfg: &SourceFeedConfig,
    state: &BoardState,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    let mut sub = Subscriber::connect(&cfg.ws_url, &cfg.mtls)
        .await
        .map_err(|e| format!("mTLS connect failed: {e}"))?;

    let proto = sub.negotiated_protocol().to_owned();
    let new_req_id = sub
        .send_subscribe_new(&SubscribeOptions {
            min_rate: Some(cfg.min_rate_secs.max(1)),
            max_rate: None,
            expires: Some(cfg.expires_secs.max(30)),
        })
        .await
        .map_err(|e| format!("STA-024 subscribe(new) failed: {e}"))?;

    let new_resp = loop {
        match sub
            .next_event()
            .await
            .map_err(|e| format!("STA-024 subscribeResponse read failed: {e}"))?
        {
            SubscriberEvent::SubscribeResponse(resp) if resp.request_id == new_req_id => {
                break resp;
            }
            SubscriberEvent::Closed => {
                return Err("WebSocket closed before subscribeResponse arrived".to_owned());
            }
            _ => {}
        }
    };

    if new_resp.status_code != 200 {
        return Err(format!(
            "STA-024 subscribe(new) rejected: {} {}",
            new_resp.status_code, new_resp.status_text
        ));
    }

    let new_sub_id = new_resp
        .subscription_id
        .ok_or_else(|| "STA-024 subscribeResponse omitted subscriptionId".to_owned())?;
    let granted_expires = new_resp.expires.unwrap_or(cfg.expires_secs).max(20);
    let renew_every = Duration::from_secs(((granted_expires * 3) / 4).max(10));
    let mut next_renew_at = Instant::now() + renew_every;

    state.mark_connected(&cfg.id, &proto).await;

    // Active per-incident `"single"` subscriptions on this same WebSocket.
    let mut followed_incidents: BTreeSet<String> = BTreeSet::new();
    let mut single_sub_to_incident: BTreeMap<String, String> = BTreeMap::new();
    let mut pending_single_reqs: BTreeMap<String, String> = BTreeMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    let _ = sub.send_unsubscribe(&new_sub_id).await;
                    let _ = sub.close().await;
                    return Ok(());
                }
            }
            _ = tick.tick() => {
                if Instant::now() >= next_renew_at {
                    // Renew the `"new"` subscription and all active `"single"` subscriptions.
                    let renew_exp = Some(cfg.expires_secs.max(30));
                    if let Err(err) = sub.send_renew(&new_sub_id, renew_exp).await {
                        return Err(format!("STA-024 renew(new) failed: {err}"));
                    }
                    let single_ids: Vec<String> = single_sub_to_incident.keys().cloned().collect();
                    for sid in single_ids {
                        let _ = sub.send_renew(&sid, renew_exp).await;
                    }
                    next_renew_at = Instant::now() + renew_every;
                }
            }
            ev = sub.next_event() => {
                let ev = ev.map_err(|e| format!("WebSocket read error: {e}"))?;
                match ev {
                    SubscriberEvent::Event(delivered) => {
                        if delivered.eidos.is_empty() {
                            // Empty STA-024 minRate keep-alive heartbeat!
                            state.record_pulse(&cfg.id).await;
                            sub.ack_event(&delivered.transaction_id, 200, "OK")
                                .await
                                .map_err(|e| format!("eventResponse failed: {e}"))?;
                            continue;
                        }

                        let mut all_ok = true;
                        let mut newly_discovered = Vec::new();

                        for eido in delivered.eidos {
                            let is_closed = is_closed_eido(&eido);
                            match state.ingest_eido(&cfg.id, eido).await {
                                Ok(tracking_id) => {
                                    if delivered.subscription_id == new_sub_id
                                        && !is_closed
                                        && !followed_incidents.contains(&tracking_id)
                                    {
                                        newly_discovered.push(tracking_id);
                                    }
                                }
                                Err(_) => {
                                    all_ok = false;
                                }
                            }
                        }

                        let (code, text) = if all_ok {
                            (200, "OK")
                        } else {
                            (400, "Malformed EIDO payload")
                        };
                        sub.ack_event(&delivered.transaction_id, code, text)
                            .await
                            .map_err(|e| format!("eventResponse failed: {e}"))?;

                        // Follow each newly discovered active incident via STA-024 `"single"` subscription.
                        for incident_id in newly_discovered {
                            followed_incidents.insert(incident_id.clone());
                            match sub
                                .send_subscribe_single(
                                    &incident_id,
                                    &SubscribeOptions {
                                        min_rate: None,
                                        max_rate: None,
                                        expires: Some(cfg.expires_secs.max(30)),
                                    },
                                )
                                .await
                            {
                                Ok(req_id) => {
                                    pending_single_reqs.insert(req_id, incident_id);
                                }
                                Err(err) => {
                                    return Err(format!("subscribe(single) send failed: {err}"));
                                }
                            }
                        }
                    }
                    SubscriberEvent::SubscribeResponse(resp) => {
                        state.record_pulse(&cfg.id).await;
                        if let Some(inc_id) = pending_single_reqs.remove(&resp.request_id) {
                            if resp.status_code == 200 {
                                if let Some(sid) = resp.subscription_id {
                                    single_sub_to_incident.insert(sid, inc_id);
                                }
                            } else {
                                followed_incidents.remove(&inc_id);
                            }
                        }
                    }
                    SubscriberEvent::Terminated { request_id, subscription_id } => {
                        let _ = sub.ack_terminate(&request_id, &subscription_id, 200, "OK").await;
                        state.record_pulse(&cfg.id).await;
                        if subscription_id == new_sub_id {
                            return Err("notifier terminated primary 'new' subscription".to_owned());
                        }
                        if let Some(inc_id) = single_sub_to_incident.remove(&subscription_id) {
                            followed_incidents.remove(&inc_id);
                        }
                    }
                    SubscriberEvent::UnsubscribeResponse(_)
                    | SubscriberEvent::UnsupportedResponse(_) => {
                        state.record_pulse(&cfg.id).await;
                    }
                    SubscriberEvent::Closed => {
                        return Err("notifier closed WebSocket".to_owned());
                    }
                }
            }
        }
    }
}

fn is_closed_eido(eido: &serde_json::Value) -> bool {
    eido.get("incidentComponent")
        .and_then(|inc| inc.get("incidentStatusCommonRegistryText"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .any(|s| matches!(s, "Closed" | "Cancelled"))
        })
}

/// Runs the 500ms staleness watchdog that flips feeds from `Live` to `Stale`
/// immediately when a source misses its pulse window.
pub async fn run_staleness_watchdog(state: BoardState, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = tick.tick() => {
                let _ = state.check_staleness_transitions().await;
            }
        }
    }
}
