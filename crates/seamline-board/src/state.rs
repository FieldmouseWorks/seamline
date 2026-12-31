//! In-memory state for the view-only multi-agency board.
//!
//! Incidents are keyed strictly by `(source_id, tracking_id)`: the board never
//! auto-merges separate CAD incidents across agencies. If two feeds happen to
//! report the exact same NENA `incidentTrackingIdentifier`, both rows remain
//! visible and each carries `shared_with_sources` so a dispatcher can see the
//! exact link.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::{RwLock, broadcast};

use crate::extract::{BoardIncident, QueueBucket, extract_incident};
use crate::feed::SourceFeedConfig;

const MAX_TIMELINE_ENTRIES: usize = 64;

/// Operational health of one configured STA-024 source feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedStatus {
    Connecting,
    Live,
    Stale,
    Disconnected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeedHealth {
    pub id: String,
    pub name: String,
    pub ws_url: String,
    pub status: FeedStatus,
    pub is_stale: bool,
    pub min_rate_secs: u64,
    pub stale_after_secs: u64,
    pub negotiated_protocol: Option<String>,
    pub last_pulse_at: Option<String>,
    pub last_pulse_ms: Option<i64>,
    pub seconds_since_pulse: Option<u64>,
    pub last_eido_at: Option<String>,
    pub last_eido_ms: Option<i64>,
    pub pulse_count: u64,
    pub eido_count: u64,
    pub reconnect_attempts: u64,
    pub last_error: Option<String>,
    pub holding_count: usize,
    pub active_count: usize,
    pub closed_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimelineEntry {
    pub at: Option<String>,
    pub received_at: String,
    pub status: String,
    pub units_summary: String,
    pub note_count: usize,
}

/// View projection of one incident enriched with source-feed health and
/// recorded snapshot history (`docs/GAPS.md`, G-23).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BoardIncidentView {
    pub source_id: String,
    pub source_name: String,
    pub feed_status: FeedStatus,
    pub feed_stale: bool,
    pub feed_last_pulse_ms: Option<i64>,
    pub shared_with_sources: Vec<String>,
    pub first_seen_ms: i64,
    pub last_received_ms: i64,
    pub history: Vec<TimelineEntry>,
    #[serde(flatten)]
    pub incident: BoardIncident,
}

/// Complete JSON snapshot returned by `GET /api/state` and pushed over SSE.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BoardSnapshot {
    pub server_now: String,
    pub server_now_ms: i64,
    pub stale_after_secs: u64,
    pub feeds: Vec<FeedHealth>,
    pub incidents: Vec<BoardIncidentView>,
}

struct FeedRuntime {
    id: String,
    name: String,
    ws_url: String,
    min_rate_secs: u64,
    stale_after: Duration,
    connected: bool,
    ever_attempted: bool,
    last_reported_status: FeedStatus,
    negotiated_protocol: Option<String>,
    last_pulse_instant: Option<Instant>,
    last_pulse_wall: Option<OffsetDateTime>,
    last_eido_wall: Option<OffsetDateTime>,
    pulse_count: u64,
    eido_count: u64,
    reconnect_attempts: u64,
    last_error: Option<String>,
}

impl FeedRuntime {
    fn new(cfg: &SourceFeedConfig) -> Self {
        Self {
            id: cfg.id.clone(),
            name: cfg.name.clone(),
            ws_url: cfg.ws_url.clone(),
            min_rate_secs: cfg.min_rate_secs,
            stale_after: Duration::from_secs(cfg.stale_after_secs.max(1)),
            connected: false,
            ever_attempted: false,
            last_reported_status: FeedStatus::Connecting,
            negotiated_protocol: None,
            last_pulse_instant: None,
            last_pulse_wall: None,
            last_eido_wall: None,
            pulse_count: 0,
            eido_count: 0,
            reconnect_attempts: 0,
            last_error: None,
        }
    }

    fn compute_status(&self, now: Instant) -> FeedStatus {
        if self.connected {
            match self.last_pulse_instant {
                Some(last) if now.duration_since(last) >= self.stale_after => FeedStatus::Stale,
                _ => FeedStatus::Live,
            }
        } else if self.ever_attempted {
            FeedStatus::Disconnected
        } else {
            FeedStatus::Connecting
        }
    }

    fn to_health(
        &self,
        now: Instant,
        holding_count: usize,
        active_count: usize,
        closed_count: usize,
    ) -> FeedHealth {
        let status = self.compute_status(now);
        let seconds_since_pulse = self
            .last_pulse_instant
            .map(|t| now.duration_since(t).as_secs());
        FeedHealth {
            id: self.id.clone(),
            name: self.name.clone(),
            ws_url: self.ws_url.clone(),
            status,
            is_stale: matches!(status, FeedStatus::Stale | FeedStatus::Disconnected),
            min_rate_secs: self.min_rate_secs,
            stale_after_secs: self.stale_after.as_secs(),
            negotiated_protocol: self.negotiated_protocol.clone(),
            last_pulse_at: self.last_pulse_wall.and_then(|t| t.format(&Rfc3339).ok()),
            last_pulse_ms: self.last_pulse_wall.map(to_unix_ms),
            seconds_since_pulse,
            last_eido_at: self.last_eido_wall.and_then(|t| t.format(&Rfc3339).ok()),
            last_eido_ms: self.last_eido_wall.map(to_unix_ms),
            pulse_count: self.pulse_count,
            eido_count: self.eido_count,
            reconnect_attempts: self.reconnect_attempts,
            last_error: self.last_error.clone(),
            holding_count,
            active_count,
            closed_count,
        }
    }
}

struct StoredIncident {
    source_id: String,
    raw_eido: Value,
    incident: BoardIncident,
    first_seen_ms: i64,
    last_received_ms: i64,
    history: Vec<TimelineEntry>,
}

struct Inner {
    stale_after_secs: u64,
    feeds: BTreeMap<String, FeedRuntime>,
    /// Keyed strictly by `(source_id, tracking_id)` — never merges across CADs.
    incidents: BTreeMap<(String, String), StoredIncident>,
    version: u64,
}

/// Thread-safe board store with broadcast notifications for live SSE updates.
#[derive(Clone)]
pub struct BoardState {
    inner: Arc<RwLock<Inner>>,
    notify: broadcast::Sender<u64>,
}

impl BoardState {
    pub fn new(sources: &[SourceFeedConfig], default_stale_after_secs: u64) -> Self {
        let mut feeds = BTreeMap::new();
        for src in sources {
            feeds.insert(src.id.clone(), FeedRuntime::new(src));
        }
        let (notify, _) = broadcast::channel(256);
        Self {
            inner: Arc::new(RwLock::new(Inner {
                stale_after_secs: default_stale_after_secs.max(1),
                feeds,
                incidents: BTreeMap::new(),
                version: 1,
            })),
            notify,
        }
    }

    pub fn subscribe_changes(&self) -> broadcast::Receiver<u64> {
        self.notify.subscribe()
    }

    fn bump(&self, inner: &mut Inner) {
        inner.version = inner.version.saturating_add(1);
        let _ = self.notify.send(inner.version);
    }

    pub async fn mark_connected(&self, source_id: &str, protocol: &str) {
        let now_inst = Instant::now();
        let now_wall = OffsetDateTime::now_utc();
        let mut inner = self.inner.write().await;
        if let Some(feed) = inner.feeds.get_mut(source_id) {
            feed.connected = true;
            feed.ever_attempted = true;
            feed.negotiated_protocol = Some(protocol.to_owned());
            feed.last_pulse_instant = Some(now_inst);
            feed.last_pulse_wall = Some(now_wall);
            feed.last_error = None;
            feed.last_reported_status = FeedStatus::Live;
            self.bump(&mut inner);
        }
    }

    /// Records a valid STA-024 heartbeat / notification frame from `source_id`.
    pub async fn record_pulse(&self, source_id: &str) {
        let now_inst = Instant::now();
        let now_wall = OffsetDateTime::now_utc();
        let mut inner = self.inner.write().await;
        if let Some(feed) = inner.feeds.get_mut(source_id) {
            feed.connected = true;
            feed.ever_attempted = true;
            feed.last_pulse_instant = Some(now_inst);
            feed.last_pulse_wall = Some(now_wall);
            feed.pulse_count = feed.pulse_count.saturating_add(1);
            feed.last_reported_status = FeedStatus::Live;
            self.bump(&mut inner);
        }
    }

    /// Marks `source_id` disconnected while keeping all its last-known calls visible.
    pub async fn mark_disconnected(&self, source_id: &str, error: String) {
        let mut inner = self.inner.write().await;
        if let Some(feed) = inner.feeds.get_mut(source_id) {
            feed.connected = false;
            feed.ever_attempted = true;
            feed.reconnect_attempts = feed.reconnect_attempts.saturating_add(1);
            feed.last_error = Some(error);
            feed.last_reported_status = FeedStatus::Disconnected;
            self.bump(&mut inner);
        }
    }

    /// Ingests one EIDO payload delivered by `source_id`.
    /// Returns the extracted `tracking_id` on success.
    pub async fn ingest_eido(&self, source_id: &str, raw_eido: Value) -> Result<String, String> {
        let mut projected = extract_incident(&raw_eido).map_err(|e| e.to_string())?;
        let tracking_id = projected.tracking_id.clone();
        let now_inst = Instant::now();
        let now_wall = OffsetDateTime::now_utc();
        let now_ms = to_unix_ms(now_wall);
        let now_rfc3339 = now_wall
            .format(&Rfc3339)
            .unwrap_or_else(|_| "unknown".to_owned());

        let mut inner = self.inner.write().await;
        if let Some(feed) = inner.feeds.get_mut(source_id) {
            feed.connected = true;
            feed.ever_attempted = true;
            feed.last_pulse_instant = Some(now_inst);
            feed.last_pulse_wall = Some(now_wall);
            feed.last_eido_wall = Some(now_wall);
            feed.eido_count = feed.eido_count.saturating_add(1);
            feed.last_reported_status = FeedStatus::Live;
        }

        let key = (source_id.to_owned(), tracking_id.clone());
        match inner.incidents.get_mut(&key) {
            Some(existing) => {
                // Never regress a previously Active (worked) call back into Holding
                // if a later open snapshot arrives with no active units.
                if existing.incident.bucket == QueueBucket::Active
                    && projected.bucket == QueueBucket::Holding
                {
                    projected.bucket = QueueBucket::Active;
                    if projected.status_label == "Holding" {
                        projected.status_label = "Active (Unassigned)".to_owned();
                    }
                }

                // Keep earliest opened_at so the live active timer never jumps forward on updates.
                if let (Some(old_ms), Some(new_ms)) =
                    (existing.incident.opened_at_ms, projected.opened_at_ms)
                    && old_ms < new_ms
                {
                    projected.opened_at_ms = Some(old_ms);
                    projected.opened_at = existing.incident.opened_at.clone();
                } else if projected.opened_at_ms.is_none() {
                    projected.opened_at_ms = existing.incident.opened_at_ms;
                    projected.opened_at = existing.incident.opened_at.clone();
                }

                // Build timeline entry AFTER final bucket/status classification so
                // history stays consistent with the displayed state.
                let new_entry = TimelineEntry {
                    at: projected.last_update.clone(),
                    received_at: now_rfc3339,
                    status: projected.status_label.clone(),
                    units_summary: format_units_summary(&projected),
                    note_count: projected.notes.len(),
                };

                let changed = existing.history.last().is_none_or(|prev| {
                    prev.status != new_entry.status
                        || prev.units_summary != new_entry.units_summary
                        || prev.note_count != new_entry.note_count
                        || prev.at != new_entry.at
                });
                if changed {
                    existing.history.push(new_entry);
                    if existing.history.len() > MAX_TIMELINE_ENTRIES {
                        let excess = existing.history.len() - MAX_TIMELINE_ENTRIES;
                        existing.history.drain(0..excess);
                    }
                }
                existing.raw_eido = raw_eido;
                existing.incident = projected;
                existing.last_received_ms = now_ms;
            }
            None => {
                let new_entry = TimelineEntry {
                    at: projected.last_update.clone(),
                    received_at: now_rfc3339,
                    status: projected.status_label.clone(),
                    units_summary: format_units_summary(&projected),
                    note_count: projected.notes.len(),
                };
                inner.incidents.insert(
                    key,
                    StoredIncident {
                        source_id: source_id.to_owned(),
                        raw_eido,
                        incident: projected,
                        first_seen_ms: now_ms,
                        last_received_ms: now_ms,
                        history: vec![new_entry],
                    },
                );
            }
        }

        self.bump(&mut inner);
        Ok(tracking_id)
    }

    /// Periodic watchdog check: triggers an SSE update immediately whenever any
    /// feed transitions between `Live` and `Stale`.
    pub async fn check_staleness_transitions(&self) -> bool {
        let now = Instant::now();
        let mut inner = self.inner.write().await;
        let mut any_changed = false;
        for feed in inner.feeds.values_mut() {
            let current = feed.compute_status(now);
            if current != feed.last_reported_status {
                feed.last_reported_status = current;
                any_changed = true;
            }
        }
        if any_changed {
            self.bump(&mut inner);
        }
        any_changed
    }

    /// Returns the raw EIDO JSON for `(source_id, tracking_id)`.
    pub async fn raw_eido(&self, source_id: &str, tracking_id: &str) -> Option<Value> {
        let inner = self.inner.read().await;
        inner
            .incidents
            .get(&(source_id.to_owned(), tracking_id.to_owned()))
            .map(|s| s.raw_eido.clone())
    }

    /// Builds a complete board snapshot for HTTP/SSE delivery.
    pub async fn snapshot(&self) -> BoardSnapshot {
        let now_inst = Instant::now();
        let now_wall = OffsetDateTime::now_utc();
        let inner = self.inner.read().await;

        // Index which sources share an exact NENA tracking ID.
        let mut tracking_sources: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (src, tid) in inner.incidents.keys() {
            tracking_sources
                .entry(tid.as_str())
                .or_default()
                .insert(src.as_str());
        }

        // Count incidents per feed by bucket.
        let mut counts: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
        for stored in inner.incidents.values() {
            let entry = counts.entry(stored.source_id.as_str()).or_default();
            match stored.incident.bucket {
                QueueBucket::Holding => entry.0 += 1,
                QueueBucket::Active => entry.1 += 1,
                QueueBucket::Closed => entry.2 += 1,
            }
        }

        let mut feed_health_map: BTreeMap<&str, FeedHealth> = BTreeMap::new();
        let mut feeds = Vec::with_capacity(inner.feeds.len());
        for feed in inner.feeds.values() {
            let (holding, active, closed) =
                counts.get(feed.id.as_str()).copied().unwrap_or((0, 0, 0));
            let health = feed.to_health(now_inst, holding, active, closed);
            feed_health_map.insert(feed.id.as_str(), health.clone());
            feeds.push(health);
        }

        let mut incidents: Vec<BoardIncidentView> = inner
            .incidents
            .values()
            .map(|stored| {
                let fh = feed_health_map.get(stored.source_id.as_str());
                let shared_with_sources: Vec<String> = tracking_sources
                    .get(stored.incident.tracking_id.as_str())
                    .into_iter()
                    .flat_map(|set| set.iter())
                    .filter(|&&s| s != stored.source_id.as_str())
                    .map(|s| {
                        feed_health_map
                            .get(*s)
                            .map(|f| f.name.clone())
                            .unwrap_or_else(|| (*s).to_owned())
                    })
                    .collect();

                BoardIncidentView {
                    source_id: stored.source_id.clone(),
                    source_name: fh
                        .map(|f| f.name.clone())
                        .unwrap_or_else(|| stored.source_id.clone()),
                    feed_status: fh.map(|f| f.status).unwrap_or(FeedStatus::Disconnected),
                    feed_stale: fh.is_none_or(|f| f.is_stale),
                    feed_last_pulse_ms: fh.and_then(|f| f.last_pulse_ms),
                    shared_with_sources,
                    first_seen_ms: stored.first_seen_ms,
                    last_received_ms: stored.last_received_ms,
                    history: stored.history.clone(),
                    incident: stored.incident.clone(),
                }
            })
            .collect();

        // Sort: highest priority first, then oldest opened first (longest-waiting on top).
        incidents.sort_by(|a, b| {
            let pa = a.incident.priority_common.unwrap_or(0);
            let pb = b.incident.priority_common.unwrap_or(0);
            pb.cmp(&pa)
                .then_with(|| a.incident.opened_at_ms.cmp(&b.incident.opened_at_ms))
                .then_with(|| a.source_id.cmp(&b.source_id))
                .then_with(|| a.incident.incident_number.cmp(&b.incident.incident_number))
        });

        BoardSnapshot {
            server_now: now_wall
                .format(&Rfc3339)
                .unwrap_or_else(|_| "unknown".to_owned()),
            server_now_ms: to_unix_ms(now_wall),
            stale_after_secs: inner.stale_after_secs,
            feeds,
            incidents,
        }
    }
}

fn format_units_summary(inc: &BoardIncident) -> String {
    if inc.units.is_empty() {
        return "None assigned".to_owned();
    }
    inc.units
        .iter()
        .map(|u| format!("{}:{}", u.radio_name, u.status_short))
        .collect::<Vec<_>>()
        .join(", ")
}

fn to_unix_ms(dt: OffsetDateTime) -> i64 {
    let nanos = dt.unix_timestamp_nanos();
    i64::try_from(nanos / 1_000_000).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::QueueBucket;
    use seamline_convey::MtlsConfig;
    use std::path::PathBuf;

    fn dummy_source(id: &str) -> SourceFeedConfig {
        let mtls = MtlsConfig {
            ca_cert_pem: PathBuf::from("ca.pem"),
            cert_pem: PathBuf::from("client.pem"),
            key_pem: PathBuf::from("client.key"),
        };
        SourceFeedConfig::new(id, "Harlow Test", "wss://localhost:1/ws", mtls)
    }

    #[tokio::test]
    async fn previously_active_call_never_regresses_to_holding() {
        let state = BoardState::new(&[dummy_source("harlow")], 30);

        let active_eido = serde_json::json!({
            "$id": "urn:emergency:uid:incidentid:t1:cad.harlow.example",
            "eidoVersion": "1.0",
            "lastUpdateTimeStamp": "2026-12-03T17:50:00Z",
            "issuingElementIdentification": "cad.harlow.example",
            "updatedByAgencyReference": { "$ref": "harlow.example" },
            "agencyComponent": [{
                "$id": "harlow.example",
                "lastUpdateTimeStamp": "2026-12-03T17:50:00Z",
                "updatedByAgencyReference": { "$ref": "harlow.example" },
                "agencyRoleDescriptionRegistryText": ["Dispatched"],
                "agencyType": ["psap"]
            }],
            "incidentComponent": {
                "$id": "urn:emergency:uid:eidodatacomponent:t1inc:harlow.example",
                "lastUpdateTimeStamp": "2026-12-03T17:50:00Z",
                "updatedByAgencyReference": { "$ref": "harlow.example" },
                "internalIncidentId": "26-0009",
                "incidentTypeCommonRegistryText": "FSTRU",
                "incidentStatusCommonRegistryText": ["Active", "ResourcesAssigned"]
            }
        });
        let unassigned_open_eido = serde_json::json!({
            "$id": "urn:emergency:uid:incidentid:t1:cad.harlow.example",
            "eidoVersion": "1.0",
            "lastUpdateTimeStamp": "2026-12-03T17:55:00Z",
            "issuingElementIdentification": "cad.harlow.example",
            "updatedByAgencyReference": { "$ref": "harlow.example" },
            "agencyComponent": [{
                "$id": "harlow.example",
                "lastUpdateTimeStamp": "2026-12-03T17:50:00Z",
                "updatedByAgencyReference": { "$ref": "harlow.example" },
                "agencyRoleDescriptionRegistryText": ["Dispatched"],
                "agencyType": ["psap"]
            }],
            "incidentComponent": {
                "$id": "urn:emergency:uid:eidodatacomponent:t1inc:harlow.example",
                "lastUpdateTimeStamp": "2026-12-03T17:55:00Z",
                "updatedByAgencyReference": { "$ref": "harlow.example" },
                "internalIncidentId": "26-0009",
                "incidentTypeCommonRegistryText": "FSTRU",
                "incidentStatusCommonRegistryText": ["Active"]
            }
        });

        state
            .ingest_eido("harlow", active_eido)
            .await
            .expect("ingest active");
        state
            .ingest_eido("harlow", unassigned_open_eido)
            .await
            .expect("ingest open unassigned");

        let snap = state.snapshot().await;
        assert_eq!(snap.incidents.len(), 1);
        assert_eq!(snap.incidents[0].incident.bucket, QueueBucket::Active);
        assert_eq!(
            snap.incidents[0].incident.status_label,
            "Active (Unassigned)"
        );
        assert_eq!(
            snap.incidents[0].history.last().map(|h| h.status.as_str()),
            Some("Active (Unassigned)")
        );
    }
}
