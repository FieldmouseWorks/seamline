//! Thread-safe EIDO incident store and update broadcast bus for the
//! NENA-STA-024 notifier and Retrieval Service.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::broadcast;

use crate::protocol::{CLOSED_INCIDENT_GRACE_SECS, MAX_EIDO_BYTES};

/// Optional validation hook run before accepting an EIDO into the notifier
/// (e.g. `seamline-check` OpenAPI schema + 28 rules in `seamline-cli`).
pub type EidoValidator = Arc<dyn Fn(&[u8], &Value) -> Result<(), String> + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error(
        "EIDO payload is {bytes} bytes, exceeding the {MAX_EIDO_BYTES}-byte (10 MiB) STA-024 limit"
    )]
    TooLarge { bytes: usize },
    #[error("invalid EIDO JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("EIDO is missing a non-empty root `$id` (Incident Tracking Identifier)")]
    MissingIncidentId,
    #[error("EIDO rejected by validator: {0}")]
    ValidationFailed(String),
}

/// One EIDO snapshot stored by the notifier.
#[derive(Debug, Clone)]
pub struct StoredIncident {
    pub incident_id: String,
    pub eido: Value,
    pub raw_bytes: usize,
    pub closed: bool,
    pub closed_at: Option<Instant>,
}

/// Broadcast notification emitted whenever the store accepts an EIDO update.
#[derive(Debug, Clone)]
pub struct StoreUpdate {
    pub incident: StoredIncident,
    /// True when the incident was newly created or reopened from Closed
    /// (triggers `"new"` subscriptions per STA-024 section 3.3.1).
    pub notify_new_subscribers: bool,
}

fn is_closed_eido(eido: &Value) -> bool {
    eido.get("incidentComponent")
        .and_then(|inc| inc.get("incidentStatusCommonRegistryText"))
        .and_then(Value::as_array)
        .is_some_and(|statuses| {
            statuses.iter().any(|s| {
                s.as_str()
                    .is_some_and(|v| v == "Closed" || v == "Cancelled")
            })
        })
}

/// In-memory current-state store for published EIDOs.
#[derive(Clone)]
pub struct IncidentStore {
    inner: Arc<RwLock<BTreeMap<String, StoredIncident>>>,
    tx: broadcast::Sender<StoreUpdate>,
    validator: Option<EidoValidator>,
    closed_grace: Duration,
}

impl Default for IncidentStore {
    fn default() -> Self {
        Self::new(None)
    }
}

impl IncidentStore {
    pub fn new(validator: Option<EidoValidator>) -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            inner: Arc::new(RwLock::new(BTreeMap::new())),
            tx,
            validator,
            closed_grace: Duration::from_secs(CLOSED_INCIDENT_GRACE_SECS),
        }
    }

    pub fn with_closed_grace(mut self, grace: Duration) -> Self {
        self.closed_grace = grace;
        self
    }

    /// Subscribes to live store update events.
    pub fn subscribe_updates(&self) -> broadcast::Receiver<StoreUpdate> {
        self.tx.subscribe()
    }

    /// Publishes raw UTF-8 EIDO JSON bytes, enforcing the 10 MiB ceiling and
    /// optional validator before updating state or notifying subscribers.
    pub fn publish_bytes(&self, bytes: &[u8]) -> Result<StoredIncident, PublishError> {
        if bytes.len() > MAX_EIDO_BYTES {
            return Err(PublishError::TooLarge { bytes: bytes.len() });
        }
        let eido: Value = serde_json::from_slice(bytes)?;
        let incident_id = eido
            .get("$id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(PublishError::MissingIncidentId)?
            .to_owned();

        if let Some(validator) = &self.validator {
            validator(bytes, &eido).map_err(PublishError::ValidationFailed)?;
        }

        let closed = is_closed_eido(&eido);
        let now = Instant::now();

        let (stored, notify_new_subscribers) = {
            let mut map = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let prev = map.get(&incident_id);
            let was_absent = prev.is_none();
            let was_closed = prev.is_some_and(|p| p.closed);
            let closed_at = if closed {
                prev.and_then(|p| p.closed_at).or(Some(now))
            } else {
                None
            };
            let stored = StoredIncident {
                incident_id: incident_id.clone(),
                eido,
                raw_bytes: bytes.len(),
                closed,
                closed_at,
            };
            map.insert(incident_id, stored.clone());
            // Per STA-024 section 3.3.1: notify "new" subscribers for new incidents
            // or closed incidents that reopen.
            let notify_new = was_absent || (was_closed && !closed);
            (stored, notify_new)
        };

        let _ = self.tx.send(StoreUpdate {
            incident: stored.clone(),
            notify_new_subscribers,
        });

        Ok(stored)
    }

    /// Returns all currently active (non-closed) incidents.
    pub fn active_incidents(&self) -> Vec<StoredIncident> {
        let map = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.values().filter(|i| !i.closed).cloned().collect()
    }

    /// Looks up one incident by its root `$id`.
    pub fn get(&self, incident_id: &str) -> Option<StoredIncident> {
        let map = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(incident_id).cloned()
    }

    /// Looks up one incident for a `"single"` subscription, enforcing the
    /// 5-minute closed-incident grace window from STA-024 section 3.3.1.
    pub fn get_for_single_subscribe(&self, incident_id: &str) -> Option<StoredIncident> {
        let inc = self.get(incident_id)?;
        if !inc.closed {
            return Some(inc);
        }
        let within_grace = inc
            .closed_at
            .is_some_and(|at| at.elapsed() <= self.closed_grace);
        within_grace.then_some(inc)
    }
}
