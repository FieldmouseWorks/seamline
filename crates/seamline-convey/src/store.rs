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
    #[error(
        "non-incident resource EIDO is missing a non-empty `emergencyResourceComponent[*].$id`"
    )]
    MissingResourceId,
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

/// One non-incident resource snapshot (NENA-STA-021 §2.4 unique string `0`),
/// stored individually per `(issuer, resource_id)` rather than deep-cloning
/// sibling resources across multi-resource documents (`docs/GAPS.md`, G-36).
#[derive(Debug, Clone)]
pub struct StoredResource {
    pub root_id: String,
    pub issuer: String,
    pub resource_id: String,
    pub resource: Value,
    pub last_update: Option<String>,
    pub raw_bytes: usize,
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

fn is_non_incident_eido(incident_id: &str) -> bool {
    let mut parts = incident_id.split(':');
    matches!(
        (
            parts.next().map(str::to_ascii_lowercase).as_deref(),
            parts.next().map(str::to_ascii_lowercase).as_deref(),
            parts.next().map(str::to_ascii_lowercase).as_deref(),
            parts.next().map(str::to_ascii_lowercase).as_deref(),
            parts.next(),
        ),
        (
            Some("urn"),
            Some("emergency"),
            Some("uid"),
            Some("incidentid"),
            Some("0")
        )
    )
}

fn extract_non_incident_resources(
    eido: &Value,
    root_id: &str,
    raw_bytes: usize,
) -> Result<Vec<StoredResource>, PublishError> {
    let issuer = eido
        .get("issuingElementIdentification")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(root_id)
        .to_ascii_lowercase();
    let last_update = eido
        .get("lastUpdateTimeStamp")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let resources = eido
        .get("emergencyResourceComponent")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or(PublishError::MissingResourceId)?;

    let mut extracted = Vec::with_capacity(resources.len());
    for res in resources {
        let rid = res
            .get("$id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(PublishError::MissingResourceId)?
            .to_owned();
        extracted.push(StoredResource {
            root_id: root_id.to_owned(),
            issuer: issuer.clone(),
            resource_id: rid,
            resource: res.clone(),
            last_update: last_update.clone(),
            raw_bytes,
        });
    }
    Ok(extracted)
}

/// In-memory current-state store for published EIDOs.
///
/// Incident EIDOs are keyed by root `$id` (`Incident Tracking Identifier`).
/// Non-incident resource EIDOs using NENA-STA-021 §2.4's shared unique string
/// `0` (`urn:emergency:uid:incidentid:0:<element>`) are stored separately keyed
/// by `(issuingElementIdentification, resource.$id)` and kept off the incident
/// broadcast channel so fleet updates never leak to incident subscribers
/// (`docs/GAPS.md`, G-36).
#[derive(Clone)]
pub struct IncidentStore {
    inner: Arc<RwLock<BTreeMap<String, StoredIncident>>>,
    resources: Arc<RwLock<BTreeMap<(String, String), StoredResource>>>,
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
            resources: Arc::new(RwLock::new(BTreeMap::new())),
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

        if is_non_incident_eido(&incident_id) {
            let extracted = extract_non_incident_resources(&eido, &incident_id, bytes.len())?;
            {
                let mut rmap = self
                    .resources
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for item in extracted {
                    rmap.insert((item.issuer.clone(), item.resource_id.clone()), item);
                }
            }
            // Deliberately kept off `self.tx` (the incident broadcast bus) so
            // STA-024 `"new"` incident subscribers never receive non-incident
            // fleet records without a dedicated resource subscription.
            return Ok(StoredIncident {
                incident_id,
                eido,
                raw_bytes: bytes.len(),
                closed: false,
                closed_at: None,
            });
        }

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

    /// Returns all stored non-incident resource records (NENA-STA-021 §2.4 unique string `0`),
    /// stored individually per `(issuingElementIdentification, resource.$id)`.
    pub fn resources(&self) -> Vec<StoredResource> {
        let map = self
            .resources
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_incident_resource_eidos_isolate_from_incidents_and_avoid_stale_clones() {
        let store = IncidentStore::new(None);
        let mut rx = store.subscribe_updates();

        // Publish multi-resource EIDO [E41, M12], then update E41 alone.
        let batch = serde_json::json!({
            "$id": "urn:emergency:uid:incidentid:0:cad.harlowcounty911.example",
            "eidoVersion": "1.0",
            "issuingElementIdentification": "cad.harlowcounty911.example",
            "emergencyResourceComponent": [
                {
                    "$id": "urn:emergency:uid:eidodatacomponent:res184:riverbendfire.example",
                    "emergencyResourceName": "E41",
                    "primaryUnitStatusRegistryText": "Available"
                },
                {
                    "$id": "urn:emergency:uid:eidodatacomponent:res212:harlowems.example",
                    "emergencyResourceName": "M12",
                    "primaryUnitStatusRegistryText": "Available"
                }
            ]
        });
        let e41_updated = serde_json::json!({
            "$id": "urn:emergency:uid:incidentid:0:cad.harlowcounty911.example",
            "eidoVersion": "1.0",
            "issuingElementIdentification": "cad.harlowcounty911.example",
            "emergencyResourceComponent": [
                {
                    "$id": "urn:emergency:uid:eidodatacomponent:res184:riverbendfire.example",
                    "emergencyResourceName": "E41",
                    "primaryUnitStatusRegistryText": "NotAvailable"
                }
            ]
        });
        let missing_id = serde_json::json!({
            "$id": "urn:emergency:uid:incidentid:0:cad.harlowcounty911.example",
            "eidoVersion": "1.0",
            "issuingElementIdentification": "cad.harlowcounty911.example",
            "emergencyResourceComponent": [{ "emergencyResourceName": "BAD" }]
        });

        store
            .publish_bytes(&serde_json::to_vec(&batch).expect("vec batch"))
            .expect("publish batch");
        store
            .publish_bytes(&serde_json::to_vec(&e41_updated).expect("vec e41"))
            .expect("publish updated e41");
        assert!(matches!(
            store.publish_bytes(&serde_json::to_vec(&missing_id).expect("vec bad")),
            Err(PublishError::MissingResourceId)
        ));

        // Incident broadcast channel must NOT receive non-incident fleet updates.
        assert!(rx.try_recv().is_err());
        assert!(store.active_incidents().is_empty());

        let resources = store.resources();
        assert_eq!(resources.len(), 2);
        let e41 = resources
            .iter()
            .find(|r| r.resource["emergencyResourceName"] == "E41")
            .expect("E41 present");
        let m12 = resources
            .iter()
            .find(|r| r.resource["emergencyResourceName"] == "M12")
            .expect("M12 present");
        assert_eq!(
            e41.resource["primaryUnitStatusRegistryText"],
            "NotAvailable"
        );
        assert_eq!(m12.resource["primaryUnitStatusRegistryText"], "Available");
    }
}
