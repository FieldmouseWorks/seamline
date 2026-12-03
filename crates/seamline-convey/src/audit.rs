//! Local structured JSONL audit trail matching NENA-STA-024 section 3.14
//! LogEvent types (`docs/GAPS.md`, G-41).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Incoming,
    Outgoing,
}

/// One structured STA-024 section 3.14 audit event.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub log_event_type: String,
    pub timestamp: String,
    pub direction: Direction,
    pub peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_socket_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AuditRecord {
    pub fn new(
        log_event_type: impl Into<String>,
        direction: Direction,
        peer_id: impl Into<String>,
    ) -> Self {
        let timestamp = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
        Self {
            log_event_type: log_event_type.into(),
            timestamp,
            direction,
            peer_id: peer_id.into(),
            web_socket_id: None,
            query_id: None,
            subscription_id: None,
            incident_id: None,
            status_code: None,
            detail: None,
        }
    }
}

/// Thread-safe append-only JSONL audit sink (optionally writing to disk and/or
/// capturing records in memory for tests).
#[derive(Debug, Clone, Default)]
pub struct AuditLog {
    inner: Arc<Mutex<AuditInner>>,
}

#[derive(Debug, Default)]
struct AuditInner {
    path: Option<PathBuf>,
    records: Vec<AuditRecord>,
    keep_in_memory: bool,
}

impl AuditLog {
    pub fn noop() -> Self {
        Self::default()
    }

    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(AuditInner {
                path: None,
                records: Vec::new(),
                keep_in_memory: true,
            })),
        }
    }

    pub fn to_file(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        // Touch/validate writability up front.
        OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(AuditInner {
                path: Some(path),
                records: Vec::new(),
                keep_in_memory: false,
            })),
        })
    }

    pub fn record(&self, event: AuditRecord) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if let Some(path) = &guard.path
            && let Ok(line) = serde_json::to_string(&event)
            && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(file, "{line}");
        }
        if guard.keep_in_memory {
            guard.records.push(event);
        }
    }

    pub fn snapshot(&self) -> Vec<AuditRecord> {
        self.inner
            .lock()
            .map(|g| g.records.clone())
            .unwrap_or_default()
    }
}
