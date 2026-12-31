//! Independent raw-JSON validator for Seamline Incident Exchange (`SIX`) v0.1.
//!
//! Validates untrusted raw [`serde_json::Value`] documents against:
//! 1. The embedded offline JSON Schema Draft 2020-12 definitions from
//!    `spec/schemas/` with RFC 3339 `format` assertions enabled;
//! 2. Pinned NENA/APCO Chapter 3 static code lists from `seamline-eido::registry`
//!    whenever `registries` declares `nena:sta021.1b:*`.
//!
//! Per ROADMAP Rule 6, this module never depends on `seamline-six` typed models
//! or producers so it can independently judge feeds from any implementation.

use std::fmt::Write as _;
use std::sync::OnceLock;

use seamline_eido::registry::{
    DispositionCode, IncidentStatusCommon, IncidentTypeCommon, PrimaryUnitStatus,
    ResourceTypeCommon, SecondaryUnitStatus,
};
use serde::Serialize;
use serde_json::Value;

const COMMON_SCHEMA_URI: &str = "https://seamline.example/schemas/six/v0.1/common.schema.json";

const COMMON_SCHEMA_JSON: &str = include_str!("../../../spec/schemas/common.schema.json");
const DISCOVERY_SCHEMA_JSON: &str = include_str!("../../../spec/schemas/discovery.schema.json");
const INCIDENT_FEED_SCHEMA_JSON: &str =
    include_str!("../../../spec/schemas/incident-feed.schema.json");
const INCIDENT_DETAIL_SCHEMA_JSON: &str =
    include_str!("../../../spec/schemas/incident-detail.schema.json");
const RESOURCE_FEED_SCHEMA_JSON: &str =
    include_str!("../../../spec/schemas/resource-feed.schema.json");

/// Default decompressed roster/resource feed byte limit (`spec/http.md §2`).
pub const DEFAULT_MAX_FEED_BYTES: usize = 10 * 1024 * 1024;
/// Default decompressed detail document byte limit (`spec/http.md §2`).
pub const DEFAULT_MAX_DETAIL_BYTES: usize = 1024 * 1024;
/// Default compressed payload byte limit (`spec/http.md §2`).
pub const DEFAULT_MAX_COMPRESSED_BYTES: usize = 1024 * 1024;

/// Which of the four `SIX` v0.1 JSON document kinds a payload declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SixDocumentKind {
    Discovery,
    IncidentFeed,
    IncidentDetail,
    ResourceFeed,
}

impl SixDocumentKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::IncidentFeed => "incidents",
            Self::IncidentDetail => "incident_detail",
            Self::ResourceFeed => "resources",
        }
    }

    pub fn default_max_decompressed_bytes(self) -> usize {
        match self {
            Self::IncidentFeed | Self::ResourceFeed => DEFAULT_MAX_FEED_BYTES,
            Self::IncidentDetail | Self::Discovery => DEFAULT_MAX_DETAIL_BYTES,
        }
    }
}

/// Result of checking one raw-JSON `SIX` v0.1 document.
#[derive(Debug, Clone, Serialize)]
pub struct SixReport {
    pub kind: Option<SixDocumentKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<usize>,
    pub schema_errors: Vec<String>,
    pub registry_errors: Vec<String>,
    /// Declared `registries` entries referencing editions not installed locally.
    /// Reported explicitly rather than silently treated as verified.
    pub unverified_registries: Vec<String>,
}

impl SixReport {
    /// True when the document matches a recognized `SIX` v0.1 schema with zero
    /// schema errors and zero declared-registry membership errors.
    pub fn passed(&self) -> bool {
        self.kind.is_some() && self.schema_errors.is_empty() && self.registry_errors.is_empty()
    }

    /// Plain-text summary suitable for CLI output.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let kind_str = self.kind.map_or("unknown", SixDocumentKind::label);
        let _ = writeln!(out, "  kind       {kind_str}");
        if let Some(bytes) = self.bytes {
            let _ = writeln!(out, "  bytes      {bytes}");
        }
        if self.schema_errors.is_empty() {
            out.push_str("  schema     PASS     0 errors (Draft 2020-12 + format)\n");
        } else {
            let _ = writeln!(
                out,
                "  schema     FAIL     {} error(s)",
                self.schema_errors.len()
            );
            for err in &self.schema_errors {
                let _ = writeln!(out, "             {err}");
            }
        }
        if self.registry_errors.is_empty() {
            out.push_str("  registries PASS     0 errors\n");
        } else {
            let _ = writeln!(
                out,
                "  registries FAIL     {} error(s)",
                self.registry_errors.len()
            );
            for err in &self.registry_errors {
                let _ = writeln!(out, "             {err}");
            }
        }
        for unverified in &self.unverified_registries {
            let _ = writeln!(out, "  registry   UNVERIFIED {unverified}");
        }
        out
    }
}

struct CompiledValidators {
    discovery: jsonschema::Validator,
    incident_feed: jsonschema::Validator,
    incident_detail: jsonschema::Validator,
    resource_feed: jsonschema::Validator,
}

impl CompiledValidators {
    fn build() -> Self {
        let parse = |raw: &str, name: &str| -> Value {
            serde_json::from_str(raw)
                .unwrap_or_else(|e| panic!("embedded SIX schema {name} is invalid JSON: {e}"))
        };
        let common_val = parse(COMMON_SCHEMA_JSON, "common.schema.json");
        let registry = jsonschema::Registry::new()
            .add(
                COMMON_SCHEMA_URI,
                jsonschema::Resource::from_contents(common_val),
            )
            .expect("embedded common schema resource must register")
            .prepare()
            .expect("embedded SIX Draft 2020-12 registry must prepare");

        let compile = |raw: &str, name: &str| {
            let val = parse(raw, name);
            jsonschema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .should_validate_formats(true)
                .with_registry(&registry)
                .build(&val)
                .unwrap_or_else(|e| panic!("embedded SIX schema {name} failed to compile: {e}"))
        };

        Self {
            discovery: compile(DISCOVERY_SCHEMA_JSON, "discovery.schema.json"),
            incident_feed: compile(INCIDENT_FEED_SCHEMA_JSON, "incident-feed.schema.json"),
            incident_detail: compile(INCIDENT_DETAIL_SCHEMA_JSON, "incident-detail.schema.json"),
            resource_feed: compile(RESOURCE_FEED_SCHEMA_JSON, "resource-feed.schema.json"),
        }
    }

    fn get() -> &'static Self {
        static VALIDATORS: OnceLock<CompiledValidators> = OnceLock::new();
        VALIDATORS.get_or_init(Self::build)
    }

    fn validator_for(&self, kind: SixDocumentKind) -> &jsonschema::Validator {
        match kind {
            SixDocumentKind::Discovery => &self.discovery,
            SixDocumentKind::IncidentFeed => &self.incident_feed,
            SixDocumentKind::IncidentDetail => &self.incident_detail,
            SixDocumentKind::ResourceFeed => &self.resource_feed,
        }
    }
}

/// Detects the `SIX` v0.1 document kind from top-level discriminator fields.
pub fn detect_kind(doc: &Value) -> Option<SixDocumentKind> {
    let obj = doc.as_object()?;
    match obj.get("kind").and_then(Value::as_str) {
        Some("incidents") => Some(SixDocumentKind::IncidentFeed),
        Some("incident_detail") => Some(SixDocumentKind::IncidentDetail),
        Some("resources") => Some(SixDocumentKind::ResourceFeed),
        None if obj.contains_key("versions") => Some(SixDocumentKind::Discovery),
        _ => None,
    }
}

/// Checks a raw JSON `SIX` v0.1 document against the embedded Draft 2020-12
/// schemas (with format assertions) and locally installed US NENA/APCO code lists.
pub fn check(doc: &Value) -> SixReport {
    check_with_size(doc, None, None)
}

/// Like [`check`], but also enforces the default decompressed byte ceiling for
/// the detected document kind (`spec/http.md §2`).
pub fn check_bytes(raw_bytes: usize, doc: &Value) -> SixReport {
    check_with_size(doc, Some(raw_bytes), None)
}

/// Checks `doc` against an explicitly expected [`SixDocumentKind`], rejecting
/// payloads whose kind does not match.
pub fn check_expected(
    expected_kind: SixDocumentKind,
    raw_bytes: Option<usize>,
    doc: &Value,
) -> SixReport {
    check_with_size(doc, raw_bytes, Some(expected_kind))
}

fn check_with_size(
    doc: &Value,
    raw_bytes: Option<usize>,
    expected_kind: Option<SixDocumentKind>,
) -> SixReport {
    let detected = detect_kind(doc);
    let kind = match (expected_kind, detected) {
        (Some(exp), Some(actual)) if exp != actual => {
            return SixReport {
                kind: Some(actual),
                bytes: raw_bytes,
                schema_errors: vec![format!(
                    "expected SIX document kind {:?}, found {:?}",
                    exp.label(),
                    actual.label()
                )],
                registry_errors: Vec::new(),
                unverified_registries: Vec::new(),
            };
        }
        (Some(exp), None) => {
            let mut errs: Vec<String> = CompiledValidators::get()
                .validator_for(exp)
                .iter_errors(doc)
                .map(|e| format!("{}: {e}", e.instance_path()))
                .collect();
            if errs.is_empty() {
                errs.push(format!(
                    "document does not match expected SIX kind {:?}",
                    exp.label()
                ));
            }
            errs.sort();
            return SixReport {
                kind: None,
                bytes: raw_bytes,
                schema_errors: errs,
                registry_errors: Vec::new(),
                unverified_registries: Vec::new(),
            };
        }
        (None, None) => {
            return SixReport {
                kind: None,
                bytes: raw_bytes,
                schema_errors: vec![
                    "unrecognized SIX v0.1 document: expected kind in [\"incidents\", \"incident_detail\", \"resources\"] or discovery manifest with \"versions\"".to_owned(),
                ],
                registry_errors: Vec::new(),
                unverified_registries: Vec::new(),
            };
        }
        (_, Some(actual)) => actual,
    };

    let mut schema_errors: Vec<String> = CompiledValidators::get()
        .validator_for(kind)
        .iter_errors(doc)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    if let Some(bytes) = raw_bytes {
        let limit = kind.default_max_decompressed_bytes();
        if bytes > limit {
            schema_errors.push(format!(
                "document size {bytes} bytes exceeds SIX v0.1 default ceiling of {limit} bytes for {}",
                kind.label()
            ));
        }
    }
    schema_errors.sort();

    let (registry_errors, unverified_registries) = check_declared_registries(doc);

    SixReport {
        kind: Some(kind),
        bytes: raw_bytes,
        schema_errors,
        registry_errors,
        unverified_registries,
    }
}

/// Validates mapped common codes against pinned NENA/APCO static code lists
/// whenever `registries` declares `nena:sta021.1b:*` (ROADMAP Rule 5).
/// Unrecognized registry identifiers are returned in `unverified_registries`.
pub fn check_declared_registries(doc: &Value) -> (Vec<String>, Vec<String>) {
    let mut errs = Vec::new();
    let mut unverified = Vec::new();
    let Some(regs) = doc.get("registries").and_then(Value::as_object) else {
        return (errs, unverified);
    };

    let mut check_inc_type = false;
    let mut check_inc_status = false;
    let mut check_disp = false;
    let mut check_pri_unit = false;
    let mut check_sec_unit = false;
    let mut check_res_type = false;

    for (key, val) in regs {
        let Some(edition) = val.as_str() else {
            continue;
        };
        match (key.as_str(), edition) {
            ("incidentType", "nena:sta021.1b:3.2") => check_inc_type = true,
            ("incidentStatus", "nena:sta021.1b:3.3") => check_inc_status = true,
            ("disposition", "nena:sta021.1b:3.5") => check_disp = true,
            ("primaryUnitStatus", "nena:sta021.1b:3.9") => check_pri_unit = true,
            ("secondaryUnitStatus", "nena:sta021.1b:3.10") => check_sec_unit = true,
            ("resourceType", "nena:sta021.1b:3.11") => check_res_type = true,
            _ => unverified.push(format!("{key}={edition}")),
        }
    }
    unverified.sort();

    let check_unit_status = |ctx: &str, status: &Value, errs: &mut Vec<String>| {
        if check_pri_unit
            && let Some(c) = status.get("primary").and_then(Value::as_str)
            && PrimaryUnitStatus::new(c).is_err()
        {
            errs.push(format!("{ctx}.primary {c:?} not in nena:sta021.1b:3.9"));
        }
        if check_sec_unit && let Some(secs) = status.get("secondary").and_then(Value::as_array) {
            for s in secs.iter().filter_map(Value::as_str) {
                if SecondaryUnitStatus::new(s).is_err() {
                    errs.push(format!("{ctx}.secondary {s:?} not in nena:sta021.1b:3.10"));
                }
            }
        }
    };

    let check_unit_codes = |ctx: &str, u: &Value, errs: &mut Vec<String>| {
        if check_res_type
            && let Some(c) = u
                .get("kind")
                .and_then(|k| k.get("common"))
                .and_then(Value::as_str)
            && ResourceTypeCommon::new(c).is_err()
        {
            errs.push(format!(
                "{ctx}.kind.common {c:?} not in nena:sta021.1b:3.11"
            ));
        }
        if let Some(status) = u.get("status") {
            check_unit_status(&format!("{ctx}.status"), status, errs);
        }
    };

    let check_timeline = |ctx: &str, timeline: &[Value], errs: &mut Vec<String>| {
        for (t_idx, ev) in timeline.iter().enumerate() {
            if let Some(status) = ev.get("status") {
                check_unit_status(&format!("{ctx}.timeline[{t_idx}].status"), status, errs);
            }
            if check_inc_status
                && let Some(arr) = ev
                    .get("incidentStatus")
                    .and_then(|st| st.get("common"))
                    .and_then(Value::as_array)
            {
                for s in arr.iter().filter_map(Value::as_str) {
                    if IncidentStatusCommon::new(s).is_err() {
                        errs.push(format!(
                            "{ctx}.timeline[{t_idx}].incidentStatus.common {s:?} not in nena:sta021.1b:3.3"
                        ));
                    }
                }
            }
        }
    };

    if let Some(incidents) = doc.get("incidents").and_then(Value::as_array) {
        for (idx, inc) in incidents.iter().enumerate() {
            if check_inc_type
                && let Some(c) = inc
                    .get("type")
                    .and_then(|t| t.get("common"))
                    .and_then(Value::as_str)
                && IncidentTypeCommon::new(c).is_err()
            {
                errs.push(format!(
                    "incidents[{idx}].type.common {c:?} not in nena:sta021.1b:3.2"
                ));
            }
            if check_inc_status
                && let Some(arr) = inc
                    .get("status")
                    .and_then(|st| st.get("common"))
                    .and_then(Value::as_array)
            {
                for s in arr.iter().filter_map(Value::as_str) {
                    if IncidentStatusCommon::new(s).is_err() {
                        errs.push(format!(
                            "incidents[{idx}].status.common {s:?} not in nena:sta021.1b:3.3"
                        ));
                    }
                }
            }
            if check_disp && let Some(arr) = inc.get("dispositions").and_then(Value::as_array) {
                for d in arr {
                    if let Some(c) = d.get("common").and_then(Value::as_str)
                        && DispositionCode::new(c).is_err()
                    {
                        errs.push(format!(
                            "incidents[{idx}].dispositions.common {c:?} not in nena:sta021.1b:3.5"
                        ));
                    }
                }
            }
            if let Some(units) = inc.get("units").and_then(Value::as_array) {
                for (u_idx, u) in units.iter().enumerate() {
                    check_unit_codes(&format!("incidents[{idx}].units[{u_idx}]"), u, &mut errs);
                }
            }
            if let Some(timeline) = inc.get("timeline").and_then(Value::as_array) {
                check_timeline(&format!("incidents[{idx}]"), timeline, &mut errs);
            }
        }
    }

    if let Some(resources) = doc.get("resources").and_then(Value::as_array) {
        for (idx, res) in resources.iter().enumerate() {
            check_unit_codes(&format!("resources[{idx}]"), res, &mut errs);
        }
    }

    errs.sort();
    (errs, unverified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_registry_edition_is_reported_unverified() {
        let doc = json!({
            "version": "0.1",
            "kind": "incidents",
            "publisher": "cad.harlow.example",
            "agency": "harlow.example",
            "feed": "regional-fire",
            "generation": "g1",
            "sequence": 1,
            "publishedAt": "2026-12-03T18:00:00Z",
            "registries": { "incidentType": "other:custom:1.0" },
            "source": { "mode": "roster", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:00Z" },
            "incidents": []
        });
        let report = check(&doc);
        assert!(report.passed());
        assert_eq!(
            report.unverified_registries,
            vec!["incidentType=other:custom:1.0"]
        );
    }

    #[test]
    fn oversized_feed_is_rejected_by_check_bytes() {
        let doc = json!({
            "version": "0.1",
            "kind": "incidents",
            "publisher": "cad.harlow.example",
            "agency": "harlow.example",
            "feed": "regional-fire",
            "generation": "g1",
            "sequence": 1,
            "publishedAt": "2026-12-03T18:00:00Z",
            "source": { "mode": "roster", "coverage": "complete", "verifiedAt": "2026-12-03T18:00:00Z" },
            "incidents": []
        });
        let report = check_bytes(DEFAULT_MAX_FEED_BYTES + 1, &doc);
        assert!(!report.passed());
        assert!(
            report
                .schema_errors
                .iter()
                .any(|e| e.contains("exceeds SIX v0.1 default ceiling"))
        );
    }
}
