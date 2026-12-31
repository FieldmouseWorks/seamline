//! Draft 2020-12 JSON Schema (with format assertions), US-profile registry
//! validation, and semantic receiver conformance tests for Seamline Incident
//! Exchange (`SIX`) v0.1.
//!
//! Runs 100% offline with zero NENA schema dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use seamline_eido::registry::{
    DispositionCode, IncidentStatusCommon, IncidentTypeCommon, PrimaryUnitStatus,
    ResourceTypeCommon, SecondaryUnitStatus,
};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

const COMMON_SCHEMA_URI: &str = "https://seamline.example/schemas/six/v0.1/common.schema.json";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root")
}

fn read_json(path: &Path) -> Value {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

struct SixValidators {
    discovery: jsonschema::Validator,
    incident_feed: jsonschema::Validator,
    incident_detail: jsonschema::Validator,
    resource_feed: jsonschema::Validator,
}

impl SixValidators {
    fn load(root: &Path) -> Self {
        let schemas_dir = root.join("spec/schemas");
        let common_val = read_json(&schemas_dir.join("common.schema.json"));
        let registry = jsonschema::Registry::new()
            .add(
                COMMON_SCHEMA_URI,
                jsonschema::Resource::from_contents(common_val),
            )
            .expect("add common schema resource")
            .prepare()
            .expect("build SIX Draft 2020-12 schema registry");

        let build = |name: &str| {
            let schema_val = read_json(&schemas_dir.join(name));
            jsonschema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .should_validate_formats(true)
                .with_registry(&registry)
                .build(&schema_val)
                .unwrap_or_else(|e| panic!("compile {name}: {e}"))
        };

        Self {
            discovery: build("discovery.schema.json"),
            incident_feed: build("incident-feed.schema.json"),
            incident_detail: build("incident-detail.schema.json"),
            resource_feed: build("resource-feed.schema.json"),
        }
    }

    fn validator_for(&self, doc: &Value) -> &jsonschema::Validator {
        match doc.get("kind").and_then(Value::as_str) {
            Some("incidents") => &self.incident_feed,
            Some("incident_detail") => &self.incident_detail,
            Some("resources") => &self.resource_feed,
            None if doc.get("versions").is_some() => &self.discovery,
            other => panic!("cannot determine SIX schema for document with kind={other:?}"),
        }
    }

    fn errors(&self, doc: &Value) -> Vec<String> {
        let mut errs: Vec<String> = self
            .validator_for(doc)
            .iter_errors(doc)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        errs.sort();
        errs
    }
}

/// Validates mapped common codes against pinned NENA/APCO static code lists
/// whenever `registries` declares `nena:sta021.1b:*` (ROADMAP Rule 5).
fn check_declared_registries(doc: &Value) -> Vec<String> {
    let mut errs = Vec::new();
    let Some(regs) = doc.get("registries").and_then(Value::as_object) else {
        return errs;
    };
    let check_inc_type =
        regs.get("incidentType").and_then(Value::as_str) == Some("nena:sta021.1b:3.2");
    let check_inc_status =
        regs.get("incidentStatus").and_then(Value::as_str) == Some("nena:sta021.1b:3.3");
    let check_disp = regs.get("disposition").and_then(Value::as_str) == Some("nena:sta021.1b:3.5");
    let check_pri_unit =
        regs.get("primaryUnitStatus").and_then(Value::as_str) == Some("nena:sta021.1b:3.9");
    let check_sec_unit =
        regs.get("secondaryUnitStatus").and_then(Value::as_str) == Some("nena:sta021.1b:3.10");
    let check_res_type =
        regs.get("resourceType").and_then(Value::as_str) == Some("nena:sta021.1b:3.11");

    let check_unit_codes = |ctx: &str, u: &Value, errs: &mut Vec<String>| {
        if check_res_type
            && let Some(c) = u["kind"].get("common").and_then(Value::as_str)
            && ResourceTypeCommon::new(c).is_err()
        {
            errs.push(format!(
                "{ctx}.kind.common {c:?} not in nena:sta021.1b:3.11"
            ));
        }
        if check_pri_unit
            && let Some(c) = u["status"].get("primary").and_then(Value::as_str)
            && PrimaryUnitStatus::new(c).is_err()
        {
            errs.push(format!(
                "{ctx}.status.primary {c:?} not in nena:sta021.1b:3.9"
            ));
        }
        if check_sec_unit && let Some(secs) = u["status"].get("secondary").and_then(Value::as_array)
        {
            for s in secs.iter().filter_map(Value::as_str) {
                if SecondaryUnitStatus::new(s).is_err() {
                    errs.push(format!(
                        "{ctx}.status.secondary {s:?} not in nena:sta021.1b:3.10"
                    ));
                }
            }
        }
    };

    if let Some(incidents) = doc.get("incidents").and_then(Value::as_array) {
        for (idx, inc) in incidents.iter().enumerate() {
            if check_inc_type
                && let Some(c) = inc["type"].get("common").and_then(Value::as_str)
                && IncidentTypeCommon::new(c).is_err()
            {
                errs.push(format!(
                    "incidents[{idx}].type.common {c:?} not in nena:sta021.1b:3.2"
                ));
            }
            if check_inc_status
                && let Some(arr) = inc["status"].get("common").and_then(Value::as_array)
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
        }
    }

    if let Some(resources) = doc.get("resources").and_then(Value::as_array) {
        for (idx, res) in resources.iter().enumerate() {
            check_unit_codes(&format!("resources[{idx}]"), res, &mut errs);
        }
    }

    errs
}

fn sorted_json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    files.sort();
    files
}

#[test]
fn valid_conformance_fixtures_pass_schema_format_and_registry_checks() {
    let root = repo_root();
    let validators = SixValidators::load(&root);
    let files = sorted_json_files(&root.join("conformance/valid"));
    assert!(
        files.len() >= 10,
        "expected at least 10 valid conformance fixtures, found {}",
        files.len()
    );

    for file in files {
        let doc = read_json(&file);
        let errs = validators.errors(&doc);
        assert!(
            errs.is_empty(),
            "valid fixture {} failed schema validation:\n{}",
            file.display(),
            errs.join("\n")
        );
        let reg_errs = check_declared_registries(&doc);
        assert!(
            reg_errs.is_empty(),
            "valid fixture {} failed registry membership validation:\n{}",
            file.display(),
            reg_errs.join("\n")
        );
    }
}

#[test]
fn invalid_conformance_fixtures_are_rejected_by_schema_format_or_registry_checks() {
    let root = repo_root();
    let validators = SixValidators::load(&root);
    let files = sorted_json_files(&root.join("conformance/invalid"));
    assert!(
        files.len() >= 11,
        "expected at least 11 invalid conformance fixtures, found {}",
        files.len()
    );

    let mut saw_registry_rejection = false;
    for file in files {
        let doc = read_json(&file);
        let schema_errs = validators.errors(&doc);
        let reg_errs = check_declared_registries(&doc);
        if file
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == "unknown-registry-code.json")
        {
            assert!(
                schema_errs.is_empty(),
                "unknown-registry-code.json must be structurally valid Core Schema"
            );
            assert!(
                !reg_errs.is_empty(),
                "unknown-registry-code.json MUST fail declared registry validation"
            );
            saw_registry_rejection = true;
        } else {
            assert!(
                !schema_errs.is_empty(),
                "invalid fixture {} unexpectedly passed schema validation!",
                file.display()
            );
        }
    }
    assert!(
        saw_registry_rejection,
        "expected unknown-registry-code.json negative registry test"
    );
}

#[test]
fn priority_normalization_ranks_different_local_scales_equally() {
    let root = repo_root();
    let doc = read_json(&root.join("conformance/valid/roster-priority-normalization.json"));
    let incidents = doc["incidents"].as_array().expect("incidents array");

    let mut ranked: Vec<(&str, Option<i64>)> = incidents
        .iter()
        .map(|inc| {
            let id = inc["id"].as_str().expect("id");
            let prio = inc
                .get("priority")
                .and_then(|p| p.get("common"))
                .and_then(Value::as_i64);
            (id, prio)
        })
        .collect();

    ranked.sort_by(|a, b| match (a.1, b.1) {
        (Some(pa), Some(pb)) => pb.cmp(&pa).then_with(|| a.0.cmp(b.0)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.0.cmp(b.0),
    });

    assert_eq!(ranked[0], ("inc-prio-a", Some(10)));
    assert_eq!(ranked[1], ("inc-prio-b", Some(10)));
    assert_eq!(ranked[2], ("inc-prio-unranked", None));
}

#[test]
fn place_name_without_street_and_home_filters_work_correctly() {
    let root = repo_root();

    let place_doc = read_json(&root.join("conformance/valid/roster-place-name-only.json"));
    let loc = &place_doc["incidents"][0]["location"];
    assert_eq!(loc["placeName"], "Cedar Valley Boat Launch");
    assert!(loc.get("text").is_none());

    let holding_doc =
        read_json(&root.join("conformance/valid/roster-holding-known-jurisdiction.json"));
    let holding_inc = &holding_doc["incidents"][0];
    assert!(matches_home_agency(holding_inc, "riverbendfire.example"));
    assert!(!matches_home_units(holding_inc, "riverbendfire.example"));

    let neighbor_doc = read_json(&root.join("conformance/valid/roster-working-home-units.json"));
    let neighbor_inc = &neighbor_doc["incidents"][0];
    assert!(!matches_home_agency(neighbor_inc, "riverbendfire.example"));
    assert!(matches_home_units(neighbor_inc, "riverbendfire.example"));
}

fn matches_home_agency(inc: &Value, home_agency: &str) -> bool {
    inc.get("servingAgencies")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|sa| sa.get("agency").and_then(Value::as_str) == Some(home_agency))
        })
}

fn matches_home_units(inc: &Value, home_agency: &str) -> bool {
    inc.get("units")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|u| {
                let is_home = u.get("agency").and_then(Value::as_str) == Some(home_agency);
                let is_active = u.get("active").and_then(Value::as_bool) == Some(true);
                is_home && is_active
            })
        })
}

fn has_unknown_critical_extension(obj: &Value) -> bool {
    obj.get("criticalExtensions")
        .and_then(Value::as_array)
        .is_some_and(|exts| !exts.is_empty())
}

fn disclosure_rank(val: Option<&str>) -> u8 {
    match val {
        Some("withheld") => 0,
        Some("unknown") | None => 1,
        Some("filtered") => 2,
        Some("full") => 3,
        _ => 1,
    }
}

fn domain_disclosure<'a>(obj: &'a Value, domain: &str) -> Option<&'a str> {
    obj.get("quality")
        .and_then(|q| q.get(domain))
        .and_then(|d| d.get("disclosure"))
        .and_then(Value::as_str)
}

fn domain_allowed(roster_disc: Option<&str>, detail_disc: Option<&str>) -> bool {
    roster_disc != Some("withheld")
        && detail_disc != Some("withheld")
        && disclosure_rank(detail_disc) <= disclosure_rank(roster_disc)
}

type FeedKey = (String, String); // (publisher, feed)
type IncidentKey = (String, String, String); // (publisher, feed, id)

#[derive(Default)]
struct ReceiverState {
    feeds: BTreeMap<FeedKey, FeedMeta>,
    retired_generations: BTreeMap<FeedKey, BTreeSet<String>>,
    incidents: BTreeMap<IncidentKey, StoredIncident>,
    /// Revision, detailRevision & lifecycle watermarks retained across
    /// disappearance and optional-field omission so stale/redacted revisions
    /// can never replay or resurrect closed calls.
    watermarks: BTreeMap<IncidentKey, IncidentWatermark>,
    /// Quarantined incident keys mapped to the quarantined revision; a strictly
    /// newer supported revision clears quarantine cleanly.
    quarantined: BTreeMap<IncidentKey, i64>,
    details: BTreeMap<IncidentKey, StoredDetail>,
    resources: BTreeMap<(String, String), Value>,
    protocol_errors: usize,
    critical_rejections: usize,
}

struct FeedMeta {
    generation: String,
    sequence: i64,
    last_payload: Value,
    verified_at: Option<OffsetDateTime>,
}

struct IncidentWatermark {
    max_revision: i64,
    max_detail_revision: Option<i64>,
    /// Exclusive lower bound for detail revisions rejected due to unknown critical
    /// extensions: any detail with `detail_rev <= rejected_detail_revision` is fenced
    /// without integer addition overflow (even at `i64::MAX`).
    rejected_detail_revision: Option<i64>,
    ever_worked: bool,
    terminal_closed: bool,
}

struct StoredIncident {
    raw_wire: Value,
    incident: Value,
    source_mode: String,
    source_closures: String,
}

struct StoredDetail {
    detail_revision: i64,
    detail: Value,
    notes_suppressed: bool,
    unit_history_suppressed: bool,
    safety_suppressed: bool,
}

impl StoredDetail {
    fn visible_timeline_count(&self) -> usize {
        self.detail["timeline"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|ev| match ev.get("kind").and_then(Value::as_str) {
                Some("remark") => !self.notes_suppressed,
                Some("unit_status") => !self.unit_history_suppressed,
                _ => !self.notes_suppressed,
            })
            .count()
    }
}

impl ReceiverState {
    fn apply_feed(&mut self, feed: &Value) {
        if has_unknown_critical_extension(feed) {
            self.critical_rejections += 1;
            return;
        }

        let publisher = feed["publisher"].as_str().expect("publisher").to_owned();
        let feed_name = feed["feed"].as_str().expect("feed").to_owned();
        let generation = feed["generation"].as_str().expect("generation").to_owned();
        let sequence = feed["sequence"].as_i64().expect("sequence");
        let mode = feed["source"]["mode"].as_str().expect("mode").to_owned();
        let coverage = feed["source"]["coverage"]
            .as_str()
            .expect("coverage")
            .to_owned();
        let closures = feed["source"]
            .get("closures")
            .and_then(Value::as_str)
            .unwrap_or("unavailable")
            .to_owned();
        let verified_at = feed["source"]
            .get("verifiedAt")
            .and_then(Value::as_str)
            .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok());

        let feed_key = (publisher.clone(), feed_name.clone());

        // Fence retired generations so old writers cannot reset the feed.
        if self
            .retired_generations
            .get(&feed_key)
            .is_some_and(|set| set.contains(&generation))
        {
            return;
        }

        if let Some(prev_feed) = self.feeds.get(&feed_key) {
            if prev_feed.generation == generation {
                if sequence < prev_feed.sequence {
                    return;
                }
                if sequence == prev_feed.sequence {
                    if &prev_feed.last_payload != feed {
                        self.protocol_errors += 1;
                    }
                    return;
                }
            } else {
                // Generation advanced: retire the previous generation permanently.
                self.retired_generations
                    .entry(feed_key.clone())
                    .or_default()
                    .insert(prev_feed.generation.clone());
            }
        }

        self.feeds.insert(
            feed_key,
            FeedMeta {
                generation,
                sequence,
                last_payload: feed.clone(),
                verified_at,
            },
        );

        let mut seen_ids: BTreeSet<String> = BTreeSet::new();

        for inc in feed["incidents"].as_array().expect("incidents") {
            let id = inc["id"].as_str().expect("id").to_owned();
            let key = (publisher.clone(), feed_name.clone(), id.clone());
            let rev = inc["revision"].as_i64().expect("revision");
            let unknown_crit = has_unknown_critical_extension(inc);

            // Check persistent revision watermark BEFORE quarantine/detail changes so a
            // stale unsupported revision cannot re-quarantine a recovered incident or
            // drop active warnings, while preserving roster presence bookkeeping.
            if self
                .watermarks
                .get(&key)
                .is_some_and(|wm| rev < wm.max_revision)
            {
                seen_ids.insert(id);
                if unknown_crit {
                    self.critical_rejections += 1;
                }
                continue;
            }

            if unknown_crit {
                self.critical_rejections += 1;
                self.quarantined
                    .entry(key.clone())
                    .and_modify(|q_rev| {
                        if rev > *q_rev {
                            *q_rev = rev;
                        }
                    })
                    .or_insert(rev);
                self.details.remove(&key);
                continue;
            }
            seen_ids.insert(id);

            // A strictly newer supported revision clears quarantine cleanly.
            if let Some(&q_rev) = self.quarantined.get(&key) {
                if rev > q_rev {
                    self.quarantined.remove(&key);
                } else {
                    continue;
                }
            }

            let incoming_queue = inc["status"]["queue"].as_str().expect("queue");

            // Block non-terminal reappearance at a previously closed watermark revision.
            if let Some(wm) = self.watermarks.get(&key)
                && wm.terminal_closed
                && rev == wm.max_revision
                && !matches!(incoming_queue, "closed" | "cancelled")
            {
                continue;
            }

            let mut derived = inc.clone();
            let prev_worked = self.watermarks.get(&key).is_some_and(|w| w.ever_worked);
            if prev_worked && incoming_queue == "holding" {
                derived["status"]["queue"] = Value::String("open_unassigned".to_owned());
            }

            if let Some(existing) = self.incidents.get_mut(&key) {
                let prev_rev = existing.raw_wire["revision"].as_i64().expect("prev rev");
                if rev < prev_rev {
                    continue;
                }
                if rev == prev_rev {
                    // Compare against unmodified wire payload so local display corrections
                    // (e.g. holding -> open_unassigned) never trigger false conflicts.
                    if existing.raw_wire != *inc {
                        self.protocol_errors += 1;
                    }
                    continue;
                }
                existing.raw_wire = inc.clone();
                existing.incident = derived;
                existing.source_mode = mode.clone();
                existing.source_closures = closures.clone();
            } else {
                self.incidents.insert(
                    key.clone(),
                    StoredIncident {
                        raw_wire: inc.clone(),
                        incident: derived,
                        source_mode: mode.clone(),
                        source_closures: closures.clone(),
                    },
                );
            }

            let roster_detail_rev = inc.get("detailRevision").and_then(Value::as_i64);
            let wm = self
                .watermarks
                .entry(key.clone())
                .or_insert(IncidentWatermark {
                    max_revision: rev,
                    max_detail_revision: roster_detail_rev,
                    rejected_detail_revision: None,
                    ever_worked: false,
                    terminal_closed: false,
                });
            if rev > wm.max_revision {
                wm.max_revision = rev;
            }
            if let Some(drev) = roster_detail_rev
                && wm.max_detail_revision.is_none_or(|prev| drev > prev)
            {
                wm.max_detail_revision = Some(drev);
            }
            wm.ever_worked |= incoming_queue == "working";
            wm.terminal_closed = matches!(incoming_queue, "closed" | "cancelled");

            // Per-domain redaction & detailRevision hygiene: enforce independently for
            // notes, unitHistory, and safety so withholding notes never discards an
            // authorized safety warning, and withholding safety blocks reported_secure.
            let min_detail_rev = wm.max_detail_revision;
            if let Some(cached) = self.details.get_mut(&key) {
                let rev_superseded = min_detail_rev.is_some_and(|r| r > cached.detail_revision);
                if rev_superseded {
                    cached.notes_suppressed = true;
                    cached.unit_history_suppressed = true;
                    cached.safety_suppressed = true;
                } else {
                    if !domain_allowed(
                        domain_disclosure(inc, "notes"),
                        domain_disclosure(&cached.detail, "notes"),
                    ) {
                        cached.notes_suppressed = true;
                    }
                    if !domain_allowed(
                        domain_disclosure(inc, "unitHistory"),
                        domain_disclosure(&cached.detail, "unitHistory"),
                    ) {
                        cached.unit_history_suppressed = true;
                    }
                    if !domain_allowed(
                        domain_disclosure(inc, "safety"),
                        domain_disclosure(&cached.detail, "safety"),
                    ) {
                        cached.safety_suppressed = true;
                    }
                }
            }
        }

        // Complete coverage reconciles disappearance from visible roster AND purges
        // withdrawn detail, while retaining revision watermarks to block resurrection.
        if mode == "roster" && coverage == "complete" {
            let vanished: Vec<IncidentKey> = self
                .incidents
                .keys()
                .filter(|(p, f, id)| p == &publisher && f == &feed_name && !seen_ids.contains(id))
                .cloned()
                .collect();
            for key in vanished {
                self.incidents.remove(&key);
                self.details.remove(&key);
            }
        }
    }

    fn apply_detail(&mut self, detail: &Value) {
        let publisher = detail["publisher"].as_str().expect("publisher").to_owned();
        let feed_name = detail["feed"].as_str().expect("feed").to_owned();
        let id = detail["id"].as_str().expect("id").to_owned();
        let detail_rev = detail["detailRevision"].as_i64().expect("detailRevision");
        let key = (publisher, feed_name, id);
        let unknown_crit = has_unknown_critical_extension(detail);

        if unknown_crit {
            self.critical_rejections += 1;
        }

        // Require an existing, visible, non-quarantined roster entry before attaching detail.
        if self.quarantined.contains_key(&key) {
            return;
        }
        let Some(roster) = self.incidents.get(&key) else {
            return;
        };

        // Enforce persistent highest observed detailRevision even if a later roster
        // omits optional `detailRevision` or the incident disappears and reappears,
        // and never let stale older responses suppress an already-authorized newer cache.
        let min_detail_rev = self
            .watermarks
            .get(&key)
            .and_then(|w| w.max_detail_revision)
            .or_else(|| {
                roster
                    .incident
                    .get("detailRevision")
                    .and_then(Value::as_i64)
            });
        let rejected_detail_rev = self
            .watermarks
            .get(&key)
            .and_then(|w| w.rejected_detail_revision);
        if min_detail_rev.is_some_and(|r| detail_rev < r)
            || rejected_detail_rev.is_some_and(|r| detail_rev <= r)
        {
            return;
        }
        if let Some(cached) = self.details.get(&key)
            && detail_rev < cached.detail_revision
        {
            return;
        }

        // A current or newer detail carrying an unknown critical extension invalidates
        // any superseded cached detail and records an exclusive lower bound fencing
        // `detail_rev` and older until a strictly newer supported detail arrives (Core §6.3).
        if unknown_crit {
            self.details.remove(&key);
            if let Some(wm) = self.watermarks.get_mut(&key)
                && wm
                    .rejected_detail_revision
                    .is_none_or(|prev| detail_rev > prev)
            {
                wm.rejected_detail_revision = Some(detail_rev);
            }
            return;
        }

        // Enforce disclosure independently per domain: notes, unitHistory, safety.
        let notes_suppressed = !domain_allowed(
            domain_disclosure(&roster.incident, "notes"),
            domain_disclosure(detail, "notes"),
        );
        let unit_history_suppressed = !domain_allowed(
            domain_disclosure(&roster.incident, "unitHistory"),
            domain_disclosure(detail, "unitHistory"),
        );
        let safety_suppressed = !domain_allowed(
            domain_disclosure(&roster.incident, "safety"),
            domain_disclosure(detail, "safety"),
        );

        let supersedes_cache = self
            .details
            .get(&key)
            .is_some_and(|c| detail_rev > c.detail_revision);
        let rejected_only_by_withholding =
            ["notes", "unitHistory", "safety"].into_iter().all(|dom| {
                domain_disclosure(&roster.incident, dom) == Some("withheld")
                    || domain_disclosure(detail, dom) == Some("withheld")
            });

        // Advance the persistent detail watermark for every non-stale supported detail
        // (including newer fully suppressed responses combining withholding and
        // over-disclosure) so older revisions cannot replay after cache removal or
        // disappearance while still permitting an authorized copy at `detail_rev`.
        if let Some(wm) = self.watermarks.get_mut(&key)
            && wm.max_detail_revision.is_none_or(|prev| detail_rev > prev)
        {
            wm.max_detail_revision = Some(detail_rev);
        }

        if notes_suppressed && unit_history_suppressed && safety_suppressed {
            if supersedes_cache || rejected_only_by_withholding {
                self.details.remove(&key);
            }
            return;
        }

        self.details.insert(
            key,
            StoredDetail {
                detail_revision: detail_rev,
                detail: detail.clone(),
                notes_suppressed,
                unit_history_suppressed,
                safety_suppressed,
            },
        );
    }

    fn apply_resource_feed(&mut self, feed: &Value) {
        if has_unknown_critical_extension(feed) {
            self.critical_rejections += 1;
            return;
        }
        for res in feed["resources"].as_array().expect("resources") {
            let agency = res["agency"].as_str().expect("agency").to_owned();
            let id = res["id"].as_str().expect("id").to_owned();
            self.resources.insert((agency, id), res.clone());
        }
    }

    fn evaluate_safety(
        &self,
        key: &IncidentKey,
        recipient_discipline: &str,
        eval_now: OffsetDateTime,
        stale_threshold_secs: i64,
        max_future_skew_secs: i64,
    ) -> (String, bool, usize) {
        // Require current visible, non-quarantined incident + authorized safety detail + fresh verified feed.
        if self.quarantined.contains_key(key) || !self.incidents.contains_key(key) {
            return ("unknown".to_owned(), false, 0);
        }
        let Some(cached) = self.details.get(key) else {
            return ("unknown".to_owned(), false, 0);
        };
        if cached.safety_suppressed {
            return ("unknown".to_owned(), false, 0);
        }
        let Some(feed_meta) = self.feeds.get(&(key.0.clone(), key.1.clone())) else {
            return ("unknown".to_owned(), false, 0);
        };
        let Some(verified_at) = feed_meta.verified_at else {
            return ("unknown".to_owned(), false, 0);
        };

        // Exact sub-second freshness + forward clock-skew rejection.
        let age = eval_now - verified_at;
        let max_age = Duration::seconds(stale_threshold_secs);
        let max_future = -Duration::seconds(max_future_skew_secs);
        if age > max_age || age < max_future {
            return ("unknown".to_owned(), false, 0);
        }

        let Some(reports) = cached
            .detail
            .get("safety")
            .and_then(|s| s.get("reports"))
            .and_then(Value::as_array)
        else {
            return ("unknown".to_owned(), false, 0);
        };

        let mut active_statuses: Vec<&str> = Vec::new();
        for rep in reports {
            if rep.get("withdrawnAt").and_then(Value::as_str).is_some() {
                continue;
            }
            if let Some(exp_str) = rep.get("expiresAt").and_then(Value::as_str)
                && let Ok(exp) = OffsetDateTime::parse(exp_str, &Rfc3339)
                && eval_now >= exp
            {
                continue;
            }
            if let Some(applies) = rep.get("appliesTo").and_then(Value::as_array)
                && !applies
                    .iter()
                    .any(|d| d.as_str() == Some(recipient_discipline))
            {
                continue;
            }
            if let Some(st) = rep.get("sceneStatus").and_then(Value::as_str) {
                active_statuses.push(st);
            }
        }

        if active_statuses.is_empty() {
            return ("unknown".to_owned(), false, 0);
        }

        let has_secure = active_statuses.contains(&"reported_secure");
        let has_not_secure = active_statuses.contains(&"not_secure");
        let has_staging = active_statuses.contains(&"staging_required");
        let conflict = has_secure && (has_not_secure || has_staging);

        let effective = if has_not_secure {
            "not_secure"
        } else if has_staging {
            "staging_required"
        } else if has_secure && !conflict {
            "reported_secure"
        } else {
            "unknown"
        };

        (effective.to_owned(), conflict, active_statuses.len())
    }
}

#[test]
fn orphan_detail_is_rejected_and_delayed_older_detail_preserves_newer_cache() {
    let mut state = ReceiverState::default();
    let detail_v1 = serde_json::json!({
        "version": "0.1", "kind": "incident_detail",
        "publisher": "cad.harlow.example", "feed": "f1", "id": "i1",
        "revision": 1, "detailRevision": 1, "publishedAt": "2026-12-03T18:00:00Z",
        "quality": { "notes": { "capture": "complete", "disclosure": "full" } },
        "timeline": [{ "id": "n1", "kind": "remark", "at": "2026-12-03T18:00:00Z", "text": "x" }]
    });
    // 1. Orphan detail without an authorized roster entry is rejected.
    state.apply_detail(&detail_v1);
    assert!(state.details.is_empty());

    // 2. Authorized filtered detail rev 2 installs cleanly; a delayed older rev 1 MUST NOT
    //    suppress or overwrite the already-installed rev 2 cache.
    let filtered_roster = serde_json::json!({
        "version": "0.1", "kind": "incidents",
        "publisher": "cad.harlow.example", "agency": "harlow.example",
        "feed": "f1", "generation": "g1", "sequence": 1, "publishedAt": "2026-12-03T18:01:00Z",
        "source": { "mode": "roster", "coverage": "complete", "verifiedAt": "2026-12-03T18:01:00Z" },
        "incidents": [{
            "id": "i1", "revision": 1, "openedAt": "2026-12-03T18:00:00Z", "updatedAt": "2026-12-03T18:01:00Z",
            "type": { "local": "STRF", "common": "FSTRU" },
            "status": { "local": "ONS", "queue": "working" },
            "location": { "text": "1 Main St" },
            "quality": { "notes": { "capture": "complete", "disclosure": "filtered" } }
        }]
    });
    let detail_v2 = serde_json::json!({
        "version": "0.1", "kind": "incident_detail",
        "publisher": "cad.harlow.example", "feed": "f1", "id": "i1",
        "revision": 1, "detailRevision": 2, "publishedAt": "2026-12-03T18:01:01Z",
        "quality": { "notes": { "capture": "complete", "disclosure": "filtered" } },
        "timeline": [{ "id": "n2", "kind": "remark", "at": "2026-12-03T18:01:00Z", "text": "cleared" }]
    });
    state.apply_feed(&filtered_roster);
    state.apply_detail(&detail_v1);
    let key = (
        "cad.harlow.example".to_owned(),
        "f1".to_owned(),
        "i1".to_owned(),
    );
    assert_eq!(
        state
            .details
            .get(&key)
            .map(StoredDetail::visible_timeline_count)
            .unwrap_or(0),
        0
    );

    state.apply_detail(&detail_v2);
    state.apply_detail(&detail_v1);
    let cached = state.details.get(&key).expect("rev 2 remains cached");
    assert_eq!(cached.detail_revision, 2);
    assert!(!cached.notes_suppressed);
    assert_eq!(cached.visible_timeline_count(), 1);
}

#[test]
fn adversarial_conformance_sequences_pass_schema_registry_and_semantics() {
    let root = repo_root();
    let validators = SixValidators::load(&root);
    let files = sorted_json_files(&root.join("conformance/sequences"));
    assert_eq!(files.len(), 9, "expected 9 adversarial sequence fixtures");

    for file in files {
        let seq = read_json(&file);
        let seq_id = seq["id"].as_str().expect("sequence id");
        let home_agency = seq["homeAgency"].as_str().expect("homeAgency");
        let recipient_discipline = seq
            .get("recipientDiscipline")
            .and_then(Value::as_str)
            .unwrap_or("fire");
        let stale_threshold_secs = seq
            .get("staleThresholdSecs")
            .and_then(Value::as_i64)
            .unwrap_or(30);
        let max_future_skew_secs = seq
            .get("maxFutureSkewSecs")
            .and_then(Value::as_i64)
            .unwrap_or(5);
        let eval_now =
            OffsetDateTime::parse(seq["evalNow"].as_str().expect("evalNow"), &Rfc3339).expect("ts");

        let mut state = ReceiverState::default();
        let mut step_queues: Vec<String> = Vec::new();
        let mut step_home_agency: Vec<bool> = Vec::new();
        let mut step_home_units: Vec<bool> = Vec::new();

        for (idx, step) in seq["steps"].as_array().expect("steps").iter().enumerate() {
            let action = step["action"].as_str().expect("action");
            let payload = &step["payload"];
            let errs = validators.errors(payload);
            assert!(
                errs.is_empty(),
                "sequence {seq_id} step {idx} failed schema validation:\n{}",
                errs.join("\n")
            );
            let reg_errs = check_declared_registries(payload);
            assert!(
                reg_errs.is_empty(),
                "sequence {seq_id} step {idx} failed registry checks:\n{}",
                reg_errs.join("\n")
            );

            match action {
                "feed" => {
                    state.apply_feed(payload);
                    if let Some(target_id) = seq["expect"].get("incidentId").and_then(Value::as_str)
                        && let Some(stored) = state
                            .incidents
                            .iter()
                            .find(|((_, _, id), _)| id == target_id)
                            .map(|(_, v)| v)
                    {
                        step_queues.push(
                            stored.incident["status"]["queue"]
                                .as_str()
                                .expect("queue")
                                .to_owned(),
                        );
                        step_home_agency.push(matches_home_agency(&stored.incident, home_agency));
                        step_home_units.push(matches_home_units(&stored.incident, home_agency));
                    }
                }
                "detail" => state.apply_detail(payload),
                "resource_feed" => state.apply_resource_feed(payload),
                other => panic!("unknown sequence action {other}"),
            }
        }

        let expect = &seq["expect"];

        if let Some(expected_queues) = expect.get("stepQueues").and_then(Value::as_array) {
            let want: Vec<String> = expected_queues
                .iter()
                .map(|v| v.as_str().expect("q").to_owned())
                .collect();
            assert_eq!(step_queues, want, "sequence {seq_id}: stepQueues mismatch");
        }
        if let Some(expected_ha) = expect.get("stepHomeAgencyMatch").and_then(Value::as_array) {
            let want: Vec<bool> = expected_ha
                .iter()
                .map(|v| v.as_bool().expect("bool"))
                .collect();
            assert_eq!(
                step_home_agency, want,
                "sequence {seq_id}: stepHomeAgencyMatch mismatch"
            );
        }
        if let Some(expected_hu) = expect.get("stepHomeUnitsMatch").and_then(Value::as_array) {
            let want: Vec<bool> = expected_hu
                .iter()
                .map(|v| v.as_bool().expect("bool"))
                .collect();
            assert_eq!(
                step_home_units, want,
                "sequence {seq_id}: stepHomeUnitsMatch mismatch"
            );
        }
        if let Some(want_pe) = expect.get("protocolErrors").and_then(Value::as_u64) {
            assert_eq!(
                state.protocol_errors as u64, want_pe,
                "sequence {seq_id}: protocolErrors"
            );
        }
        if let Some(want_cr) = expect.get("criticalRejections").and_then(Value::as_u64) {
            assert_eq!(
                state.critical_rejections as u64, want_cr,
                "sequence {seq_id}: criticalRejections"
            );
        }
        if let Some(absent) = expect.get("absentIncidentIds").and_then(Value::as_array) {
            for absent_id in absent.iter().filter_map(Value::as_str) {
                assert!(
                    !state.incidents.keys().any(|(_, _, id)| id == absent_id),
                    "sequence {seq_id}: expected {absent_id} to be absent"
                );
            }
        }
        if let Some(q_ids) = expect
            .get("quarantinedIncidentIds")
            .and_then(Value::as_array)
        {
            for q_id in q_ids.iter().filter_map(Value::as_str) {
                assert!(
                    state.quarantined.keys().any(|(_, _, id)| id == q_id),
                    "sequence {seq_id}: expected {q_id} to be quarantined"
                );
            }
        }
        if let Some(nq_ids) = expect
            .get("notQuarantinedIncidentIds")
            .and_then(Value::as_array)
        {
            for nq_id in nq_ids.iter().filter_map(Value::as_str) {
                assert!(
                    !state.quarantined.keys().any(|(_, _, id)| id == nq_id),
                    "sequence {seq_id}: expected {nq_id} NOT to be quarantined"
                );
                assert!(
                    state.incidents.keys().any(|(_, _, id)| id == nq_id),
                    "sequence {seq_id}: expected recovered {nq_id} to remain visible"
                );
            }
        }

        if let Some(target_id) = expect.get("incidentId").and_then(Value::as_str) {
            let (target_key, stored) = state
                .incidents
                .iter()
                .find(|((_, _, id), _)| id == target_id)
                .unwrap_or_else(|| panic!("sequence {seq_id}: incident {target_id} missing"));

            if let Some(want_rev) = expect.get("finalRevision").and_then(Value::as_i64) {
                assert_eq!(
                    stored.incident["revision"].as_i64(),
                    Some(want_rev),
                    "sequence {seq_id}: finalRevision"
                );
            }
            if let Some(want_q) = expect.get("finalQueue").and_then(Value::as_str) {
                assert_eq!(
                    stored.incident["status"]["queue"].as_str(),
                    Some(want_q),
                    "sequence {seq_id}: finalQueue"
                );
            }
            if let Some(not_q) = expect.get("finalQueueNot").and_then(Value::as_str) {
                assert_ne!(
                    stored.incident["status"]["queue"].as_str(),
                    Some(not_q),
                    "sequence {seq_id}: finalQueueNot"
                );
            }
            if let Some(want_suppressed) = expect
                .get("cachedDetailSuppressed")
                .and_then(Value::as_bool)
            {
                let (notes_sup, visible_count) = state
                    .details
                    .get(target_key)
                    .map(|c| (c.notes_suppressed, c.visible_timeline_count()))
                    .unwrap_or((true, 0));
                assert_eq!(
                    notes_sup, want_suppressed,
                    "sequence {seq_id}: cachedDetailSuppressed"
                );
                if let Some(want_cnt) = expect.get("visibleTimelineCount").and_then(Value::as_u64) {
                    assert_eq!(visible_count as u64, want_cnt);
                }
            }
            if let Some(want_aged) = expect.get("agedObservation").and_then(Value::as_bool) {
                let threshold = seq["observationAgeThresholdSecs"].as_i64().unwrap_or(3600);
                let updated = OffsetDateTime::parse(
                    stored.incident["updatedAt"].as_str().expect("updatedAt"),
                    &Rfc3339,
                )
                .expect("updated ts");
                let is_aged = stored.source_mode == "observations"
                    && stored.source_closures == "unavailable"
                    && (eval_now - updated) >= Duration::seconds(threshold);
                assert_eq!(is_aged, want_aged, "sequence {seq_id}: agedObservation");
            }
            if let Some(want_empty) = expect.get("unitsProvenEmpty").and_then(Value::as_bool) {
                let uq = &stored.incident["quality"]["units"];
                let units_len = stored.incident["units"].as_array().map_or(0, Vec::len);
                let proven_empty =
                    units_len == 0 && uq["capture"] == "complete" && uq["disclosure"] == "full";
                assert_eq!(
                    proven_empty, want_empty,
                    "sequence {seq_id}: unitsProvenEmpty"
                );
            }
            if let Some(want_unmapped) = expect.get("unmappedTypeFlagged").and_then(Value::as_bool)
            {
                let flagged = stored.incident["type"]["common"].is_null()
                    && stored.incident["type"]["unmapped"] == Value::Bool(true);
                assert_eq!(flagged, want_unmapped);
            }
            if let Some(want_blocked) = expect.get("eidoExportBlocked").and_then(Value::as_bool) {
                let blocked = stored.incident["type"]
                    .get("common")
                    .and_then(Value::as_str)
                    .is_none();
                assert_eq!(blocked, want_blocked);
            }
        }

        if let Some(detail_asserts) = expect.get("detailAssertions").and_then(Value::as_object) {
            for (inc_id, want_obj) in detail_asserts {
                let feed_name = want_obj["feed"].as_str().expect("detail assert feed");
                let key = (
                    "cad.harlowcounty911.example".to_owned(),
                    feed_name.to_owned(),
                    inc_id.clone(),
                );
                let (notes_sup, visible_count) = state
                    .details
                    .get(&key)
                    .map(|c| (c.notes_suppressed, c.visible_timeline_count()))
                    .unwrap_or((true, 0));
                if let Some(want_sup) = want_obj
                    .get("cachedDetailSuppressed")
                    .and_then(Value::as_bool)
                {
                    assert_eq!(
                        notes_sup, want_sup,
                        "sequence {seq_id} {inc_id}: cachedDetailSuppressed"
                    );
                }
                if let Some(want_cnt) = want_obj.get("visibleTimelineCount").and_then(Value::as_u64)
                {
                    assert_eq!(
                        visible_count as u64, want_cnt,
                        "sequence {seq_id} {inc_id}: visibleTimelineCount"
                    );
                }
            }
        }

        if let Some(safety_evals) = expect.get("safetyEvaluations").and_then(Value::as_object) {
            for (inc_id, want_obj) in safety_evals {
                let feed_name = want_obj["feed"].as_str().expect("safety eval feed");
                let key = (
                    "cad.harlowcounty911.example".to_owned(),
                    feed_name.to_owned(),
                    inc_id.clone(),
                );
                let (eff, conflict, count) = state.evaluate_safety(
                    &key,
                    recipient_discipline,
                    eval_now,
                    stale_threshold_secs,
                    max_future_skew_secs,
                );
                assert_eq!(
                    eff,
                    want_obj["effectiveStatus"].as_str().expect("eff"),
                    "sequence {seq_id} {inc_id}: effectiveStatus"
                );
                assert_eq!(
                    conflict,
                    want_obj["conflict"].as_bool().expect("conflict"),
                    "sequence {seq_id} {inc_id}: conflict"
                );
                assert_eq!(
                    count as u64,
                    want_obj["activeReportCount"].as_u64().expect("count"),
                    "sequence {seq_id} {inc_id}: activeReportCount"
                );
            }
        }

        if let Some(want_res_count) = expect.get("resourceCount").and_then(Value::as_u64) {
            assert_eq!(state.resources.len() as u64, want_res_count);
            let actual_keys: Vec<String> = state
                .resources
                .keys()
                .map(|(ag, id)| format!("{ag}/{id}"))
                .collect();
            let want_keys: Vec<String> = expect["resourceKeys"]
                .as_array()
                .expect("resourceKeys")
                .iter()
                .map(|v| v.as_str().expect("k").to_owned())
                .collect();
            assert_eq!(actual_keys, want_keys);
        }
    }
}
