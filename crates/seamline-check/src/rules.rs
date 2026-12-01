//! Rules the standard's text states and the published schema does not enforce.

use std::collections::{BTreeMap, BTreeSet};

use seamline_eido::registry::{self, contains};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A rule's identifier, title, and where the standard states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
}

macro_rules! rules {
    ($($name:ident = $id:literal, $title:literal;)+) => {
        $(pub const $name: Rule = Rule { id: $id, title: $title };)+
        /// Every rule, in report order.
        pub const ALL: &[Rule] = &[$($name),+];
    };
}

rules! {
    R1 = "R1", "$id values are unique (2.1)";
    R2 = "R2", "every $ref names a component in this EIDO (2.3)";
    R3 = "R3", "embedded XML is well formed";
    R4 = "R4", "timestamps are RFC 3339 date-times (2.1)";
    R5 = "R5", "agency roles are in EIDO-AgencyRole (3.1)";
    R6 = "R6", "location types are in EIDO-LocationType (3.8)";
    R7 = "R7", "incident statuses are in EIDO-IncidentStatus-Common (3.3)";
    R8 = "R8", "a location is by value or by reference, not both (2.18)";
    R9 = "R9", "additional data is by value or by reference, not both (2.19)";
    R10 = "R10", "at most one agency owns the incident (2.6)";
    R11 = "R11", "the incident type is in EIDO-IncidentType-Common (3.2)";
    R12 = "R12", "the EIDO fits the 10 MiB every recipient accepts (STA-024 3.8.1)";
    S1 = "S1", "unit primary status is in EIDO-PrimaryUnitStatus-Common (3.9)";
    S2 = "S2", "unit secondary statuses are in EIDO-SecondaryUnitStatus-Common (3.10)";
    S3 = "S3", "unit types are in EIDO-EmergencyResourceType-Common (3.11)";
    S4 = "S4", "unit attributes are in EIDO-ResourceAttribute (3.12)";
    S5 = "S5", "lists the text requires an entry in are not empty (2.4-2.6, 2.20)";
    S6 = "S6", "disposition codes are in EIDO-CommonDispositionCode (3.5)";
    S7 = "S7", "the common priority is 0 to 10 (2.9)";
    S8 = "S8", "member names are ones the schema defines";
    S9 = "S9", "component identifiers use the eidodatacomponent URN (2.1)";
    S10 = "S10", "the EIDO's $id is an Incident Tracking Identifier (2.4)";
    S11 = "S11", "references point at the right kind of component";
    S12 = "S12", "a location by value holds an address or coordinates (2.18)";
    S13 = "S13", "person roles are in EIDO-PersonRole (3.6)";
    S14 = "S14", "vehicle relationships are in EIDO-VehicleRelationshipType (3.7)";
    S15 = "S15", "report number type is in EIDO-ReportNumberType (3.4)";
    S16 = "S16", "agency, agent, call and issuing element IDs are valid (2.4-2.7)";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Fail,
    /// The text is not followed, but NENA's own sample does the same, so this
    /// does not fail an EIDO.
    Warn,
    NotApplicable,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Warn => "WARN",
            Status::NotApplicable => "N/A",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleResult {
    pub id: &'static str,
    pub title: &'static str,
    pub status: Status,
    pub detail: String,
}

impl RuleResult {
    fn new(rule: Rule, status: Status, detail: String) -> Self {
        Self {
            id: rule.id,
            title: rule.title,
            status,
            detail,
        }
    }

    /// Passes when `problems` is empty; otherwise fails (or warns) listing them.
    pub(crate) fn from_problems(
        rule: Rule,
        checked: usize,
        what: &str,
        problems: Vec<String>,
        soft: bool,
    ) -> Self {
        if problems.is_empty() {
            Self::new(rule, Status::Pass, format!("{checked} {what}"))
        } else {
            let status = if soft { Status::Warn } else { Status::Fail };
            Self::new(
                rule,
                status,
                format!("{checked} {what}; problems: {}", problems.join("; ")),
            )
        }
    }

    pub(crate) fn not_applicable(rule: Rule, why: &str) -> Self {
        Self::new(rule, Status::NotApplicable, why.to_owned())
    }

    pub(crate) fn order(&self) -> usize {
        ALL.iter()
            .position(|rule| rule.id == self.id)
            .unwrap_or(usize::MAX)
    }
}

/// Member names whose value is a timestamp.
const TIMESTAMP_KEYS: &[&str] = &[
    "lastUpdateTimeStamp",
    "callStartTimestamp",
    "answerDate",
    "vehicleRelationshipTimeStamp",
    "eta",
];

/// Member names whose value is PIDF-LO text (or a list of it).
const PIDF_KEYS: &[&str] = &[
    "locationByValue",
    "crossStreetByValue",
    "intersectingStreetByValue",
];

/// Which top-level list a reference under a given member name must point into.
const REFERENCE_TARGETS: &[(&str, &str)] = &[
    ("updatedByAgencyReference", "agencyComponent"),
    ("agencyReference", "agencyComponent"),
    ("involvedAgencyReference", "agencyComponent"),
    ("updatedByAgentReference", "agentComponent"),
    ("agentReference", "agentComponent"),
    ("locationReference", "locationComponent"),
    ("unitLocationReference", "locationComponent"),
    ("unitDestinationReference", "locationComponent"),
    ("notesReference", "notesComponent"),
    ("emergencyResourceReference", "emergencyResourceComponent"),
    ("personReference", "personComponent"),
    ("vehicleReference", "vehicleComponent"),
    ("additionalDataReference", "additionalDataComponent"),
    ("callBackReference", "callbackComponent"),
];

/// Top-level lists whose components carry an identifier of their own kind
/// rather than the generic component URN.
const OWN_IDENTIFIER_LISTS: &[&str] = &["agencyComponent", "agentComponent", "callComponent"];

/// Every object member in the document, with the path of the object it is in.
fn members<'a>(value: &'a Value, path: String, out: &mut Vec<(String, &'a str, &'a Value)>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                out.push((path.clone(), key.as_str(), child));
                members(child, format!("{path}/{key}"), out);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                members(child, format!("{path}[{index}]"), out);
            }
        }
        _ => {}
    }
}

fn components<'a>(eido: &'a Value, list: &str) -> impl Iterator<Item = &'a Value> {
    eido.get(list)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn id_of(component: &Value) -> String {
    component
        .get("$id")
        .and_then(Value::as_str)
        .unwrap_or("(no $id)")
        .to_owned()
}

fn strings<'a>(component: &'a Value, key: &str) -> Vec<&'a str> {
    match component.get(key) {
        Some(Value::String(text)) => vec![text.as_str()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Checks every value under `key`, in every component of `list`, against a registry.
fn registry_rule(rule: Rule, eido: &Value, list: &str, key: &str, values: &[&str]) -> RuleResult {
    let mut checked = 0;
    let mut problems = Vec::new();
    for component in components(eido, list) {
        for value in strings(component, key) {
            checked += 1;
            if !contains(values, value) {
                problems.push(format!("{value:?} in {}", id_of(component)));
            }
        }
    }
    if checked == 0 {
        return RuleResult::not_applicable(rule, "nothing to check in this EIDO");
    }
    RuleResult::from_problems(rule, checked, "value(s)", problems, false)
}

/// Case-insensitive ASCII DNS domain name check (RFC 1035), kept independent
/// of `seamline-eido`'s identifier builders (ROADMAP.md, Rule 6).
fn is_domain(text: &str) -> bool {
    let labels: Vec<&str> = text.split('.').collect();
    text.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Agent identifier: `<local-part>@<agency-domain>`.
fn is_agent_id(text: &str) -> bool {
    match text.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && local
                    .bytes()
                    .all(|b| (0x21..=0x7E).contains(&b) && b != b'@')
                && is_domain(domain)
        }
        None => false,
    }
}

/// Component container name for an object path emitted by [`members`].
fn container_of(path: &str) -> &str {
    if path.is_empty() {
        return "$root";
    }
    let segment = path.rsplit('/').next().unwrap_or(path);
    segment.split('[').next().unwrap_or(segment)
}

/// `prefix` then `<letters and digits>:<domain>`. The URN's fixed part is
/// compared without regard to case, as URN syntax allows.
fn is_urn(text: &str, prefix: &str) -> bool {
    let Some(head) = text.get(..prefix.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix) {
        return false;
    }
    match text[prefix.len()..].split_once(':') {
        Some((unique, domain)) => {
            !unique.is_empty()
                && unique.bytes().all(|b| b.is_ascii_alphanumeric())
                && is_domain(domain)
        }
        None => false,
    }
}

const PIDF_NS: &str = "urn:ietf:params:xml:ns:pidf";
const CIVIC_NS: &str = "urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr";
const SHAPE_NAMESPACES: &[&str] = &[
    "http://www.opengis.net/gml",
    "http://www.opengis.net/pidflo/1.0",
];

/// Why `xml` is not a PIDF-LO carrying an address or a shape, if it is not.
fn pidf_problem(xml: &str) -> Option<String> {
    let document = match roxmltree::Document::parse(xml) {
        Ok(document) => document,
        Err(_) => return None, // R3 reports malformed XML
    };
    let root = document.root_element();
    if root.tag_name().name() != "presence" || root.tag_name().namespace() != Some(PIDF_NS) {
        return Some("root element is not a PIDF <presence>".to_owned());
    }
    let located = document
        .descendants()
        .filter(roxmltree::Node::is_element)
        .any(|node| {
            let name = node.tag_name();
            (name.name() == "civicAddress" && name.namespace() == Some(CIVIC_NS))
                || name
                    .namespace()
                    .is_some_and(|ns| SHAPE_NAMESPACES.contains(&ns))
        });
    (!located).then(|| "no civic address and no shape".to_owned())
}

/// Runs every rule that needs only the EIDO itself.
pub fn check(eido: &Value) -> Vec<RuleResult> {
    check_with_size(eido, None)
}

/// Runs every rule, optionally checking R12 against the exact wire/file byte
/// length (`raw_size`) instead of compact re-serialized JSON.
pub fn check_with_size(eido: &Value, raw_size: Option<usize>) -> Vec<RuleResult> {
    let mut all = Vec::new();
    members(eido, String::new(), &mut all);
    let mut out = Vec::new();

    // R1, R2
    let ids: Vec<&str> = all
        .iter()
        .filter(|(_, key, _)| *key == "$id")
        .filter_map(|(_, _, v)| v.as_str())
        .collect();
    let mut seen = BTreeSet::new();
    let duplicates: BTreeSet<&str> = ids.iter().copied().filter(|id| !seen.insert(*id)).collect();
    out.push(RuleResult::from_problems(
        R1,
        ids.len(),
        "identifier(s)",
        duplicates
            .iter()
            .map(|id| format!("{id:?} is used more than once"))
            .collect(),
        false,
    ));
    let refs: Vec<(&str, &str)> = all
        .iter()
        .filter(|(_, key, _)| *key == "$ref")
        .filter_map(|(path, _, v)| v.as_str().map(|target| (path.as_str(), target)))
        .collect();
    out.push(RuleResult::from_problems(
        R2,
        refs.len(),
        "reference(s)",
        refs.iter()
            .filter(|(_, target)| !seen.contains(target))
            .map(|(path, t)| format!("{t:?} at {path}"))
            .collect(),
        false,
    ));

    // R3, S12
    let mut xml_texts: Vec<(String, &str)> = Vec::new();
    let mut pidf_texts: Vec<(String, &str)> = Vec::new();
    for (path, key, value) in &all {
        let texts: Vec<&str> = match value {
            Value::String(text) => vec![text.as_str()],
            Value::Array(items) if PIDF_KEYS.contains(key) => {
                items.iter().filter_map(Value::as_str).collect()
            }
            _ => Vec::new(),
        };
        for text in texts {
            let is_pidf = PIDF_KEYS.contains(key);
            let trimmed = text.trim_start();
            let is_additional_xml = *key == "additionalDataByValue" && trimmed.starts_with('<');
            if is_pidf || is_additional_xml || trimmed.starts_with("<?xml") {
                xml_texts.push((format!("{path}/{key}"), text));
            }
            if is_pidf {
                pidf_texts.push((format!("{path}/{key}"), text));
            }
        }
    }
    out.push(RuleResult::from_problems(
        R3,
        xml_texts.len(),
        "XML text(s)",
        xml_texts
            .iter()
            .filter_map(|(path, xml)| {
                roxmltree::Document::parse(xml)
                    .err()
                    .map(|e| format!("{path}: {e}"))
            })
            .collect(),
        false,
    ));
    out.push(if pidf_texts.is_empty() {
        RuleResult::not_applicable(S12, "no location by value in this EIDO")
    } else {
        RuleResult::from_problems(
            S12,
            pidf_texts.len(),
            "location(s) by value",
            pidf_texts
                .iter()
                .filter_map(|(path, xml)| pidf_problem(xml).map(|why| format!("{path}: {why}")))
                .collect(),
            false,
        )
    });

    // R4
    let stamps: Vec<(&str, &str, &Value)> = all
        .iter()
        .filter(|(_, key, _)| TIMESTAMP_KEYS.contains(key))
        .map(|(p, k, v)| (p.as_str(), *k, *v))
        .collect();
    out.push(RuleResult::from_problems(
        R4,
        stamps.len(),
        "timestamp(s)",
        stamps
            .iter()
            .filter(|(_, _, value)| {
                value
                    .as_str()
                    .is_none_or(|text| OffsetDateTime::parse(text, &Rfc3339).is_err())
            })
            .map(|(path, key, value)| format!("{value} at {path}/{key}"))
            .collect(),
        false,
    ));

    // R5, R6, R7, R11
    out.push(registry_rule(
        R5,
        eido,
        "agencyComponent",
        "agencyRoleDescriptionRegistryText",
        registry::AGENCY_ROLE,
    ));
    out.push(registry_rule(
        R6,
        eido,
        "locationComponent",
        "locationTypeDescriptionRegistryText",
        registry::LOCATION_TYPE,
    ));
    let incident = eido
        .get("incidentComponent")
        .filter(|value| value.is_object());
    let incident_list = Value::Object(
        incident
            .map(|i| ("incident".to_owned(), Value::Array(vec![i.clone()])))
            .into_iter()
            .collect(),
    );
    out.push(registry_rule(
        R7,
        &incident_list,
        "incident",
        "incidentStatusCommonRegistryText",
        registry::INCIDENT_STATUS_COMMON,
    ));
    out.push(registry_rule(
        R11,
        &incident_list,
        "incident",
        "incidentTypeCommonRegistryText",
        registry::INCIDENT_TYPE_COMMON,
    ));

    // R8, R9
    let has_non_empty = |item: &Value, key: &str| {
        item.get(key)
            .and_then(Value::as_str)
            .is_some_and(|text| !text.trim().is_empty())
    };
    let exactly_one = |rule: Rule, list: &str, by_value: &str, by_reference: &str| {
        let items: Vec<&Value> = components(eido, list).collect();
        if items.is_empty() {
            return RuleResult::not_applicable(rule, "nothing to check in this EIDO");
        }
        let problems = items
            .iter()
            .filter(|item| {
                let has_val = item.get(by_value).is_some();
                let has_ref = item.get(by_reference).is_some();
                has_val == has_ref
                    || (has_val && !has_non_empty(item, by_value))
                    || (has_ref && !has_non_empty(item, by_reference))
            })
            .map(|item| id_of(item))
            .collect();
        RuleResult::from_problems(rule, items.len(), "component(s)", problems, false)
    };
    out.push(exactly_one(
        R8,
        "locationComponent",
        "locationByValue",
        "locationByReferenceUrl",
    ));
    out.push(exactly_one(
        R9,
        "additionalDataComponent",
        "additionalDataByValue",
        "additionalDataByReferenceUrl",
    ));

    // R10
    let owners: Vec<String> = components(eido, "agencyComponent")
        .filter(|agency| agency.get("incidentOwningAgencyIndicator") == Some(&Value::Bool(true)))
        .map(id_of)
        .collect();
    let owner_problems = if owners.len() > 1 {
        vec![format!("owners: {}", owners.join(", "))]
    } else {
        Vec::new()
    };
    out.push(RuleResult::from_problems(
        R10,
        owners.len(),
        "owning agency(ies)",
        owner_problems,
        false,
    ));

    // R12
    let (size, size_label) = match raw_size {
        Some(bytes) => (bytes, "byte(s)"),
        None => (
            serde_json::to_vec(eido)
                .map(|bytes| bytes.len())
                .unwrap_or(usize::MAX),
            "byte(s) serialized",
        ),
    };
    let too_big = if size > 10 * 1024 * 1024 {
        vec!["over 10 MiB".to_owned()]
    } else {
        Vec::new()
    };
    out.push(RuleResult::from_problems(
        R12, size, size_label, too_big, false,
    ));

    // S1 to S4
    let units = "emergencyResourceComponent";
    out.push(registry_rule(
        S1,
        eido,
        units,
        "primaryUnitStatusRegistryText",
        registry::PRIMARY_UNIT_STATUS,
    ));
    out.push(registry_rule(
        S2,
        eido,
        units,
        "secondaryUnitStatusRegistryText",
        registry::SECONDARY_UNIT_STATUS,
    ));
    out.push(registry_rule(
        S3,
        eido,
        units,
        "emergencyResourceTypeCommonRegistryText",
        registry::RESOURCE_TYPE_COMMON,
    ));
    out.push(registry_rule(
        S4,
        eido,
        units,
        "resourceAttributeRegistryText",
        registry::RESOURCE_ATTRIBUTE,
    ));

    // S5
    let required_lists: &[(&str, &str)] = &[
        ("agencyComponent", "agencyRoleDescriptionRegistryText"),
        ("agencyComponent", "agencyType"),
        ("agentComponent", "agentRoleRegistryText"),
        (units, "secondaryUnitStatusRegistryText"),
        (units, "agentReference"),
        ("personComponent", "personIncidentRoleRegistryText"),
        ("vehicleComponent", "vehicleRelationshipType"),
    ];
    let mut list_count = 1;
    let mut empty_lists = Vec::new();
    if eido
        .get("agencyComponent")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
    {
        empty_lists.push("agencyComponent in root EIDO".to_owned());
    }
    for (list, key) in required_lists {
        for component in components(eido, list) {
            list_count += 1;
            if component
                .get(*key)
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
            {
                empty_lists.push(format!("{key} in {}", id_of(component)));
            }
        }
    }
    out.push(RuleResult::from_problems(
        S5,
        list_count,
        "list(s)",
        empty_lists,
        false,
    ));

    // S6, S7
    let dispositions = Value::Object(
        incident
            .and_then(|i| i.get("dispositionComponent"))
            .map(|d| ("dispositions".to_owned(), d.clone()))
            .into_iter()
            .collect(),
    );
    out.push(registry_rule(
        S6,
        &dispositions,
        "dispositions",
        "dispositionCommonRegistryCode",
        registry::DISPOSITION_CODE,
    ));
    out.push(
        match incident.and_then(|i| i.get("incidentCommonPriorityNumber")) {
            None => RuleResult::not_applicable(S7, "no common priority in this EIDO"),
            Some(value) => {
                let ok = value.as_i64().is_some_and(|n| (0..=10).contains(&n));
                let problems = if ok {
                    Vec::new()
                } else {
                    vec![format!("{value}")]
                };
                RuleResult::from_problems(S7, 1, "priority", problems, false)
            }
        },
    );

    // S9, S10
    let mut generic_ids = Vec::new();
    if let Value::Object(top) = eido {
        for (list, value) in top {
            if OWN_IDENTIFIER_LISTS.contains(&list.as_str()) || !list.ends_with("Component") {
                continue;
            }
            let mut nested = Vec::new();
            members(value, list.clone(), &mut nested);
            generic_ids.extend(
                nested
                    .into_iter()
                    .filter(|(_, key, _)| *key == "$id")
                    .filter_map(|(_, _, v)| v.as_str().map(str::to_owned)),
            );
        }
    }
    out.push(RuleResult::from_problems(
        S9,
        generic_ids.len(),
        "component identifier(s)",
        generic_ids
            .iter()
            .filter(|id| !is_urn(id, "urn:emergency:uid:eidodatacomponent:"))
            .map(|id| format!("{id:?}"))
            .collect(),
        true,
    ));
    let top_id = eido.get("$id").and_then(Value::as_str).unwrap_or_default();
    let top_problems = if is_urn(top_id, "urn:emergency:uid:incidentid:") {
        Vec::new()
    } else {
        vec![format!("{top_id:?}")]
    };
    out.push(RuleResult::from_problems(
        S10,
        1,
        "identifier",
        top_problems,
        false,
    ));

    // S11: index every $id in the document (root, object components, nested
    // components, and top-level arrays) so pointing a reference at a non-array
    // component such as incidentComponent or the root EIDO is caught.
    let mut home: BTreeMap<&str, &str> = BTreeMap::new();
    for (path, key, value) in &all {
        if *key == "$id"
            && let Some(id) = value.as_str()
        {
            home.entry(id).or_insert_with(|| container_of(path));
        }
    }
    let mut typed = 0;
    let mut misplaced = Vec::new();
    for (path, key, value) in &all {
        let Some((_, expected)) = REFERENCE_TARGETS.iter().find(|(name, _)| name == key) else {
            continue;
        };
        let targets: Vec<&str> = match value {
            Value::Array(items) => items
                .iter()
                .filter_map(|item| item.get("$ref").and_then(Value::as_str))
                .collect(),
            other => other
                .get("$ref")
                .and_then(Value::as_str)
                .into_iter()
                .collect(),
        };
        for target in targets {
            typed += 1;
            // A reference that resolves nowhere is R2's to report.
            if let Some(found) = home.get(target).filter(|found| *found != expected) {
                misplaced.push(format!(
                    "{path}/{key} names {target:?}, which is in {found}, not {expected}"
                ));
            }
        }
    }
    out.push(RuleResult::from_problems(
        S11,
        typed,
        "reference(s)",
        misplaced,
        false,
    ));

    // S13 to S15: registries already defined in chapter 3 for person, vehicle
    // and report number components.
    out.push(registry_rule(
        S13,
        eido,
        "personComponent",
        "personIncidentRoleRegistryText",
        registry::PERSON_ROLE,
    ));
    out.push(registry_rule(
        S14,
        eido,
        "vehicleComponent",
        "vehicleRelationshipType",
        registry::VEHICLE_RELATIONSHIP_TYPE,
    ));
    out.push(registry_rule(
        S15,
        &incident_list,
        "incident",
        "reportNumberType",
        registry::REPORT_NUMBER_TYPE,
    ));

    // S16: format checks for the identifiers outside S9/S10.
    let mut id_checked = 0;
    let mut id_problems = Vec::new();
    if let Some(element) = eido.get("issuingElementIdentification") {
        id_checked += 1;
        if element.as_str().is_none_or(|value| !is_domain(value)) {
            id_problems.push(format!("issuingElementIdentification {element}"));
        }
    }
    for agency in components(eido, "agencyComponent") {
        if let Some(id) = agency.get("$id").and_then(Value::as_str) {
            id_checked += 1;
            if !is_domain(id) {
                id_problems.push(format!("agency $id {id:?} is not a domain"));
            }
        }
    }
    for agent in components(eido, "agentComponent") {
        if let Some(id) = agent.get("$id").and_then(Value::as_str) {
            id_checked += 1;
            if !is_agent_id(id) {
                id_problems.push(format!("agent $id {id:?} is not local@domain"));
            }
        }
    }
    for call in components(eido, "callComponent") {
        if let Some(id) = call.get("$id").and_then(Value::as_str) {
            id_checked += 1;
            if !is_urn(id, "urn:emergency:uid:callid:") {
                id_problems.push(format!("call $id {id:?} is not a callid URN"));
            }
        }
    }
    out.push(if id_checked == 0 {
        RuleResult::not_applicable(S16, "nothing to check in this EIDO")
    } else {
        RuleResult::from_problems(S16, id_checked, "identifier(s)", id_problems, false)
    });

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urn_forms() {
        assert!(is_urn(
            "urn:emergency:uid:incidentid:a56e556d871:bcf.state.pa.us",
            "urn:emergency:uid:incidentid:"
        ));
        assert!(is_urn(
            "urn:emergency:uid:Incidentid:0:police.state.pa.us",
            "urn:emergency:uid:incidentid:"
        ));
        assert!(
            is_urn(
                "urn:emergency:uid:incidentid:a56e556d871:CAD.HarlowCounty911.Example",
                "urn:emergency:uid:incidentid:"
            ),
            "DNS domain names are case-insensitive"
        );
        assert!(!is_urn(
            "123e4567-dead-12d3-a456-426614174000",
            "urn:emergency:uid:eidodatacomponent:"
        ));
        assert!(!is_urn(
            "urn:emergency:uid:incidentid:has-hyphen:x.example",
            "urn:emergency:uid:incidentid:"
        ));
        assert!(!is_urn(
            "urn:emergency:uid:incidentid:abc",
            "urn:emergency:uid:incidentid:"
        ));
    }

    #[test]
    fn a_pidf_must_hold_an_address_or_a_shape() {
        let empty = r#"<presence xmlns="urn:ietf:params:xml:ns:pidf" entity="pres:a@b.example"/>"#;
        assert!(pidf_problem(empty).is_some());
        assert!(pidf_problem("<html/>").is_some());
        let point = r#"<presence xmlns="urn:ietf:params:xml:ns:pidf" xmlns:gml="http://www.opengis.net/gml" entity="pres:a@b.example"><gml:Point/></presence>"#;
        assert_eq!(pidf_problem(point), None);
    }

    #[test]
    fn s11_and_s5_catch_non_array_ref_targets_and_empty_agency_list() {
        let eido = serde_json::json!({
            "$id": "urn:emergency:uid:incidentid:abc123:cad.a.example",
            "lastUpdateTimeStamp": "2026-03-14T02:38:12-05:00",
            "updatedByAgencyReference": { "$ref": "urn:emergency:uid:eidodatacomponent:inc1:a.example" },
            "eidoVersion": "1.0",
            "issuingElementIdentification": "cad.a.example",
            "agencyComponent": [],
            "incidentComponent": {
                "$id": "urn:emergency:uid:eidodatacomponent:inc1:a.example",
                "lastUpdateTimeStamp": "2026-03-14T02:38:12-05:00",
                "updatedByAgencyReference": { "$ref": "urn:emergency:uid:incidentid:abc123:cad.a.example" },
                "incidentTypeCommonRegistryText": "FSTRU"
            }
        });
        let results = check(&eido);
        let status = |id: &str| results.iter().find(|r| r.id == id).map(|r| r.status);
        assert_eq!(status("S5"), Some(Status::Fail));
        assert_eq!(status("S11"), Some(Status::Fail));
    }

    #[test]
    fn r12_respects_wire_byte_length() {
        let eido = serde_json::json!({
            "$id": "urn:emergency:uid:incidentid:abc123:cad.a.example",
            "lastUpdateTimeStamp": "2026-03-14T02:38:12-05:00",
            "updatedByAgencyReference": { "$ref": "a.example" },
            "eidoVersion": "1.0",
            "issuingElementIdentification": "cad.a.example",
            "agencyComponent": [{
                "$id": "a.example",
                "lastUpdateTimeStamp": "2026-03-14T02:38:12-05:00",
                "updatedByAgencyReference": { "$ref": "a.example" },
                "agencyRoleDescriptionRegistryText": ["Dispatching"],
                "agencyType": ["psap"]
            }]
        });
        let results = check_with_size(&eido, Some(10 * 1024 * 1024 + 1));
        assert_eq!(
            results.iter().find(|r| r.id == "R12").map(|r| r.status),
            Some(Status::Fail)
        );
    }
}
