//! Validation against NENA's published schema (`Schema/openapi.yaml` of the
//! NENA911/EIDO-JSON repository), read from a local copy.
//!
//! Two things about that file shape this module; docs/GAPS.md, G-02 and G-03:
//!
//! - It is an OpenAPI 3.0 document, not a JSON Schema. Its schema objects are
//!   close enough to JSON Schema draft 7 to be validated as such.
//! - The person and vehicle components refer to a large tree of NIEM files.
//!   Those references are not followed: whatever sits under them is accepted.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::rules::{RuleResult, S8};

const ROOT_TYPE: &str = "#/components/schemas/EmergencyIncidentDataObjectType";

#[derive(Debug, thiserror::Error)]
pub enum SchemaError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("{path} is not YAML this tool can read: {message}")]
    Yaml { path: String, message: String },
    #[error("{path} has no components/schemas section")]
    NoComponents { path: String },
    #[error("{path} does not compile as a schema: {message}")]
    Compile { path: String, message: String },
}

/// NENA's schema, ready to validate EIDOs.
pub struct Schema {
    validator: jsonschema::Validator,
    document: Value,
    /// SHA-256 of the file, so a report can say which schema judged it.
    pub sha256: String,
    /// How many references to other files were replaced by "accept anything".
    pub external_references: usize,
}

/// Replaces every reference to another file with an empty schema.
fn drop_external_references(value: &mut Value) -> usize {
    match value {
        Value::Object(map) => {
            if map
                .get("$ref")
                .and_then(Value::as_str)
                .is_some_and(|target| !target.starts_with('#'))
            {
                *map = Map::new();
                return 1;
            }
            map.values_mut().map(drop_external_references).sum()
        }
        Value::Array(items) => items.iter_mut().map(drop_external_references).sum(),
        _ => 0,
    }
}

impl Schema {
    pub fn load(path: &Path) -> Result<Self, SchemaError> {
        let shown = path.display().to_string();
        let bytes = std::fs::read(path).map_err(|source| SchemaError::Read {
            path: shown.clone(),
            source,
        })?;
        let sha256 = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let text = String::from_utf8_lossy(&bytes);
        let mut api: Value = serde_saphyr::from_str(&text).map_err(|error| SchemaError::Yaml {
            path: shown.clone(),
            message: error.to_string(),
        })?;
        let external_references = drop_external_references(&mut api);
        let components = api
            .get("components")
            .filter(|components| components.get("schemas").is_some())
            .cloned()
            .ok_or_else(|| SchemaError::NoComponents {
                path: shown.clone(),
            })?;
        let document = json!({ "$ref": ROOT_TYPE, "components": components });
        let validator = jsonschema::options()
            .with_draft(jsonschema::Draft::Draft7)
            .should_validate_formats(true)
            .build(&document)
            .map_err(|error| SchemaError::Compile {
                path: shown,
                message: error.to_string(),
            })?;
        Ok(Self {
            validator,
            document,
            sha256,
            external_references,
        })
    }

    /// Every way `eido` breaks the schema, as `path: message`, sorted.
    pub fn errors(&self, eido: &Value) -> Vec<String> {
        let mut errors: Vec<String> = self
            .validator
            .iter_errors(eido)
            .map(|error| format!("{}: {error}", error.instance_path()))
            .collect();
        errors.sort();
        errors
    }

    fn resolve<'a>(&'a self, mut node: &'a Value) -> &'a Value {
        // Bounded, in case the schema ever refers to itself in a loop.
        for _ in 0..32 {
            let Some(target) = node.get("$ref").and_then(Value::as_str) else {
                break;
            };
            let Some(found) = target
                .strip_prefix('#')
                .and_then(|pointer| self.document.pointer(pointer))
            else {
                break;
            };
            node = found;
        }
        node
    }

    /// The members a schema node defines, through `allOf` and references.
    fn properties<'a>(
        &'a self,
        node: &'a Value,
        out: &mut BTreeMap<&'a str, &'a Value>,
        depth: usize,
    ) {
        let node = self.resolve(node);
        if depth > 16 {
            return;
        }
        if let Some(Value::Object(properties)) = node.get("properties") {
            out.extend(
                properties
                    .iter()
                    .map(|(name, schema)| (name.as_str(), schema)),
            );
        }
        for part in node
            .get("allOf")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            self.properties(part, out, depth + 1);
        }
    }

    fn unknown_members(
        &self,
        node: &Value,
        instance: &Value,
        path: &str,
        checked: &mut usize,
        out: &mut Vec<String>,
    ) {
        let node = self.resolve(node);
        match instance {
            Value::Object(members) => {
                let mut known = BTreeMap::new();
                self.properties(node, &mut known, 0);
                if known.is_empty() {
                    return; // the schema says nothing about this object's members
                }
                for (name, child) in members {
                    *checked += 1;
                    match known.get(name.as_str()) {
                        Some(schema) => self.unknown_members(
                            schema,
                            child,
                            &format!("{path}/{name}"),
                            checked,
                            out,
                        ),
                        None => out.push(format!("{path}/{name}")),
                    }
                }
            }
            Value::Array(items) => {
                if let Some(item_schema) = node.get("items") {
                    for (index, child) in items.iter().enumerate() {
                        self.unknown_members(
                            item_schema,
                            child,
                            &format!("{path}[{index}]"),
                            checked,
                            out,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    /// Rule S8: the schema does not forbid members it does not define, so a
    /// misspelled name validates and its content is silently ignored by the
    /// receiver. This reports every member the schema has no definition for.
    pub fn member_names_rule(&self, eido: &Value) -> RuleResult {
        let mut checked = 0;
        let mut unknown = Vec::new();
        self.unknown_members(&self.document, eido, "", &mut checked, &mut unknown);
        RuleResult::from_problems(S8, checked, "member(s)", unknown, false)
    }
}
