//! Checks an EIDO, as raw JSON, three ways:
//!
//! 1. against NENA's published schema, when a copy has been fetched
//!    ([`schema::Schema`]);
//! 2. against rules the standard's text states but the schema does not
//!    enforce ([`rules`]);
//! 3. by breaking a good EIDO on purpose and confirming each break is
//!    reported ([`mutate`]), because a checker that accepts everything would
//!    also report success.
//!
//! Nothing here uses the typed model or ID builders of `seamline-eido`, only
//! its static code lists, so the checker can judge EIDOs that crate did not
//! build.
//!
//! Rules R1 to R12 follow the rule set of the EIDO static check published
//! with Jungeun Kim's "EIDO Incident Transfer Acceptance Test Specification"
//! (version 0.1, 2026, MIT-licensed scripts). Rules S1 to S16 are additions.

pub mod mutate;
pub mod rules;
pub mod schema;
pub mod six;

use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

pub use rules::{RuleResult, Status};
pub use schema::Schema;

/// The outcome of checking one EIDO.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// `None` when no schema was available; then only the rules ran.
    pub schema_errors: Option<Vec<String>>,
    pub rules: Vec<RuleResult>,
}

impl Report {
    /// True when the schema (if any) reports nothing and no rule failed.
    /// Warnings do not fail an EIDO.
    pub fn passed(&self) -> bool {
        self.schema_errors.as_ref().is_none_or(Vec::is_empty)
            && self.rules.iter().all(|rule| rule.status != Status::Fail)
    }

    pub fn count(&self, status: Status) -> usize {
        self.rules
            .iter()
            .filter(|rule| rule.status == status)
            .count()
    }

    /// The report as plain text, one line per rule.
    pub fn render(&self) -> String {
        let mut out = String::new();
        match &self.schema_errors {
            None => out
                .push_str("  schema   SKIPPED  no schema file; run scripts/fetch-nena-schema.sh\n"),
            Some(errors) if errors.is_empty() => out.push_str("  schema   PASS     0 errors\n"),
            Some(errors) => {
                let _ = writeln!(out, "  schema   FAIL     {} error(s)", errors.len());
                for error in errors {
                    let _ = writeln!(out, "             {error}");
                }
            }
        }
        for rule in &self.rules {
            let _ = writeln!(
                out,
                "  {:<4} {:<5} {:<58} {}",
                rule.id,
                rule.status.label(),
                rule.title,
                rule.detail
            );
        }
        out
    }
}

/// Checks `eido` against `schema` (when given) and every rule.
pub fn check(eido: &Value, schema: Option<&Schema>) -> Report {
    check_with_size(eido, schema, None)
}

/// Like [`check`], but uses the exact wire/file byte length (`raw_bytes`) for
/// the 10 MiB size check (R12) instead of compact re-serialized JSON.
pub fn check_bytes(raw_bytes: usize, eido: &Value, schema: Option<&Schema>) -> Report {
    check_with_size(eido, schema, Some(raw_bytes))
}

fn check_with_size(eido: &Value, schema: Option<&Schema>, raw_bytes: Option<usize>) -> Report {
    let mut rules = rules::check_with_size(eido, raw_bytes);
    rules.push(match schema {
        Some(schema) => schema.member_names_rule(eido),
        None => RuleResult::not_applicable(rules::S8, "needs the schema file"),
    });
    rules.sort_by_key(|rule| rule.order());
    Report {
        schema_errors: schema.map(|schema| schema.errors(eido)),
        rules,
    }
}
