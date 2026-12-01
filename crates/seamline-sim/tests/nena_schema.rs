//! Tests that need NENA's schema, which is fetched and never committed
//! (docs/GAPS.md, G-01). Run `scripts/fetch-nena-schema.sh --with-sample`
//! first.
//!
//! Without the files these tests fail, so they can never pass having checked
//! nothing. A build with no network can waive them on purpose by setting
//! `SEAMLINE_SKIP_SCHEMA_TESTS=1`.

use std::path::{Path, PathBuf};

use seamline_check::{Schema, Status, mutate};
use seamline_sim::mapping::Mapping;
use seamline_sim::{adapter, scenario};
use serde_json::Value;
use time::macros::datetime;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn vendor(file: &str) -> Option<PathBuf> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vendor-nena")
        .join(file);
    if path.exists() {
        return Some(path);
    }
    assert!(
        std::env::var_os("SEAMLINE_SKIP_SCHEMA_TESTS").is_some(),
        "{} is absent. Run scripts/fetch-nena-schema.sh --with-sample, or set \
         SEAMLINE_SKIP_SCHEMA_TESTS=1 to waive the tests that need it.",
        path.display()
    );
    None
}

fn stages() -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mapping = Mapping::from_toml(include_str!(
        "../../../fixtures/mappings/harlow-county-911.toml"
    ))?;
    scenario::structure_fire(1, datetime!(2026-03-14 02:38:12 -5))
        .iter()
        .map(|stage| Ok(serde_json::to_value(adapter::to_eido(stage, &mapping)?)?))
        .collect()
}

#[test]
fn every_stage_of_the_fire_validates_against_nenas_schema() -> TestResult {
    let Some(path) = vendor("openapi.yaml") else {
        return Ok(());
    };
    let schema = Schema::load(&path)?;
    for (index, eido) in stages()?.iter().enumerate() {
        let report = seamline_check::check(eido, Some(&schema));
        assert_eq!(
            report.schema_errors.as_deref(),
            Some(&[][..]),
            "stage {}",
            index + 1
        );
        assert!(report.passed(), "stage {}:\n{}", index + 1, report.render());
        assert_eq!(
            report.count(Status::Warn),
            0,
            "stage {}:\n{}",
            index + 1,
            report.render()
        );
    }
    Ok(())
}

#[test]
fn every_planted_defect_is_reported_by_the_expected_check() -> TestResult {
    let Some(path) = vendor("openapi.yaml") else {
        return Ok(());
    };
    let schema = Schema::load(&path)?;
    let closed = stages()?.pop().ok_or("the scenario has no stages")?;
    let outcomes = mutate::run(&closed, Some(&schema));
    for outcome in &outcomes {
        assert!(outcome.applied, "{} could not be planted", outcome.name);
        assert!(
            outcome.as_expected(),
            "{}: reported by {:?}",
            outcome.name,
            outcome.reported_by
        );
    }
    // The measurement behind docs/GAPS.md, G-04: what the schema alone catches.
    let by_schema = outcomes
        .iter()
        .filter(|outcome| outcome.reported_by.iter().any(|by| by == "schema"))
        .count();
    assert_eq!((by_schema, outcomes.len()), (5, 35));
    Ok(())
}

#[test]
fn nenas_own_sample_passes_with_one_warning() -> TestResult {
    let (Some(schema), Some(sample)) =
        (vendor("openapi.yaml"), vendor("sample-call-transfer.json"))
    else {
        return Ok(());
    };
    let schema = Schema::load(&schema)?;
    let sample: Value = serde_json::from_str(&std::fs::read_to_string(sample)?)?;
    let report = seamline_check::check(&sample, Some(&schema));
    assert!(report.passed(), "{}", report.render());
    // docs/GAPS.md, G-06: the sample identifies seven components with bare
    // UUIDs where the text asks for a URN.
    let warned: Vec<&str> = report
        .rules
        .iter()
        .filter(|rule| rule.status == Status::Warn)
        .map(|rule| rule.id)
        .collect();
    assert_eq!(warned, vec!["S9"]);
    Ok(())
}
