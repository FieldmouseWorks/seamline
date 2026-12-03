//! Tests that need NENA's schema, which is fetched and never committed
//! (docs/GAPS.md, G-01). Run `scripts/fetch-nena-schema.sh --with-sample`
//! first.
//!
//! Without the files these tests fail, so they can never pass having checked
//! nothing. A build with no network can waive them on purpose by setting
//! `SEAMLINE_SKIP_SCHEMA_TESTS=1`.

use std::path::{Path, PathBuf};

use seamline_check::{Schema, Status, mutate};
use seamline_map::{Mapping, adapter};
use seamline_sim::scenario;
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

fn harlow_mapping() -> Result<Mapping, Box<dyn std::error::Error>> {
    Ok(Mapping::from_toml(include_str!(
        "../../../fixtures/mappings/harlow-county-911.toml"
    ))?)
}

fn pinecrest_mapping() -> Result<Mapping, Box<dyn std::error::Error>> {
    Ok(Mapping::from_toml(include_str!(
        "../../../fixtures/mappings/pinecrest-metro-911.toml"
    ))?)
}

fn fire_stages() -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mapping = harlow_mapping()?;
    scenario::structure_fire(1, datetime!(2026-03-14 02:38:12 -5))
        .iter()
        .map(|stage| Ok(serde_json::to_value(adapter::to_eido(stage, &mapping)?)?))
        .collect()
}

fn overpass_stages() -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mapping = harlow_mapping()?;
    scenario::freeway_overpass_crash(1, datetime!(2026-03-14 14:12:00 -5))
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
    for (index, eido) in fire_stages()?.iter().enumerate() {
        let report = seamline_check::check(eido, Some(&schema));
        assert_eq!(
            report.schema_errors.as_deref(),
            Some(&[][..]),
            "fire stage {}",
            index + 1
        );
        assert!(
            report.passed(),
            "fire stage {}:\n{}",
            index + 1,
            report.render()
        );
        assert_eq!(
            report.count(Status::Warn),
            0,
            "fire stage {}:\n{}",
            index + 1,
            report.render()
        );
    }
    Ok(())
}

#[test]
fn every_stage_of_the_overpass_crash_validates_against_nenas_schema() -> TestResult {
    let Some(path) = vendor("openapi.yaml") else {
        return Ok(());
    };
    let schema = Schema::load(&path)?;
    for (index, eido) in overpass_stages()?.iter().enumerate() {
        let report = seamline_check::check(eido, Some(&schema));
        assert_eq!(
            report.schema_errors.as_deref(),
            Some(&[][..]),
            "overpass stage {}",
            index + 1
        );
        assert!(
            report.passed(),
            "overpass stage {}:\n{}",
            index + 1,
            report.render()
        );
        assert_eq!(
            report.count(Status::Warn),
            0,
            "overpass stage {}:\n{}",
            index + 1,
            report.render()
        );
    }
    Ok(())
}

#[test]
fn every_stage_of_pinecrest_validates_against_nenas_schema() -> TestResult {
    let Some(path) = vendor("openapi.yaml") else {
        return Ok(());
    };
    let schema = Schema::load(&path)?;
    let mapping = pinecrest_mapping()?;
    let (holding, fire_stages) =
        scenario::pinecrest_incidents(1, datetime!(2026-03-14 15:20:00 -5));
    for (index, stage) in std::iter::once(&holding)
        .chain(fire_stages.iter())
        .enumerate()
    {
        let eido = serde_json::to_value(adapter::to_eido(stage, &mapping)?)?;
        let report = seamline_check::check(&eido, Some(&schema));
        assert_eq!(
            report.schema_errors.as_deref(),
            Some(&[][..]),
            "pinecrest stage {}",
            index + 1
        );
        assert!(
            report.passed(),
            "pinecrest stage {}:\n{}",
            index + 1,
            report.render()
        );
        assert_eq!(
            report.count(Status::Warn),
            0,
            "pinecrest stage {}:\n{}",
            index + 1,
            report.render()
        );
    }
    Ok(())
}

#[test]
fn two_agencies_with_different_codes_converge_to_the_same_common_eido_values() -> TestResult {
    let Some(path) = vendor("openapi.yaml") else {
        return Ok(());
    };
    let schema = Schema::load(&path)?;
    let harlow_eido = overpass_stages()?.swap_remove(3);
    let pinecrest = pinecrest_mapping()?;
    let pinecrest_eido = serde_json::to_value(adapter::to_eido(
        &scenario::pinecrest_crash_snapshot(datetime!(2026-03-14 14:12:00 -5)),
        &pinecrest,
    )?)?;

    let report = seamline_check::check(&pinecrest_eido, Some(&schema));
    assert!(report.passed(), "{}", report.render());
    assert_eq!(report.count(Status::Warn), 0, "{}", report.render());

    // Local codes differ completely...
    assert_ne!(
        harlow_eido["incidentComponent"]["incidentTypeInternalCode"],
        pinecrest_eido["incidentComponent"]["incidentTypeInternalCode"]
    );
    assert_ne!(
        harlow_eido["incidentComponent"]["incidentPriorityInternalText"],
        pinecrest_eido["incidentComponent"]["incidentPriorityInternalText"]
    );
    // ...while the common EIDO fields match identically.
    assert_eq!(
        harlow_eido["incidentComponent"]["incidentTypeCommonRegistryText"],
        pinecrest_eido["incidentComponent"]["incidentTypeCommonRegistryText"]
    );
    assert_eq!(
        harlow_eido["incidentComponent"]["incidentCommonPriorityNumber"],
        pinecrest_eido["incidentComponent"]["incidentCommonPriorityNumber"]
    );
    assert_eq!(
        harlow_eido["incidentComponent"]["incidentStatusCommonRegistryText"],
        pinecrest_eido["incidentComponent"]["incidentStatusCommonRegistryText"]
    );
    Ok(())
}

#[test]
fn every_planted_defect_is_reported_by_the_expected_check() -> TestResult {
    let Some(path) = vendor("openapi.yaml") else {
        return Ok(());
    };
    let schema = Schema::load(&path)?;
    let closed = fire_stages()?.pop().ok_or("the scenario has no stages")?;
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
