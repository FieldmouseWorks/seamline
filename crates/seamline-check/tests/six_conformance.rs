//! Independent structural, Draft 2020-12 format, and US-profile registry
//! conformance tests for `seamline_check::six`.
//!
//! Runs 100% offline with zero NENA schema dependencies and zero dependency on
//! `seamline-six` producer structs (ROADMAP Rule 6).
//!
//! Multi-step reconciliation sequences (`conformance/sequences/`) execute
//! directly against `seamline-six`'s production `ReceiverEngine` in
//! `crates/seamline-six/tests/conformance_sequences.rs`.

use std::fs;
use std::path::{Path, PathBuf};

use seamline_check::six::{self, SixDocumentKind};
use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve workspace root")
}

fn read_json(path: &Path) -> (usize, Value) {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let val =
        serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
    (bytes.len(), val)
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
fn valid_conformance_fixtures_pass_independent_validator() {
    let root = repo_root();
    let files = sorted_json_files(&root.join("conformance/valid"));
    assert!(
        files.len() >= 10,
        "expected at least 10 valid conformance fixtures, found {}",
        files.len()
    );

    for file in files {
        let (bytes, doc) = read_json(&file);
        let report = six::check_bytes(bytes, &doc);
        assert!(
            report.passed(),
            "valid fixture {} failed independent validation:\n{}",
            file.display(),
            report.render()
        );
        assert!(
            report.unverified_registries.is_empty(),
            "valid fixture {} unexpectedly had unverified registries: {:?}",
            file.display(),
            report.unverified_registries
        );
    }
}

#[test]
fn invalid_conformance_fixtures_fail_independent_validator() {
    let root = repo_root();
    let files = sorted_json_files(&root.join("conformance/invalid"));
    assert!(
        files.len() >= 11,
        "expected at least 11 invalid conformance fixtures, found {}",
        files.len()
    );

    let mut saw_registry_rejection = false;
    for file in files {
        let (bytes, doc) = read_json(&file);
        let report = six::check_bytes(bytes, &doc);
        assert!(
            !report.passed(),
            "invalid fixture {} unexpectedly passed validation!",
            file.display()
        );
        if file
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n == "unknown-registry-code.json")
        {
            assert!(
                report.schema_errors.is_empty(),
                "unknown-registry-code.json must be structurally valid Core Schema"
            );
            assert!(
                !report.registry_errors.is_empty(),
                "unknown-registry-code.json MUST fail declared registry validation"
            );
            saw_registry_rejection = true;
        } else {
            assert!(
                !report.schema_errors.is_empty(),
                "invalid fixture {} expected schema error, got only registry errors",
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
fn all_sequence_step_payloads_pass_independent_validator() {
    let root = repo_root();
    let files = sorted_json_files(&root.join("conformance/sequences"));
    assert_eq!(files.len(), 9, "expected 9 adversarial sequence fixtures");

    for file in files {
        let (_, seq) = read_json(&file);
        let seq_id = seq["id"].as_str().expect("sequence id");
        for (idx, step) in seq["steps"].as_array().expect("steps").iter().enumerate() {
            let expected_kind = match step["action"].as_str().expect("action") {
                "feed" => SixDocumentKind::IncidentFeed,
                "detail" => SixDocumentKind::IncidentDetail,
                "resource_feed" => SixDocumentKind::ResourceFeed,
                other => panic!("unknown step action {other}"),
            };
            let report = six::check_expected(expected_kind, None, &step["payload"]);
            assert!(
                report.passed(),
                "sequence {seq_id} step {idx} failed independent validation:\n{}",
                report.render()
            );
        }
    }
}
