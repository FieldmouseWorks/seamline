//! Verifies that selecting `storage.backend = "sqlite"` without enabling the
//! `sqlite` feature fails loudly (exit code 2) rather than silently falling
//! back to filesystem storage (Phase 3 Blueprint §4).

use std::fs;
use std::process::Command;

#[test]
fn sqlite_config_is_rejected_loudly_when_sqlite_feature_disabled() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("six.toml");
    fs::write(
        &cfg_path,
        r#"
[storage]
backend = "sqlite"
path = "./state/seamline.sqlite3"

[feeds.regional-fire]
publisher = "cad.harlow.example"
agency = "harlow.example"
"#,
    )
    .expect("write config");

    let exe = env!("CARGO_BIN_EXE_seamline");
    let output = Command::new(exe)
        .args([
            "six",
            "retention",
            "sweep",
            "--config",
            cfg_path.to_str().expect("utf8 path"),
            "--dry-run",
        ])
        .output()
        .expect("run seamline binary");

    #[cfg(not(feature = "sqlite"))]
    {
        assert!(
            !output.status.success(),
            "sqlite backend MUST fail loudly without --features sqlite"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("sqlite"),
            "expected explicit sqlite feature error, got stderr: {stderr}"
        );
    }

    #[cfg(feature = "sqlite")]
    {
        assert!(
            output.status.success(),
            "sqlite backend should succeed with --features sqlite, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
