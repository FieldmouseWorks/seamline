## Summary

<!-- What does this PR change, and why? -->

## Evidence & Verification

<!-- Rule 11: state what you ran, what passed, and any known limits. -->

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --locked --workspace --all-targets -- -D warnings`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`
- [ ] `cargo test --locked --workspace` (with fetched NENA schemas)
- [ ] `SEAMLINE_SKIP_SCHEMA_TESTS=1 cargo test --locked --workspace` (on a checkout without `vendor-nena/`, or verified via CI `test-offline`)
- [ ] `scripts/validate-pidf-xsd.sh` (if PIDF-LO output changed)

## Seamline Project Invariants

- [ ] **Synthetic data only:** no real 911 incidents, agency names, PII, credentials, or CJI (`.example` domains only).
- [ ] **No committed NENA files:** `vendor-nena/` and `vendor-ietf/` remain untracked.
- [ ] **Checker independence:** `seamline-check` does not depend on `seamline-eido` model structs or ID builders.
- [ ] **Planted defect coverage:** any new rule in `seamline-check` has a matching planted defect in `mutate.rs`, and the baseline count in `crates/seamline-sim/tests/nena_schema.rs` + docs is updated.
- [ ] **Gap register:** any standards ambiguity, contradiction, or CAD mismatch found is documented in `docs/GAPS.md`.
- [ ] **Docs match actual runs:** `README.md`, `AGENTS.md`, `docs/ROADMAP.md`, and `docs/ARCHITECTURE.md` have no stale paths, commands, URNs, or measured counts.
