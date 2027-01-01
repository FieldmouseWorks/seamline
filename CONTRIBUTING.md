# Contributing to Seamline

Seamline is an open reference implementation of NENA's Emergency Incident Data
Object (**NENA-STA-021.1b**) and EIDO Conveyance (**NENA-STA-024.1.1-2025**),
paired with **Seamline Incident Exchange (`SIX` v0.1)** ([spec/](spec/README.md),
[conformance/](conformance/README.md)) and an honest register of every gap,
ambiguity, CAD mismatch, and design choice encountered along the way
([docs/GAPS.md](docs/GAPS.md)). For a fast repository map, see
[AGENTS.md](AGENTS.md).

Contributions do not have to be Rust code. Dispatchers, CAD administrators,
NG9-1-1 standards experts, and developers all have distinct, high-value ways to
help.

---

## Non-negotiable rules

Before opening an issue or pull request, read the rules that hold across this
repository (full list in [docs/ROADMAP.md](docs/ROADMAP.md#rules-that-hold)):

1. **Invented data only.** Never submit real 911 incidents, real CAD exports,
   real agency credentials, personal information, or Criminal Justice
   Information (CJI). All fictional agencies use the reserved `.example` domain
   (RFC 2606).
2. **Never commit NENA's schema files or prose.** NENA's published repositories
   declare no license ([G-01](docs/GAPS.md#g-01), [G-37](docs/GAPS.md#g-37)).
   Keep schemas fetched, pinned, and SHA-256 verified by
   `scripts/fetch-nena-schema.sh` into git-ignored `vendor-nena/`.
3. **Documented open wire formats only across the seam.** Lightweight HTTP/file
   feeds use **Seamline Incident Exchange (`SIX` v0.1)** ([spec/](spec/README.md)),
   and NG9-1-1 gateways use **NENA EIDO (`NENA-STA-021.1b`) / STA-024**. Local
   codes always travel beside their common values. An unmapped local code blocks
   that equivalence assertion and blocks strict EIDO conversion loudly by name,
   while `SIX` feeds flag it as `unmapped: true` (`common: null`) instead of
   suppressing an active emergency from a neighbor's screen.
4. **The checker stays independent.** `seamline-check` must never depend on
   `seamline-eido`'s model structs or ID builders — only its static Chapter 3
   code lists.
5. **Every checker rule needs a planted defect.** Adding a rule in
   `seamline-check` requires adding a matching defect in
   `crates/seamline-check/src/mutate.rs` (enforced by unit test).
6. **Every standards gap or design choice is written down.** If your work uncovers
   a spec ambiguity, contradiction, or CAD mismatch, document it in
   [docs/GAPS.md](docs/GAPS.md) in the same PR.
7. **View-only boundary.** Seamline currently does not mutate incidents in
   upstream CADs. Any change to that boundary starts as a discussion and a
   decision in [docs/ROADMAP.md](docs/ROADMAP.md) first.
8. **Evidence over claims.** State what you ran, what passed, and what remains
   untested.

---

## Ways to contribute

### 1. Working dispatchers, PSAP staff, and CAD administrators
You do not need to write code to make Seamline dramatically better:
- **Concrete starter task:** Inspect the screenshot in [README.md](README.md)
  (or run `cargo run -p seamline-cli -- board demo` and open
  `http://127.0.0.1:18080`) and answer one question in a
  [Dispatcher / Operations Feedback](https://github.com/FieldmouseWorks/seamline/issues/new?template=dispatcher-feedback.yml)
  issue: *What is missing before you would trust this screen on a mutual-aid
  call?*
- Review the fictional codebooks in
  [fixtures/mappings/harlow-county-911.toml](fixtures/mappings/harlow-county-911.toml)
  and
  [fixtures/mappings/pinecrest-metro-911.toml](fixtures/mappings/pinecrest-metro-911.toml).
  Do the incident status, unit status, and disposition mappings match how a
  working center reads them?

### 2. NG9-1-1 / NENA / APCO standards reviewers
Proof-gate item 6 requires people who know the standards to confirm or dispute
[docs/GAPS.md](docs/GAPS.md):
- **Concrete starter task:** Pick one entry in [docs/GAPS.md](docs/GAPS.md)
  (for example [G-07](docs/GAPS.md#g-07), [G-37](docs/GAPS.md#g-37), or
  [G-39](docs/GAPS.md#g-39)) and open a
  [Standards Gap / Spec Review](https://github.com/FieldmouseWorks/seamline/issues/new?template=standards-gap.yml)
  issue confirming or disputing it with the relevant section number or errata.
- Help close [G-06](docs/GAPS.md#g-06) and [G-07](docs/GAPS.md#g-07) by
  auditing **NENA-STA-010** identifier length bounds and external registries
  (`agentRole`, `agencyType`, `callState`).

### 3. External CAD & interoperability testers
- **Concrete starter task:** Run
  `seamline check --format json <synthetic.eido.json>` against a synthetic EIDO
  exported by another CAD or EIDO generator and report what fails or warns via a
  [CAD Adapter / Interop Report](https://github.com/FieldmouseWorks/seamline/issues/new?template=adapter-or-interop.yml).
- Validate a synthetic `SIX` v0.1 feed against [spec/schemas/](spec/schemas/)
  and the adversarial suite in [conformance/](conformance/README.md).
- Test `seamline convey` (client or notifier) against another `NENA-STA-024`
  implementation using a synthetic test incident and test certificates.
- Build a new source adapter crate (see recipe below) for another open-source
  CAD (e.g., Resgrid Core) or a synthetic CAD XML/CSV export.

### 4. Rust & frontend developers
Scoped starter and medium tasks looking for help right now:
- **Concrete starter task (frontend):** Add `j`/`k` or Up/Down keyboard row
  navigation in `crates/seamline-board/src/board.html` (opening the detail
  drawer on Enter and preserving selection across live SSE updates).
- **Concrete starter task (fixtures/CLI):** Add a third fictional agency mapping
  file and matching synthetic scenario exercising edge cases (e.g., multi-unit
  staging, cancelled assignments, or EMS-only inter-facility transport) verified
  end-to-end by `seamline-check`.
- **NENA-STA-010 registries ([G-06](docs/GAPS.md#g-06), [G-07](docs/GAPS.md#g-07)):**
  pin authoritative `agentRole`, `agencyType`, and `callState` registries plus
  `callid` length bounds, with rules and planted defects in `seamline-check`.
- **Additional EIDO profile components ([G-18](docs/GAPS.md#g-18)):** typed
  support in `seamline-eido` and `seamline-map` for calls/callbacks, persons,
  vehicles, alarms, or incident links/merges.
- **Additional CAD adapters:** sibling crates next to `seamline-ticketscad`
  targeting another open CAD or common export format.
- **Shared board improvements (`seamline-board`):** optional map pin view for
  2D/3D PIDF-LO coordinates (zero-CDN / offline-friendly or clearly isolated) or
  accessibility improvements.
- **Checker ergonomics (`seamline-check`, `seamline-cli`):** SARIF output for
  GitHub code scanning, batch directory scanning, or additional CLI integration
  tests.
- **IANA timezone support ([G-32](docs/GAPS.md#g-32)):** DST-aware timezone
  handling for timezone-less CAD timestamps in `seamline-ticketscad`.

---

## Local development setup

### Prerequisites
- Rust toolchain `>= 1.97` (edition 2024; `rust-toolchain.toml` selects `stable`
  with `rustfmt` and `clippy`).
- `curl` and `sha256sum` (or `shasum` on macOS).
- Optional for independent PIDF-LO XSD validation: `xmllint` (`libxml2`) and
  `python3`.

### Setup & verification commands

```bash
# 0. Run offline SIX v0.1 validation, runtime (with and without HTTP), and SQLite parity (no fetched NENA schemas required)
cargo test --locked -p seamline-six --no-default-features
cargo test --locked -p seamline-check -p seamline-six -p seamline-six-sqlite
cargo run --locked -p seamline-cli -- six check conformance/valid/*.json

# 1. Fetch NENA's pinned OpenAPI schemas (into git-ignored vendor-nena/)
scripts/fetch-nena-schema.sh --with-sample

# 2. Run the full test suite (all 11 crates, default and --all-features including the dual-backend acceptance test)
cargo test --locked --workspace
cargo test --locked --workspace --all-features

# 3. Verify formatting, Clippy lints, and rustdoc
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p seamline-cli --features sqlite --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps

# 4. Run end-to-end scenarios + 35-defect checker self-test
cargo run --locked -p seamline-cli -- demo --scenario fire --out out/fire
cargo run --locked -p seamline-cli -- demo --scenario overpass --out out/overpass

# 5. Independently validate all emitted PIDF-LO XML payloads against IETF/OGC XSDs
scripts/validate-pidf-xsd.sh out/fire/*.eido.json out/overpass/*.eido.json
```

**Offline waiver check:** `SEAMLINE_SKIP_SCHEMA_TESTS=1 cargo test --locked --workspace`
only exercises the missing-schema waiver path when `vendor-nena/` is absent
(for example, on a clean checkout before running `scripts/fetch-nena-schema.sh`,
or in CI's dedicated `test-offline` job). If `vendor-nena/` is already present
locally, the schema tests still load and validate against those files.

---

## Recipes for common contributions

### Adding a checker rule (`seamline-check`)

1. Remember the independence boundary: `seamline-check` inspects raw
   `serde_json::Value` and only uses static code lists from
   `seamline_eido::registry`. Never import `seamline_eido::model` or ID builders.
2. Declare the rule in the `declare_rules!` macro (which generates `rules::ALL`)
   and emit its result from `rules::check_all` in
   `crates/seamline-check/src/rules.rs`, with a clear standard section reference.
3. Add at least one planted defect in `crates/seamline-check/src/mutate.rs`
   (`MUTATIONS`) that proves your new rule fires (unit test
   `every_rule_has_a_planted_defect` enforces this).
4. Run `cargo test --locked --workspace` and
   `cargo run --locked -p seamline-cli -- demo --scenario overpass`. Because
   `crates/seamline-sim/tests/nena_schema.rs` asserts the exact measured
   `(schema_caught, total_mutations)` baseline (currently `(5, 35)`), measure
   the updated numbers and update that assertion along with any documented
   counts in `README.md`, `docs/GAPS.md`, and `docs/ARCHITECTURE.md`.
5. Document any standards discrepancy discovered along the way in
   [docs/GAPS.md](docs/GAPS.md).

### Adding a new CAD source adapter crate

Follow the crate boundary established by `crates/seamline-ticketscad` (see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):

1. Create `crates/seamline-<source>/` and add it to workspace `members` in root
   `Cargo.toml` (with `publish = false`, `repository.workspace = true`, and
   `[lints] workspace = true`).
2. Depend on `seamline-map` (and `seamline-eido` only if needed) — **never** on
   `seamline-sim` or `seamline-check` in runtime dependencies (`seamline-check`
   is fine in `[dev-dependencies]` for integration tests).
3. Translate the external CAD's native representation into
   `seamline_map::SourceIncident` and call `seamline_map::to_eido(&incident, &mapping)`.
   Never hardcode an agency's local codes in Rust; ship a fictional
   `mapping_version = 1` TOML file in `fixtures/mappings/`.
4. Include offline wire-shape replay tests using **synthetic** captured payloads
   so CI verifies the adapter without needing the external CAD running.
5. Record every wire/model mismatch against EIDO in [docs/GAPS.md](docs/GAPS.md).

### Authoring a fictional agency mapping file

1. Copy [fixtures/mappings/harlow-county-911.toml](fixtures/mappings/harlow-county-911.toml)
   to a working file (for example `out/my-center.toml`). Use
   `mapping_version = 1` and `.example` domains only.
2. Browse valid NENA/APCO Chapter 3 common values directly from the CLI:
   ```bash
   cargo run -p seamline-cli -- codes
   cargo run -p seamline-cli -- codes incident-type --filter FIRE
   cargo run -p seamline-cli -- codes secondary-unit-status
   ```
3. Test loading and conversion against a simulated snapshot whose local codes
   match your mapping file (for example, `seamline sim --scenario fire` emits
   Harlow County 911 local codes `PND`, `STRF`, `P1`, ...):
   ```bash
   cp fixtures/mappings/harlow-county-911.toml out/my-center.toml
   cargo run -p seamline-cli -- sim --scenario fire --out out/test-sim
   cargo run -p seamline-cli -- adapt out/test-sim/1-pnd.local.json --mapping out/my-center.toml
   ```
   If you define a completely different codebook (like
   [fixtures/mappings/pinecrest-metro-911.toml](fixtures/mappings/pinecrest-metro-911.toml)'s
   ten-codes), pair it with a matching synthetic `SourceIncident` JSON whose
   local codes appear in your TOML file — any unmapped local code stops
   conversion by name ([G-13](docs/GAPS.md#g-13)).

---

## Pull request guidelines

- Keep PRs focused on one topic (one rule, one adapter slice, one board feature,
  or a set of related gap updates).
- Make sure `cargo fmt`, `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `cargo doc --locked --workspace --no-deps`, and `cargo test --locked --workspace`
  all pass locally before requesting review.
- Include the commands you ran and their observed output/limits in the PR
  description.

## License

By contributing to Seamline, you agree that your contributions will be dual-licensed
under **MIT OR Apache-2.0**, matching the repository's existing licenses
([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
