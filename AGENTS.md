# AGENTS.md

Slim map of the Seamline repository for coding agents and contributors. Read
linked files on demand rather than assuming defaults.

## Where things live

| Path | Owns |
|---|---|
| `spec/README.md` | `SIX` v0.1 protocol index (`core.md`, `http.md`, `profiles/us-nena.md`, `extensions/`, Draft 2020-12 `schemas/`) |
| `conformance/README.md` | Adversarial `SIX` v0.1 fixtures (`valid/`, `invalid/`, `sequences/`) |
| `crates/seamline-eido/` | Typed EIDO 1.0 model, injective IDs (`ids.rs`, `unit-role-<hex>`), RFC 5139/5491/4119 PIDF-LO XML writer, static Chapter 3 code lists |
| `crates/seamline-check/` | Independent raw-JSON EIDO checker (28 rules + 35-defect self-test) and independent `SIX` v0.1 validator (`src/six.rs`, `tests/six_conformance.rs`) |
| `crates/seamline-six/` | `SIX` v0.1 runtime: typed wire model, CAS storage contracts (`FsStore`), retention sweeps/purges, closed-enum `AuditOutbox`, `DisclosurePolicy`, `PublisherStore`, `ReceiverEngine`, `EidoResolver` contract, and TLS 1.3 mTLS HTTP server/exchange `PUT`/Exchange `Prefer: wait`/PKI reload (`http` feature) |
| `crates/seamline-six-sqlite/` | External opt-in SQLite portability crate (`rusqlite` bundled, depends only on `seamline-six` with default features off): transactional CAS backends, recipient-partitioned structured indexing, and `SqliteAuditSink` |
| `crates/seamline-six-eido/` | Conditional incident `SIX -> EIDO` compiler (`Exact\|Projected\|Blocked` + `subset_exact`), agency profiles, reverse-subset projector, independent `seamline-check` gate, and Direct `/eido` resolver |
| `crates/seamline-map/` | Versioned agency TOML mappings (`mapping_version = 1`), `SourceIncident`, `to_eido` adapter, optional conservative `SIX` adapter (`six` feature) |
| `crates/seamline-sim/` | Synthetic multi-discipline scenarios and NENA OpenAPI schema integration tests |
| `crates/seamline-ticketscad/` | Unmodified TicketsCAD v4 adapter (HMAC-SHA256 webhooks + External API v1 + state bridge) |
| `crates/seamline-convey/` | NENA-STA-024.1.1-2025 mTLS WebSocket subscribe/notify, `/IncidentData/v1`, isolated `0`-root resource storage |
| `crates/seamline-board/` | Strictly view-only multi-agency CAD console (Holding/Active/Closed bands, stale detection, SSE UI) |
| `crates/seamline-cli/` | `seamline` CLI (`sim`, `adapt`, `check`, `demo`, `codes`, `ticketscad`, `convey`, `board`, `six [check\|adapt\|serve\|push\|pull\|eido\|retention]`; opt-in `--features sqlite`) |
| `fixtures/mappings/` | Fictional `.example` agency TOML codebooks (`harlow-county-911`, `pinecrest-metro-911`, `ticketscad-demo`) |
| `scripts/` | `fetch-nena-schema.sh` (pinned/checksummed), `validate-pidf-xsd.sh` (`xmllint`), `check-six-conformance.py` (stdlib parity smoke) |
| `docs/ROADMAP.md` | Direction, rules that hold, milestone evidence/limits, architectural Decisions log |
| `docs/GAPS.md` | Standards & CAD gap register (`G-01`–`G-47`) with evidence and choices |
| `docs/ARCHITECTURE.md` | Crate dependency boundaries, CLI contracts, and security trust boundaries |
| `CONTRIBUTING.md` | Recipes for adding checker rules, CAD adapters, and fictional mappings |
| `SECURITY.md` | Security trust boundaries and private vulnerability reporting |

## Non-negotiable boundaries

Full rules live in `docs/ROADMAP.md` (*Rules that hold*):

- **Invented data only:** `.example` domains (RFC 2606) exclusively; never real agencies, vendor NDA details, live calls, PII, or CJI.
- **Never commit external schemas:** `vendor-nena/` (pinned and SHA-256 verified by `scripts/fetch-nena-schema.sh`) and `vendor-ietf/` (fetched on demand by `scripts/validate-pidf-xsd.sh`) stay git-ignored (`docs/GAPS.md`, G-01, G-37).
- **Rust-first, `#![forbid(unsafe_code)]`:** Real libraries, adapters, and tooling belong in safe Rust crates; keep `scripts/check-six-conformance.py` minimal.
- **Checker independence:** `seamline-check` imports only `seamline-eido::registry` static code lists — never `seamline-eido` model structs/ID builders or `seamline-six` structs.
- **Planted defects & gap log:** Every EIDO rule needs a planted defect in `crates/seamline-check/src/mutate.rs`; every standards/CAD mismatch goes in `docs/GAPS.md`.
- **View-only boundary:** No endpoints mutating upstream CADs without a prior entry in `docs/ROADMAP.md` (*Decisions*).
- **Docs match runs:** Update `README.md`, `docs/ROADMAP.md`, `docs/ARCHITECTURE.md`, and this file when paths, commands, URNs, or measured counts change.

## Verify

```bash
# Offline SIX v0.1 validation, runtime (with and without HTTP), and SQLite parity (no fetched NENA schemas needed):
cargo test --locked -p seamline-six --no-default-features
cargo test --locked -p seamline-check -p seamline-six -p seamline-six-sqlite

# Full workspace & feature matrix (run scripts/fetch-nena-schema.sh --with-sample first):
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p seamline-cli --features sqlite --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
cargo test --locked --workspace
cargo test --locked --workspace --all-features

# Optional external cross-checks:
scripts/validate-pidf-xsd.sh out/fire/*.eido.json out/overpass/*.eido.json
python3 -B scripts/check-six-conformance.py
```
