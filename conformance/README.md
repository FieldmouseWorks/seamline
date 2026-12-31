# Seamline Incident Exchange (`SIX`) v0.1 Conformance Suite

**License:** `MIT OR Apache-2.0`
**Data Hygiene:** 100% synthetic incidents and reserved `.example` domains (RFC 2606).

This directory contains independently executable positive, negative, and multi-step adversarial fixtures for **SIX v0.1** ([spec/core.md](../spec/core.md), [spec/http.md](../spec/http.md), [spec/schemas/](../spec/schemas/)).

## Structure

- **`valid/`**: Canonical documents that MUST pass JSON Schema Draft 2020-12 validation (with `format` assertions explicitly enabled) and US-profile registry membership checks when `registries` is declared.
- **`invalid/`**: Malformed, unsafe, or non-registry documents that MUST be rejected by JSON Schema Draft 2020-12 + `format` validation or US-profile registry membership validation (e.g. out-of-range priority `-1`/`11`/string, `"unknown"` mixed with known disciplines, half coordinate pair, positive `reported_secure` missing expiry/attribution, invalid RFC 3339 date-time, missing `units[].active`, contradictory `unmapped`/`common` pairs, unknown common code under declared NENA/APCO registries).
- **`sequences/`**: Multi-step operational & adversarial reconciliation sequences that test behavior JSON Schema alone cannot enforce:
  1. `seq-01-cleared-units-no-holding-regression.json` — Holding → Working → Cleared-while-Open (`open_unassigned`, never regresses to Holding; Home Units stops matching on clear).
  2. `seq-02-equal-timestamps-revision-order.json` — Identical `updatedAt` timestamps ordered strictly by `revision`, stale lower-sequence feed rejected (cannot resurrect closed call even with higher incident revision), duplicate sequence with conflicting payload flagged as protocol error, and `coverage: "partial"` preserving incidents while `coverage: "complete"` drops vanished records from visible roster.
  3. `seq-03-stale-detail-redaction-suppression.json` — Policy redaction bumps `detailRevision` and tightens per-domain `disclosure`; cached sensitive detail MUST be suppressed immediately, an otherwise-authorized delayed `detailRevision: 1` replay after disappearance and omitted `detailRevision` MUST be blocked by the persistent watermark, a newer all-withheld detail MUST invalidate earlier `reported_secure` and fence replay, and independent domains (`notes`, `unitHistory`, `safety`) are enforced separately.
  4. `seq-04-expired-safety-report-becomes-unknown.json` — Requires fresh, verified feed context + matching discipline for `reported_secure`; expired report → `unknown`; stale/unverified feed with unexpired positive report → `unknown`; contradictory reports → `not_secure` + `conflict: true`.
  5. `seq-05-observation-aging-without-closure.json` — Dispatch-only `observations` feed with `closures: "unavailable"` ages without fabricating `closed`.
  6. `seq-06-restart-missing-assignment-history.json` — Adapter restart without durable assignment history reports `units.capture: "unknown"` and `queue: "unknown"` (never silently infers Holding).
  7. `seq-07-two-resources-shared-nonincident-root.json` — Two fleet resources sharing NENA-STA-021 §2.4 non-incident root `0` both survive keyed by `(agency, id)`.
  8. `seq-08-unmapped-code-preserves-incident.json` — Unmapped local incident code keeps the incident visible (`common: null`, `unmapped: true`) while flagging strict EIDO export blocked.
  9. `seq-09-unknown-critical-extension-rejected.json` — Feed/incident/detail carrying an unrecognized `criticalExtensions[]` entry MUST be rejected/quarantined (suppressing cached safety/detail state and fencing unsupported detail replay), recovers on a strictly newer supported revision, and ignores delayed stale unsupported revisions without re-quarantining recovered incidents.

## Running the Conformance Suite

Verified by the primary Rust runner plus a minimal stdlib parity smoke check:

```bash
# 1. Primary Rust independent Draft 2020-12 + registry validator and production ReceiverEngine sequences:
cargo test --locked -p seamline-check -p seamline-six

# 2. Standalone CLI validator (zero external schemas required; accepts '-' for stdin):
cargo run --locked -p seamline-cli -- six check conformance/valid/*.json --format json

# 3. Minimal zero-dependency Python 3 parity smoke check:
python3 scripts/check-six-conformance.py
```
