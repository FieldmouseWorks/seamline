# Architecture

This document describes how Seamline is structured today, where the boundaries
sit between crates, and the structural contracts planned for M1–M3 before code
for those milestones is written. Direction and milestones live in
[ROADMAP.md](ROADMAP.md); standards gaps and choices live in
[GAPS.md](GAPS.md).

## Data flow

```text
  External CAD / Simulator
            |
            v  (source-specific payload: JSON, webhook, REST, export)
      Source Adapter  +  Agency Mapping File (TOML)
            |
            v  (EIDO JSON, NENA-STA-021.1b — the only format across the seam)
      seamline-check  (OpenAPI schema + 28 rules + mutation self-test)
            |
            v  (M2: NENA-STA-024 WebSocket subscribe/notify over mTLS)
      Shared Board    (M3: view-only multi-source web view)
```

Only EIDO crosses between systems. Local agency codes travel alongside their
common registry values inside EIDO so nothing local is lost.

## Crate boundaries

### Current workspace (M0)

| Crate | Owns | Depends on |
|---|---|---|
| `seamline-eido` | Typed EIDO profile (`model`), validated identifiers (`ids`), PIDF-LO writer (`pidf`), and Chapter 3 code lists (`registry`, `registry_data`). | `serde`, `time`, `thiserror` |
| `seamline-check` | Independent raw-JSON conformance checker: NENA OpenAPI schema loader (`schema`), 28 text rules (`rules`), and mutation self-test (`mutate`). Uses **only** `seamline-eido::registry` static code lists — never `seamline-eido`'s model structs or ID builders (ROADMAP Rule 6). | `seamline-eido` (code lists only), `jsonschema`, `roxmltree`, `serde-saphyr`, `sha2`, `time` |
| `seamline-sim` | Currently holds both the fictional incident generator (`scenario`, `local`) and the TOML mapping/adapter (`mapping`, `adapter`). | `seamline-eido`, `toml`, `serde`, `time` |
| `seamline-cli` | The `seamline` binary: `sim`, `adapt`, `check`, `demo`, `codes`. | `seamline-check`, `seamline-eido`, `seamline-sim`, `clap`, `anyhow` |

### Planned M1 split (before adding a real CAD adapter)

Before implementing the first external CAD adapter in M1, split reusable
mapping and normalized-source primitives out of `seamline-sim`:

- **`seamline-map`** (or `seamline-adapt`): reusable TOML mapping file loader,
  common normalized incident/location/unit structs, and the `to_eido` adapter
  with deterministic collision-checked ID derivation.
- **`seamline-sim`**: purely synthetic fixtures and repeatable scenario
  generators (`structure_fire`, plus a second fictional agency with distinct
  local codes).
- **Source adapter crate(s)** (e.g. `seamline-ticketscad` or `seamline-resgrid`):
  translate one external CAD's native webhooks/REST payloads into the
  normalized incident shape (or directly to `seamline-eido` types) and apply
  an agency's mapping file without patching the upstream CAD.

This prevents every real source adapter from depending on synthetic test
scenarios.

## Mapping file contract

- Format: human-readable TOML with `#[serde(deny_unknown_fields)]` so typos in
  section or key names fail loudly on load.
- Every common value (incident types, statuses, priorities, unit types, unit
  statuses, dispositions, ISO 3166-1 alpha-2 country code, agency/element
  domains) is validated against its registry or syntax rule when the file is
  read — never deferred to runtime emission.
- Any local code encountered in an incident that has no entry in the mapping
  file stops conversion and lists every unmapped code by section and value.
- Lookup support: `seamline codes [registry] [--filter <text>]` exposes all
  embedded Chapter 3 code lists from the CLI so mapping authors can check valid
  common values without reading Rust source files.
- Future evolution (M1+): add an explicit `mapping_version = 1` header once a
  second real source confirms what optional fields (e.g. default coordinate
  method, address normalization rules, fallback/ignore lists) real centers need.

## Checker contract (`seamline check`)

The checker is deliverable #1 (usable by agencies in RFPs and by vendors in
CI):

- **Fail-closed schema validation:** `seamline check` requires NENA's fetched
  `openapi.yaml` (via default `vendor-nena/openapi.yaml` or `--schema <path>`)
  and exits with code `2` if absent, unless the caller explicitly opts into
  rules-only checking with `--no-schema`.
- **Exit codes:** `0` = passed, `1` = EIDO failed validation (or self-test
  missed a planted defect), `2` = operational/input error (missing file, bad
  JSON, missing schema).
- **Machine-readable output:** `seamline check --format json` emits a single
  JSON object on stdout containing schema identity (`path`, `sha256`,
  `external_references_skipped`), overall `passed`, and per-file `bytes`,
  `passed`, `report` (`schema_errors` + `rules`), and optional `self_test`
  outcomes. No human banners are printed to stdout in JSON mode.
- **Wire size accuracy:** `check_bytes` checks the exact input byte length
  against STA-024's 10 MiB limit (`R12`), rather than compact re-serialized
  JSON.
- **Self-test invariant:** a unit test in `seamline-check` asserts that every
  rule in `rules::ALL` has at least one planted defect in `mutate::MUTATIONS`,
  making ROADMAP Rule 7 machine-enforced.

## Security and trust boundaries (M2 & M3)

Even though Seamline handles only synthetic data during development, the
reference implementation must model real operational trust boundaries from the
start:

1. **Pre-parse size limits (M2):** enforce the 10 MiB EIDO cap (and STA-024's
   64 KiB subscription request cap) on the transport framing layer *before*
   buffering or handing bytes to JSON/XML parsers.
2. **Untrusted HTML notes (M3):** EIDO carries `notesActionComments` as HTML5
   (`GAPS.md`, G-19). The adapter always escapes plain text into `<p>...</p>`,
   but the M3 board must treat *all* incoming EIDO notes as untrusted and
   either render stripped plain text or pass HTML through a strict allowlist
   sanitizer (no `<script>`, event handlers, `javascript:` URLs, iframes, or
   remote resources).
3. **Transport authentication (M2):** mutual TLS with a project-local test CA
   whose trust store and client certificates are loaded from configuration so
   real NG9-1-1 / PSAP PKI credentials can drop in without code changes
   (`GAPS.md`, G-12).
4. **View-only isolation (M3):** the board holds read-only subscriptions and
   exposes no write endpoints that mutate incidents in upstream CADs.
5. **Repository hygiene:** no real agency names, real CAD exports, employer
   details, CJI, or unlicensed NENA schema files enter git history.
