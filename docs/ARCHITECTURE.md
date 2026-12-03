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
            v  (source-specific payload: webhook trigger + REST snapshot, JSON, export)
      Source Adapter  ->  seamline-map (SourceIncident + Mapping v1)
            |
            v  (EIDO JSON, NENA-STA-021.1b — the only format across the seam)
      seamline-check  (OpenAPI schema + 28 rules + 35-defect self-test)
            |
            v  (independent XSD check: scripts/validate-pidf-xsd.sh via libxml2)
      Transport (M2: NENA-STA-024 WebSocket subscribe/notify over mTLS)
            |
            v
      Shared Board (M3: view-only multi-source web view)
```

Only EIDO crosses between systems. Local agency codes travel alongside their
common registry values inside EIDO so nothing local is lost.

## Crate boundaries

### Current workspace (8 crates)

| Crate | Owns | Depends on |
|---|---|---|
| `seamline-eido` | Typed EIDO profile (`model`), validated identifiers (`ids`), RFC 5139/5491 2D & 3D PIDF-LO writer (`pidf`), and Chapter 3 code lists (`registry`, `registry_data`). | `serde`, `time`, `thiserror` |
| `seamline-check` | Independent raw-JSON conformance checker: NENA OpenAPI schema loader (`schema`), 28 text rules (`rules`), and 35-defect self-test (`mutate`). Uses **only** `seamline-eido::registry` static code lists — never `seamline-eido`'s model structs or ID builders (ROADMAP Rule 6). | `seamline-eido` (code lists only), `jsonschema`, `roxmltree`, `serde`, `serde_json`, `serde-saphyr`, `sha2`, `time` |
| `seamline-map` | Reusable source-agnostic translation layer: versioned TOML mapping files (`mapping_version = 1`), `SourceIncident` model (`source`), and collision-checked `to_eido` adapter (`adapter`). Zero dependency on synthetic fixtures. | `seamline-eido`, `toml`, `serde`, `thiserror`, `time` |
| `seamline-sim` | Purely synthetic multi-discipline scenarios (`structure_fire`, `freeway_overpass_crash`, `pinecrest_incidents`) and end-to-end schema integration tests. | `seamline-map`, `time` |
| `seamline-ticketscad` | Real external CAD adapter for unmodified TicketsCAD v4 (`openises/TicketsCAD`): External API v1 client (`client`), constant-time `X-Webhook-Signature-V2` verifier + replay/dedup guard (`webhook`), in-memory assignment/note/user state bridge (`state`), conservative civic/datetime normalizer + `[INCOMPLETE NARRATIVE]` advisory emission (`normalize`), and Axum webhook listener (`server`). Zero dependency on `seamline-sim` or `seamline-check`. | `seamline-map`, `seamline-eido`, `axum`, `reqwest`, `tokio`, `hmac`, `sha2`, `subtle`, `hex`, `serde`, `serde_json`, `time`, `thiserror` |
| `seamline-convey` | NENA-STA-024.1.1-2025 conveyance transport: strict wire framing & conditional validation (`protocol`), mandatory mutual TLS + replaceable test CA generator (`tls`), STA-024 section 3.14 JSONL audit logging (`audit`), incident state store & broadcast bus (`store`), mTLS WebSocket subscribe/notify + REST Retrieval server (`server`), and mTLS subscriber/retrieval client (`client`). | `axum`, `tokio`, `tokio-rustls`, `tokio-tungstenite`, `rustls`, `rcgen`, `reqwest`, `hyper`, `hyper-util`, `x509-parser`, `uuid`, `serde`, `serde_json`, `time`, `thiserror` |
| `seamline-board` | Strictly view-only multi-agency incident board: plain-English NENA common label mapper (`labels`), safe EIDO + PIDF-LO extractor with server-side HTML stripping (`extract`), per-source state + snapshot timeline + staleness tracking (`state`), supervised multi-source mTLS STA-024 subscriber & 30s pulse watchdog (`feed`), read-only Axum HTTP + SSE server (`server`), and embedded zero-CDN CAD console UI (`ui`, `board.html`). | `seamline-convey`, `seamline-check`, `seamline-eido`, `axum`, `futures-util`, `roxmltree`, `serde`, `serde_json`, `time`, `tokio`, `thiserror`, `uuid` |
| `seamline-cli` | Thin `seamline` binary: `sim`, `adapt`, `check`, `demo`, `codes`, `ticketscad (pull \| listen)`, `convey (init-ca \| serve \| publish \| subscribe \| get)`, `board (serve \| demo)`. | `seamline-board`, `seamline-check`, `seamline-convey`, `seamline-eido`, `seamline-map`, `seamline-sim`, `seamline-ticketscad`, `clap`, `anyhow`, `tokio` |

### M1 external source adapter boundary (shipped)

Real CAD integrations live in their own source crate(s), starting with
`seamline-ticketscad` depending on `seamline-map`, never `seamline-sim`:

- **Why hybrid webhook-state + REST-fetch (not pure REST pull):** EIDO is
  always a complete current-state snapshot (`GAPS.md`, G-16). While the initial
  plan assumed TicketsCAD's External API v1 could serve authoritative
  assignments and notes on demand, inspecting and running unmodified TicketsCAD
  v4 revealed a real read/write asymmetry (`GAPS.md`, G-29 through G-31):
  `GET /api/external/v1/incidents/<id>` omits assignments and action notes,
  `assignments.php` and `incident-actions.php` have no `GET` handler, and
  `responder.status_changed` omits `ticket_id` and `responder_id`.
  `seamline-ticketscad` therefore verifies signed webhooks
  (`X-Webhook-Signature-V2`, `X-Webhook-Timestamp`, `X-Webhook-Delivery`, 1 MiB
  pre-parse body cap), maintains per-incident assignment, note and user-ID
  state in `IncidentStore`, fetches fresh `incidents/<id>` and
  `responders/<id>` rows via REST, normalizes into
  `seamline_map::SourceIncident`, and emits EIDO through `seamline_map::to_eido`.
- **No upstream patches:** TicketsCAD v4 runs unmodified in local rootless
  `podman` containers. Every mismatch between TicketsCAD's wire model and NENA
  EIDO is documented in `docs/GAPS.md` (`G-29`–`G-35`).

## Mapping file contract (`mapping_version = 1`)

- Format: human-readable TOML with `mapping_version = 1` required at the top
  and `#[serde(deny_unknown_fields)]` so typos or incompatible future schema
  versions fail loudly on load.
- Every common value (incident types, statuses, priorities, unit types, unit
  statuses, dispositions, ISO 3166-1 alpha-2 country code, agency/element
  domains) is validated when the file is read — never deferred to emission.
- Any local code encountered in an incident that has no entry stops conversion
  and lists every unmapped code by section and value.
- Lookup support: `seamline codes [registry] [--filter <text>]` exposes all 12
  embedded Chapter 3 code lists from the CLI.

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
- **Independent XML Schema validation:** `scripts/validate-pidf-xsd.sh` runs
  `xmllint --nonet --schema` against fetched IETF/IANA/OGC XSDs (`vendor-ietf/`,
  git-ignored) so PIDF-LO conformance rests on an external XSD engine, not
  only Rust XML well-formedness checks.
- **Self-test invariant:** a unit test in `seamline-check` asserts that every
  rule in `rules::ALL` has at least one planted defect in `mutate::MUTATIONS`,
  making ROADMAP Rule 7 machine-enforced.

## Security and trust boundaries (M2 & M3)

Even though Seamline handles only synthetic data during development, the
reference implementation models real operational trust boundaries from the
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
   details, CJI, or unlicensed external schemas enter git history.
