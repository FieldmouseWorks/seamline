# Roadmap

**Status: M0 foundation, M1 live TicketsCAD v4 integration, M2 NENA-STA-024
mTLS transport, and M3 view-only multi-agency board built and verified on
2026-12-03; `SIX` v0.1 protocol spec, Draft 2020-12 schemas, adversarial
conformance suite, Phase 2 Rust runtime (`seamline-six`, `seamline-check::six`,
`seamline-map/six`, `seamline six`), AND Phase 3 pluggable storage/audit/PKI
seams (`seamline-six-sqlite`), conditional incident `SIX -> EIDO` compiler
(`seamline-six-eido`), and Exchange-only `Prefer: wait` long-poll built and
verified on 2026-12-31 (`120/120` default workspace tests, `121/121`
`--all-features` tests including the 13-step dual-backend `FsStore` +
`SqliteStore` acceptance experiment, `23/23` `seamline-six --no-default-features`
tests, 0 Clippy/rustdoc warnings); published under `FieldmouseWorks/seamline`.**
This page owns direction, milestones and decisions; [ARCHITECTURE.md](ARCHITECTURE.md)
owns crate boundaries and contracts; [GAPS.md](GAPS.md) owns the standards
gaps and the choice made in each.

Ordered by risk, not dated.

## Thesis

Dispatch systems from different vendors cannot share an incident without a
custom interface, although a standard for it exists: NENA's Emergency Incident
Data Object (EIDO) and the conveyance standard that moves it. Seamline is an
open reference implementation of those standards, built to find out how far
they go in practice and to write down exactly where they stop.

What it produces, in order of importance:

1. a minimal, free-to-adopt (`MIT OR Apache-2.0`) HTTP/JSON inter-CAD protocol
   (**Seamline Incident Exchange**, `SIX` v0.1) with Draft 2020-12 schemas and
   an adversarial conformance suite, cleanly compiling to NENA EIDO when needed;
2. an independent EIDO and `SIX` v0.1 checker anyone can run via
   `seamline check` and `seamline six check` (human or JSON output for CI/RFPs),
   with the evidence for each rule;
3. a way for an agency to state what its own codes mean, as a plain file;
4. the list of gaps in the standards, each with a choice and its reason;
5. a view-only shared incident board, as the demonstration that it works.

Non-goals: replacing a CAD, handling 911 calls, carrying real incident data or
criminal justice information, CAD to mobile or operational CAD to records (no
universal standard exists, though EIDO/NERIS/NEMSIS/NIBRS touch downstream
reporting), certification claims, and redistributing NENA's material.

## Shape

A **source** is whatever a CAD offers: a webhook + REST interface (shipped for
TicketsCAD v4), synthetic scenarios (`seamline-sim`), or (planned) an existing
export (CSV/XML/SMTP/JSON). An **adapter** reads it and, using that agency's
**mapping file**, emits **EIDO** for NG9-1-1 gateways or policy-projected
**Seamline Incident Exchange (`SIX` v0.1)** observation/roster feeds
(`seamline six adapt`). The **checker** judges any EIDO via `seamline check`
and any `SIX` v0.1 document via `seamline six check` independently of producer
structs. **Transport** moves feeds over explicit TLS 1.3 mutual-TLS HTTPS
(`seamline six serve | push | pull`, direct peering or hosted exchange
conditional `PUT`) or mutual-TLS `NENA-STA-024` WebSockets (`seamline convey`).
The **board** is a replaceable presentation layer subscribing and showing
incidents from several sources in one normalized format. Only documented open
wire formats (`SIX` v0.1 and NENA EIDO) cross between systems.

## Rules that hold

These are true of the code today. A change that breaks one is a change of
direction and goes in Decisions first.

1. Invented data only. Fictional agencies, on the reserved `.example` domain.
2. Only documented open wire formats cross between systems: **Seamline Incident
   Exchange (`SIX` v0.1)** ([spec/](../spec/README.md)) for lightweight
   HTTP/file feeds, and **NENA EIDO (`NENA-STA-021.1b`) / STA-024** for NG9-1-1
   gateways, connected by an explicit conditional compiler contract.
3. Local codes travel beside their common values. Nothing local is lost.
4. An unmapped local code blocks that assertion of equivalence (and blocks
   strict EIDO export when a required common value is missing) and is named
   explicitly. In `SIX` feeds it flags the incident as unmapped rather than
   hiding an active emergency from a neighbor. Nothing is guessed.
5. A common value is checked against its code list whenever it is read or
   built.
6. The checker does not use the code that builds EIDOs.
7. Every rule has a planted defect that proves it fires.
8. A gap or a choice is written in GAPS.md with the code that makes it.
9. NENA's files are fetched, pinned and checksummed. They are never committed.
10. View-only. Nothing here changes an incident in another system.
11. A claim states its evidence and its limit. Numbers come from runs.

## Built, pending dispatcher sign-off

**Step one: foundation, independent validators, multi-discipline scenarios and crate split** (2026-11-30 / 2026-12-03).

- Five-crate workspace (`seamline-eido`, `seamline-check`, `seamline-map`,
  `seamline-sim`, `seamline-cli`) with versioned mapping files
  (`mapping_version = 1`), two fictional agency codebooks
  (`harlow-county-911.toml` and `pinecrest-metro-911.toml`), two six-stage
  scenarios (`structure_fire` and multi-discipline `freeway_overpass_crash`),
  a 28-rule checker with JSON output, CLI code lookup (`seamline codes`), and
  independent XSD validation (`scripts/validate-pidf-xsd.sh`).
- Evidence: all 12 snapshots across both scenarios plus the Pinecrest crash
  snapshot pass NENA's OpenAPI schema and 28 rules (`R1`–`R12`, `S1`–`S16`);
  all 24 emitted PIDF-LO payloads (2D `EPSG::4326`, 3D `EPSG::4979`,
  `<ca:LMK>`, `<ca:LOC>`, cross streets, intersecting streets) validate with 0
  errors under `xmllint` against the authoritative IETF/IANA/OGC XSDs; 35 of
  35 planted defects are reported by the expected check (with a unit test
  enforcing that every rule has a planted defect); 39 tests pass with zero
  Clippy warnings (`-D warnings`).
- Findings: NENA's OpenAPI schema alone catches 5 of 35 planted defects;
  NENA's own `Sample call transfer EIDO.json` fails RFC 4479 XSD validation
  (missing `<dm:deviceID>` inside `<dm:device>`) in addition to using bare
  UUIDs (`S9`).
- Limits: no real receiving CAD/EIDO system has ingested these payloads yet.
  All sources so far are synthetic; M1 tests against an unmodified external
  CAD. The owner's dispatcher review of the mapping files and generated EIDOs
  is still open.

**M1: a source this project did not design — unmodified TicketsCAD v4** (2026-12-03, pending dispatcher sign-off).

- Added `crates/seamline-ticketscad`, `fixtures/mappings/ticketscad-demo.toml`
  (`mapping_version = 1`), and `seamline ticketscad (pull | listen)` CLI
  subcommands.
- Live proof: ran unmodified `openises/TicketsCAD` v4 (`mariadb:11` +
  PHP/Apache) in rootless `podman` containers with zero upstream patches;
  created an incident (`26-0005`, Structure Fire at `418 N Granary St,
  Riverbend, KS` with coordinates and `address_about`), assigned two units
  (`E41`, `M12`), stepped both through `responding -> on_scene -> clear`,
  added an incident note, and closed the incident with disposition `1`
  (`resolved`). Also tested one-shot REST pull (`seamline ticketscad pull`) and
  verified unsigned webhooks receive `401 Unauthorized`.
- Evidence: 12 signed outbound webhooks (`X-Webhook-Signature-V2`, HMAC-SHA256)
  delivered live from container to `seamline ticketscad listen` (`http_status
  200`, `11–48 ms`), emitting 12 EIDO snapshots plus 1 pulled EIDO (13 files
  total). All 13 EIDOs passed `seamline check` (0 OpenAPI schema errors, 0 rule
  failures, 0 warnings); `--self-test` on the closing EIDO detected 34 of 34
  applied planted defects (1 skipped: `R10`, because TicketsCAD is single-org);
  independent `xmllint` XSD validation (`scripts/validate-pidf-xsd.sh`) passed
  all 13 PIDF-LO payloads with 0 failures. Workspace now has 47 passing offline
  tests (including captured verbatim TicketsCAD v4 wire-shape replay and
  signature verification) and zero Clippy warnings (`-D warnings`).
- Findings: real-world integration uncovered 7 concrete external-CAD gaps
  recorded in [GAPS.md](GAPS.md) (`G-29`–`G-35`), most notably External API v1
  read/write asymmetry (assignments and notes have no `GET` endpoint), 120-byte
  byte-oriented `note_preview` truncation on API notes and completely absent
  note text on Web UI notes, `responder.status_changed` overloading `target_id`
  with `assign_id` while omitting `ticket_id`/`responder_id`, and mixed UTC vs.
  timezone-less local wall-clock timestamps inside the same webhook payload.
- Limits: because TicketsCAD External API v1 has no `GET` for assignments or
  notes, an adapter restart mid-incident loses pre-existing unit assignments
  and action notes; fixed `--source-offset` does not automatically track DST
  transitions; free-text street parsing is conservative US-only; no real
  receiving EIDO consumer has ingested these EIDOs yet (M2/M3).

**M2: moving EIDOs between systems — NENA-STA-024.1.1-2025 over mutual TLS** (2026-12-03, pending owner sign-off).

- Read all 86 pages of ANSI-approved `NENA-STA-024.1.1-2025` plus the two
  official NENA911 OpenAPI repos (`WebSocket-Subscribe-Notify` v1.1 at
  `518ad6c`, `EIDO-Conveyance-Incident-Data-API` v1.0.1 at `20f2994`); pinned
  and checksum-verified both schemas in `scripts/fetch-nena-schema.sh` (never
  committed) and recorded 6 spec gaps/contradictions in [GAPS.md](GAPS.md)
  (`G-37`–`G-42`).
- Added `crates/seamline-convey` and `seamline convey (init-ca | serve |
  publish | subscribe | get)` implementing STA-024 WebSocket subscribe/notify
  (`emergency-ent1.1` / `1.0`), `/IncidentData/v1/incidents/{id}`,
  `/IncidentData/Versions`, mandatory mutual TLS with replaceable PEM CA/cert
  files, pre-parse framing size caps (`64 KiB` subscribe / `10 MiB` EIDO),
  `minRate` keep-alives, `maxRate` coalescing (with immediate Close flush +
  `terminate`), `413` batch splitting, `501` on unsupported push commands,
  `406` on `qualFilter` (no `m4`/`expr` execution), and STA-024 section 3.14
  JSONL audit logging with verified X.509 peer identities.
- Live multi-process proof: generated local test CA + server/client certs
  (`seamline convey init-ca`), ran four separate OS processes (`serve`,
  `subscribe`, `publish`, `get`) over mTLS, streamed both the multi-discipline
  Harlow overpass crash (`M2026-008801`) and the M1 live TicketsCAD v4
  structure fire (`26-0005`) across one mTLS WebSocket (`emergency-ent1.1`)
  using STA-024's two-level `"new"` + auto-`"single"` subscription workflow.
- Evidence: all **12** received/retrieved EIDO files passed `seamline check`
  (0 OpenAPI schema errors, 0 rule failures, 0 warnings) and `xmllint` XSD
  validation (**19/19** PIDF-LO payloads, 0 failures); unauthenticated clients
  without a CA-signed certificate failed the TLS handshake; all **9** core
  STA-024 message types validate against pinned `vendor-nena/sta024-websocket.yaml`;
  audit trail recorded **32** STA-024 section 3.14 events attributed to mTLS
  peer `board.pinecrest911.example`; workspace passes **55/55** tests with
  zero Clippy warnings (`-D warnings`).
- Limits: local synthetic test CA (no real NG9-1-1 PCA PKI yet), no S/AL or
  ECRF discovery, no `qualFilter` evaluation (`G-39`), no DRM policy filtering,
  and view-only (no push write commands); no third-party commercial STA-024
  peer has been interoperability-tested yet.

**M3: the view-only shared multi-agency board** (2026-12-03, pending owner sign-off).

- Added `crates/seamline-board` and `seamline board (serve | demo)` subscribing
  concurrently to multiple independent `NENA-STA-024.1.1-2025` mutual-TLS
  notifiers (`emergency-ent1.1` / `1.0`) with automatic subscription renewal,
  exponential-backoff reconnection, a 500ms pulse/staleness watchdog (default
  **30s** silence threshold backed by 10s STA-024 `minRate` keep-alives),
  server-side HTML stripping on untrusted EIDO notes (`G-19`), PIDF-LO civic &
  2D/3D coordinate extraction, per-incident observed snapshot history (`G-23`),
  and a zero-CDN dark-mode CAD console UI pushed over SSE (`/api/events`).
- Implemented every M2 dispatcher requirement: separated **Holding / Pending**
  and **Active** queue bands (plus a **Recently Closed** toggle), plain-English
  NENA common labels by default with an on-demand **Show local codes** toggle,
  the starting columns (Incident #, live Active timer, Beat, Type, Address,
  City, plus Call Status vs. Assigned Units per `G-36`), never auto-merging
  across separate CAD IDs (cross-linking only on exact NENA tracking ID), and
  `INCOMPLETE NARRATIVE` badges fed by `[INCOMPLETE NARRATIVE]` advisory notes
  emitted by `seamline-ticketscad` when notes are truncated or omitted (`G-30`,
  `G-43`).
- Hardened graceful shutdown in both `seamline-convey` (active WebSocket
  sessions close cleanly with `1001`) and `seamline-board` (open browser SSE
  streams terminate immediately on server shutdown).
- Evidence: live multi-process proof (separate OS processes for Harlow County
  911, Pinecrest Metro 911, and `seamline board serve`) plus `seamline board
  demo --drop-pinecrest-after 2` converged Harlow (`STRF`/`MVAI`) and Pinecrest
  ten-codes (`SIG-F`/`10-50I`/`10-97`) into common plain-English terms across
  Holding, Active, and Closed bands; `TCAD-26-0005` surfaced
  `narrative_incomplete = true`; `POST /api/state` returned `405 Method Not
  Allowed`; killing Pinecrest flipped only Pinecrest to `disconnected` /
  `is_stale = true` while preserving its 2 last-known calls and keeping Harlow
  `live`; automated integration tests verified auto-reconnect healing back to
  `live`; all 5 Pinecrest scenario stages pass NENA's pinned OpenAPI schema and
  all 28 rules; full workspace passes **62/62** tests with zero Clippy warnings
  (`-D warnings`).
- Limits: in-memory board state only (a board restart rebuilds active calls
  from each notifier's initial `"new"` snapshot, losing prior observed timeline
  history); no map pin view yet; browser console binds HTTP on loopback by
  default (TLS termination for remote browser consoles left to reverse proxy or
  future hardening); tested against Seamline STA-024 notifiers with synthetic
  agencies rather than live agency CAD feeds.

**SIX v0.1: free-to-adopt open inter-CAD protocol & adversarial conformance suite** (2026-12-31).

- Added `spec/` (`core.md`, `http.md`, `profiles/us-nena.md`,
  `extensions/fleet.md`, `extensions/procurement.md`, and 5 offline JSON Schema
  Draft 2020-12 files under `MIT OR Apache-2.0`), `conformance/` (10 valid, 11
  invalid including a registry-layer negative fixture, and 9 multi-step
  adversarial sequences), primary Rust conformance test suite
  (`crates/seamline-check/tests/six_conformance.rs`), and minimal stdlib Python
  parity smoke script (`scripts/check-six-conformance.py`).
- Fixed six existing workspace issues surfaced during protocol design and
  cross-model review: Holding-queue regression on cleared-while-open calls
  (`seamline-board`), transactional TicketsCAD webhook staging + TTL-bounded
  `pending_assigns` dependency fencing (`seamline-ticketscad`), prefix-free
  injective `Unique::from_local` encoding (`seamline-eido`), isolated
  `StoredResource` handling for STA-021 §2.4 `0`-root fleet EIDOs
  (`seamline-convey`), disposition primacy (`seamline-map`), and over-specific
  mappings + gap corrections (`G-06`, `G-22`, `G-28`, `G-36`, `G-41`, `G-45`).
- Evidence: `cargo test --locked --workspace` passes **73/73** tests (including
  all 6 Rust `six_conformance` tests with Draft 2020-12 + RFC 3339 format
  assertions and overlapping/dependent webhook concurrency tests);
  `python3 scripts/check-six-conformance.py` passes 10 valid / 11 invalid
  rejected / 9 sequences; `seamline demo` passes 35/35 planted defects for both
  `fire` and `overpass`; zero Clippy or rustdoc warnings (`-D warnings`).
- Limits: specification + schemas + fixture tests only; runtime implementation
  followed in Phase 2 below.

**SIX v0.1 Phase 2: Rust runtime, durable receiver/publisher, disclosure policy, and TLS 1.3 HTTPS / Exchange `PUT`** (2026-12-31).

- Added independent raw-JSON validator `seamline_check::six` (embedded offline
  Draft 2020-12 schemas + RFC 3339 format assertions + US NENA/APCO registry
  checks + explicit unverified-registry reporting; zero dependency on
  `seamline-six` structs).
- Added `crates/seamline-six` (`#![forbid(unsafe_code)]`): typed `SIX` v0.1
  wire model (`model`), crash-safe atomic write + `0o600` permissions + parent
  directory `fsync` + named `std::fs::File::lock` (`storage`), publisher-side
  per-recipient `DisclosurePolicy` (`policy`), strict TOML config (`config`),
  durable `PublisherStore` supporting conservative single-snapshot observations
  and explicit complete roster batches + generation reset staging (`publisher`),
  production `ReceiverEngine` with durable checkpoints, three independent
  clocks (`transport`, `source.verifiedAt`, `incident.updatedAt`), detail
  revision binding, suppressed-content scrubbing, and 3-bucket operational
  views (`holding`, `active` with 60m aged-observation default,
  `recently_closed` with 30m default retention) (`receiver`), and feature-gated
  explicit TLS 1.3 mTLS HTTP server (`Direct` & `Exchange` conditional `PUT`),
  bounded streaming `MultiGzDecoder` zip-bomb guard, RFC 9110 strong identity
  vs. gzip `ETag` negotiation, RFC 9457 Problem Details, and `SixClient`
  (`http`).
- Added optional conservative `SourceIncident` + `Mapping v1` -> `SIX` v0.1
  adapter (`seamline-map` `six` feature) and 5 CLI subcommands:
  `seamline six (check | adapt | serve | push | pull)`.
- Evidence: `cargo test --locked --workspace` passes **99/99** tests across all
  9 crates (including all 21 valid/invalid fixtures in `seamline-check`, all 9
  adversarial sequences + restart-between-every-step durability + 3-bucket
  retention + `304` clock isolation in `seamline-six`, concurrent racing `PUT`
  writers, server restart, generation reset + permanent zombie-writer fencing,
  gzip-bomb rejection, direct detail binding, and revoked-certificate denial);
  live multi-process proof (`seamline six adapt` -> `check` -> `serve` ->
  `push --create` -> `push --if-match` -> `pull --identity`) validated with
  external `curl --tlsv1.3` (gzip `200`, weak `If-None-Match` -> `304`,
  explicit TLS 1.2 rejection) and the independent Python smoke verifier; zero
  Clippy or rustdoc warnings (`-D warnings`).
- Limits: conditional `SIX -> EIDO` compiler, `Prefer: wait` long-poll, and
  pluggable storage/audit/PKI seams shipped in Phase 3 below; optional Scoped
  Bearer auth, CSV/XML/SMTP sidecars, Resgrid Core, and `seamline-board` `SIX`
  subscription remain in Phases 4–5 below. CAD-only operational boundary
  (reports, photos, and archival RMS remain out of scope).

**SIX v0.1 Phase 3: pluggable storage/audit/PKI seams, conditional incident `SIX -> EIDO` compiler, and Exchange `Prefer: wait`** (2026-12-31).

- Added synchronous object-safe `Send + Sync` CAS storage contracts in
  `seamline-six` (`ReceiverBackend`, `PublisherBackend`, `PublishedBundleReader`,
  `ExchangeBackend`), crash-safe `FsStore` reference implementation (replacing
  existence pre-checks with direct `NotFound` handling), backend-independent
  durable receiver scrubbing + `DurableReceiver` (persisting watermarks,
  quarantine, and suppression regardless of `ApplyOutcome` and supporting
  mixed-update protective extraction), transactional publisher
  `pending_publication` crash recovery + separate read-only `PublishedBundle`,
  deterministic `sweep(now, policy)` + scoped administrative purges running
  even on `304`-only feeds, and metadata-only fenced exchange tombstones.
- Added external opt-in portability crate `crates/seamline-six-sqlite/`
  (`rusqlite` `0.44` bundled, `#![forbid(unsafe_code)]`, depending **only** on
  `seamline-six` with `default-features = false`) implementing every persistence
  and audit trait with WAL + `synchronous=FULL` + versioned migrations,
  recipient-partitioned structured incident queries (`IncidentQuery` over beat,
  unit, city, place name, queue, priority without JSON deserialization),
  transactional deletion of derived indexes on withdrawal/purge, and
  `SqliteAuditSink`. Default `seamline-six` and `seamline-cli` builds compile
  zero SQLite code; selecting `storage.backend = "sqlite"` without
  `--features sqlite` fails loudly with zero fallback.
- Added closed-enum PII-free `AuditSink` / `AuditOutbox` / `AuditManager` /
  `JsonlAuditSink` supporting `best_effort` and bounded `required` modes (`503`
  only on local durability failure or outbox saturation; downstream sink outage
  alone never `503`s; protective revocation, redaction, suppression, quarantine,
  and purge always succeed), plus `rustls` credential resolver injection
  (`ServerCredentials`, `ClientCredentials`, `SixServer::builder`,
  `SixClient::builder`) and atomic live trust/grant reload
  (`ServerReloadHandle`, `ClientReloadHandle`, `SIGHUP` in `serve`, emergency
  `revoke_peer`) invalidating affected keep-alive connections and suspended
  waiters while preserving mandatory TLS 1.3 mTLS.
- Lifted `seamline-eido` PIDF/ID prerequisites (`CivicAddress.country:
  Option<String>`, exact round-trip finite `f64` coordinates, optional
  `<gp:method>`, RFC 4119 `<gp:usage-rules>`, injective `AgentId::unit_role`
  `unit-role-<hex>` and `Unique::from_bytes_hex`, recorded in `G-46` and `G-47`)
  and added slim `crates/seamline-six-eido/` conditional incident compiler
  (`Exact | Projected | Blocked` + `subset_exact`, default `G-08` unit-role
  agent with optional `require_crew_agents`, hard block on missing/empty
  `secondaryUnitStatus`, mandatory independent `seamline_check::check_bytes` +
  loaded pinned schema + 0 warnings + raw-JSON/`roxmltree` reverse-subset
  projector gate, `seamline six eido` CLI, and optional Direct-mode
  `GET /six/v1/feeds/{feed}/incidents/{id}/eido` via `EidoResolver`).
- Added Exchange-only RFC 7240 `Prefer: wait` long-poll
  (`watch::Sender<Arc<ExchangeSlotState>>`, bounded global/feed/peer waiters,
  subscribe-before-inspect, strong `If-Match` before weak `If-None-Match`,
  `Preference-Applied`, auth/epoch recheck on wakeup/timeout), `SixClient`
  per-request wait timeouts, post-fetch transport arrival timestamps in
  `seamline six pull --watch --wait`, managed `adapt`/`push`, and
  `seamline six retention (sweep | purge)`.
- Evidence: `cargo test --locked --workspace` passes **120/120** tests across
  all 11 crates; `cargo test --locked --workspace --all-features` passes
  **121/121** tests including the 13-step dual-backend acceptance experiment
  (`crates/seamline-cli/tests/phase3_acceptance.rs`) proving equivalent
  behavior on both `FsStore` and `SqliteStore` (dual-recipient policy isolation,
  Exchange long-poll wakeup, mid-wait revocation, interrupted-export crash
  recovery, `required` audit outbox saturation `503` + protective-action
  precedence + drain/dedup recovery, `304`-only retention/safety expiry/purge,
  replay/generation fencing, countryless/high-precision/unit-role EIDO
  compilation, blocking matrix, 35/35 planted checker defects, and real
  `xmllint` PIDF-LO XSD validation with 0 failures); `cargo test --locked -p
  seamline-six --no-default-features` passes **23/23** tests;
  `python3 -B scripts/check-six-conformance.py` passes all 30 fixtures; zero
  Clippy (`--workspace` and `-p seamline-cli --features sqlite`) or rustdoc
  warnings (`-D warnings`).
- Limits: `seamline-six-sqlite` is a portability reference with no encryption,
  certification, or forensic-erasure claim; Exchange long-poll is single-node
  process-local `watch` (Direct mode stays `longPoll: false`); Direct-mode file
  watching, native STA-024 ingest, encrypted Postgres/SQLCipher/KMS/SIEM
  deployment drivers, read-only Scoped Bearer, FTS/search APIs, `0`-root fleet
  EIDO, and active-active HA remain deferred to Phases 4–6 below.

## Milestones

Each milestone has one outcome, an exit test that is a command with an
expected result, a list of what it leaves out, and ends with **Reflect**:

- update GAPS.md with everything the milestone found;
- record anything that changed direction under Decisions;
- the owner judges the result as a dispatcher, and that judgement is written
  down;
- confirm or change the next milestone before starting it.

### M0. Review step one

*Outcome:* the owner has run the demo, inspected the mapping files, generated
EIDOs (`out/fire/4-ons.eido.json`, `out/overpass/5-ons.eido.json`), and the
gap list, and corrected what a dispatcher would not accept.
*Exit test:* `cargo run -p seamline-cli -- demo --scenario fire --out out/fire`
and `--scenario overpass --out out/overpass` exit 0 and print `35 of 35
planted defects reported by the expected check`; `cargo test --locked --workspace`
passes all workspace tests; `scripts/validate-pidf-xsd.sh out/*/*.eido.json` reports
0 failures.
*Dispatcher questions:* are the unit status and incident status mappings in
[Harlow County 911](../fixtures/mappings/harlow-county-911.toml) how you
would read them? Is `incidentOwningAgencyIndicator` best placed on the
consolidated dispatch center or the primary jurisdictional agency? Is anything
a neighbor would need to see missing from an EIDO?
*Not in this milestone:* new features.

### M1. A source this project did not design (built 2026-12-03, Reflect open)

*Outcome:* an incident entered through unmodified TicketsCAD v4 running in
local `podman` containers triggers `seamline-ticketscad` (verified
`X-Webhook-Signature-V2` webhook + External API v1 REST fetch ->
`seamline-map`), emitting EIDOs that pass `seamline check` and
`scripts/validate-pidf-xsd.sh`.
*Exit test (run 2026-12-03):* `seamline ticketscad listen --bind 0.0.0.0:18082
--source-offset -05:00 --out out/ticketscad --stop-after-close` against
unmodified TicketsCAD v4 in `podman` emitted 12 lifecycle EIDOs (plus 1
`seamline ticketscad pull` EIDO); all 13 passed `seamline check` (0 schema
errors, 0 rule failures, 0 warnings) and `scripts/validate-pidf-xsd.sh` (13/13
valid, 0 failures); `cargo test --workspace` passes 47/47 offline tests
including captured wire replay; every mismatch is recorded in `GAPS.md`
(`G-29`–`G-35`).
*Dispatcher Reflect judgement (2026-12-03):*
- **Off-incident unit status vs. incident status:** units hold operational
  statuses independent of any incident (available in quarters, available on
  radio, out-of-service mechanical, training, etc.), which should not be
  conflated with an incident's lifecycle stage. Recorded as `G-36` in
  [GAPS.md](GAPS.md); on the M3 incident board, each call row will show its own
  incident status alongside the statuses of its assigned units without erasing
  that distinction.
- **Truncated / missing narratives (`G-30`):** always prefer the complete
  narrative when the source CAD provides it; where an upstream CAD truncates or
  omits notes with no API workaround, the M3 board must display an explicit
  badge/note warning that the narrative may be incomplete.
- **Next milestone confirmation:** awaiting go-ahead for **M2 (Moving EIDOs
  between systems via NENA-STA-024)**.
*Not in this milestone:* transport, the board, patches to TicketsCAD.

### M2. Moving EIDOs between systems (`NENA-STA-024.1.1-2025`, built 2026-12-03, Reflect open)

*Outcome:* one process (`seamline convey serve`) publishes EIDO updates over
mutual-TLS WebSockets (`wss://`, subprotocol `emergency-ent1.1` / `1.0`) and
the STA-024 Retrieval Service (`/IncidentData/v1/incidents/{id}`,
`/IncidentData/Versions`), and a second process (`seamline convey subscribe`)
subscribes, receives, validates, and acknowledges (`eventResponse`) every EIDO
using the exact JSON messages NENA-STA-024 defines.
*Exit test (run 2026-12-03):* `seamline convey init-ca --out out/m2-pki` +
four separate OS processes (`serve`, `subscribe --min-rate 2 --stop-after 11`,
`publish` of Harlow Overpass + M1 TicketsCAD v4 EIDOs, and `get`) over mTLS
delivered 11 streamed EIDOs + 1 retrieved EIDO (12 files total); all 12 passed
`seamline check` (0 schema errors, 0 rule failures, 0 warnings) and
`scripts/validate-pidf-xsd.sh` (19/19 PIDF-LOs valid, 0 failures); `cargo test
--workspace` passes 55/55 tests (including missing/untrusted cert rejection,
bad subprotocol rejection, >64 KiB frame rejection, `minRate`/`maxRate`, `413`
split, `406` on `qualFilter`, `501` on push write, expiry + socket close, and
pinned `sta024-websocket.yaml` schema conformance).
*Dispatcher Reflect judgement (2026-12-03):*
- **Separate Holding vs. Active queues:** never lump Holding/Pending (unassigned)
  and Active calls together in one list; keep Holding in its own band at the top,
  Active below it, and Closed calls under a separate Recently Closed toggle.
- **Common labels by default, local typecodes optional:** render NENA common
  plain-English labels by default on the main row, with a toggle to reveal the
  neighbor's local CAD typecode/status code when needed (and always in the detail
  panel).
- **30-second stale-feed threshold:** treat a source missing its pulse for 30s
  (or dropping its WebSocket) as stale — keep last-known calls visible with an
  unmistakable stale/feed-lost banner and timer rather than silently hiding or
  freezing them.
- **Never auto-guess merges:** keep one row per CAD incident (linking only on an
  exact NENA tracking ID match) with Agency and Discipline (Police / Fire / EMS)
  filters.
- **Starting columns:** Incident #, Time Active, Beat, Type (common label +
  optional local code), Address, City, plus Call Status vs. Assigned Units
  (`G-36`) and Incomplete Narrative badge (`G-30`, `G-43`).
*Not in this milestone:* push write commands (`requestForService`,
`resourceMessage`, `requestAwareness`, `cancelRequest`), S/AL or ECRF
discovery, DRM policy engine, the M3 web board.

### M3. The board (built 2026-12-03, Reflect open)

*Outcome:* a strictly view-only browser console (`seamline board serve` and
`seamline board demo`) subscribing to two or more independent `NENA-STA-024`
mTLS notifiers, showing Holding and Active incidents in separate bands in common
plain-English terms (with optional local-code reveal, Incident # / Active timer
/ Beat / Type / Address / City columns, separate call status vs. assigned unit
statuses, and incomplete-narrative badges), and flagging any source that misses
its pulse past 30s (configurable) or disconnects as stale while preserving its
last known calls.
*Exit test (run 2026-12-03):* multi-process mTLS proof + `seamline board demo
--drop-pinecrest-after 2` + `cargo test --workspace` (62/62 passing, 0 Clippy
warnings) verified two independent STA-024 sources (Harlow County 911 /
TicketsCAD + Pinecrest Metro 911 ten-codes) converging to common terms across
separate Holding/Active/Closed bands, `INCOMPLETE NARRATIVE` badge delivery,
`405` rejection on write methods, isolated stale-feed flagging with last-known
calls preserved when one source stops, and automatic recovery to `LIVE` on
restart.
*Dispatcher questions:* does it show what you would need of a neighbor's
active and holding incidents? What is missing?
*Not in this milestone:* any control that changes an incident, map view,
push write commands.

## Generalized Phase Roadmap (living plan)

This is the editable multi-phase trajectory for Seamline and `SIX`. Upcoming
phases are directional outlines, **not** locked specs — as we reach each phase,
we adjust priorities, sharpen the design, lock an explicit cut line, implement
deeply rather than broadly, and run a cross-model review before committing.

| Phase | Focus | Status |
|---|---|---|
| **Phase 1** | `SIX` v0.1 protocol spec, Draft 2020-12 schemas, adversarial conformance suite | **Shipped** (`3850fa5`, 2026-12-31) |
| **Phase 2** | `SIX` v0.1 Rust runtime (`seamline-six`), offline validator, disclosure policy, TLS 1.3 mTLS server & exchange `PUT`, CLI | **Shipped** (`f491030`, 2026-12-31) |
| **Phase 3** | Pluggable storage/audit/PKI seams (`seamline-six-sqlite`), conditional incident `SIX -> EIDO` compiler (`seamline-six-eido`), Exchange `Prefer: wait` | **Shipped** (2026-12-31) |
| **Phase 4** | Real-world CAD ingestion, export sidecars, Direct file watching, STA-024 ingest, & deployment storage/KMS/SIEM integrations | **Planned** (adjustable) |
| **Phase 5** | Modular presentation layer (`seamline-board` `SIX` input, search, map), fleet `0`-root EIDO, & optional read-only Scoped Bearer | **Planned** (adjustable) |
| **Phase 6** | Bidirectional inter-agency extensions (`statusInquiry`, requests, linking), multi-instance exchange HA, & open CAD backend skeleton | **Horizon** (requires Rule 10 Decision) |

### Transport split across the phases (why HTTP now does not block real-time later)

Seamline separates its transport-agnostic read-only domain core (`seamline-six`
without the `http` feature: typed models, 3-tier agency semantics, monotonic
revision watermarks, disclosure policy, and safety evaluation) from the wire
protocol used on each hop:

- **Inter-PSAP / inter-CAD federation (Phases 1–4):** `SIX` v0.1 HTTPS
  (`GET`/`ETag`/`PUT`) crosses agency firewalls and commercial CAD sidecars
  with zero sticky connection state. Optional Exchange-only `Prefer: wait`
  long-poll (`spec/http.md §3.2`, shipped in Phase 3; disabled by default so
  unconfigured servers advertise `longPoll: false`, and Direct mode stays
  `longPoll: false`) targets prompt change notification without imposing an
  unmeasured latency guarantee. On reconnect, **complete rosters** converge cleanly to
  current inventory and removals, while **partial/observation feeds** perform
  best-effort reconciliation without fabricating missed closures — preserving
  explicit `stale` and `unknown` states (`spec/core.md §4`). An optional
  incremental SSE/WebSocket stream can layer additively later with snapshot
  fallback on gaps.
- **Intra-agency real-time CAD consoles (Phase 6 horizon):** A live agency
  console handling high-frequency status updates, alert pushes, and AVL ticks
  would use either bidirectional WebSockets or unidirectional SSE paired with
  separate command APIs over that same domain model. Today's `seamline-six`
  core reconciles **read-only projections** (useful for initial boot and
  read-side recovery after reconnect); write-side command acknowledgment,
  deduplication, conflict resolution, and terminal command recovery semantics
  are explicitly deferred to Phase 6.

### Phase 1 — `SIX` v0.1 Protocol, Schemas & Conformance Suite *(Shipped)*

- Delivered `spec/` (`MIT OR Apache-2.0`), 5 offline Draft 2020-12 schemas,
  `conformance/` (10 valid, 11 invalid, 9 multi-step adversarial sequences),
  Rust + minimal Python parity checks, and foundational workspace fixes.

### Phase 2 — `SIX` v0.1 Rust Runtime, Policy & TLS 1.3 Exchange *(Shipped)*

- Delivered independent validator `seamline-check::six`, `seamline-six` safe
  Rust runtime (typed model, crash-safe atomic storage, per-recipient
  `DisclosurePolicy`, durable observation/roster `PublisherStore`, 3-bucket
  `ReceiverEngine` with 30m closed retention / 60m observation aging defaults,
  explicit TLS 1.3 mTLS direct server + conditional `PUT` hosted exchange, and
  client), conservative `seamline-map` `six` adapter, and `seamline six
  (check | adapt | serve | push | pull)`.

### Phase 3 — Pluggable Storage/Audit/PKI Seams, Conditional Incident EIDO, & Exchange Long-Poll *(Shipped)*

*Goal:* prove an agency can replace Seamline's persistence, audit pipeline, and
TLS/PKI credentials without altering reconciliation or disclosure behavior —
and prove one authorized `SIX` incident can cross into valid NENA EIDO 1.0 +
PIDF-LO without inventing operational facts.

*Locked scope:*
- Synchronous, object-safe `Send + Sync` CAS storage traits in `seamline-six`
  (`ReceiverBackend`, `PublisherBackend`, `ExchangeBackend`), keeping
  crash-safe `FsStore` as the default backend and shipping an external opt-in
  portability reference crate `crates/seamline-six-sqlite/` (`rusqlite`
  bundled, `#![forbid(unsafe_code)]`, depending only on `seamline-six` with
  default features disabled) proving transactions, CAS conflict handling,
  atomic purge, pending-publication recovery, and recipient-partitioned
  structured indexing (`queue`, `priority`, `placeName`, `city`, `beat`, units)
  for Phase 5 search (no encryption or compliance claim on SQLite itself).
- Explicit deterministic retention `sweep(now, policy)` and administrative
  `purge` (`seamline six retention sweep|purge`), running even on quiet
  `304`-only feeds, plus exchange tombstone fencing after payload expiry.
- Closed-enum `AuditSink` + transactional `AuditOutbox` (zero narratives,
  addresses, callsigns, raw numbers, URLs, or secrets) with `best_effort` and
  `required` modes; `required` queues into a bounded local durable outbox
  (refusing protected reads/writes with `503` only on local durability failure
  or saturation, while revocation, redaction, quarantine, and purge always
  take effect immediately).
- Builder-based `rustls` credential resolver injection (`ResolvesServerCert`,
  `ResolvesClientCert` / `SigningKey`) and atomic live trust/grant reload
  (`SIGHUP` in `serve`) invalidating affected keep-alive connections and
  suspended waiters. Mandatory TLS 1.3 mTLS remains enforced.
- Slim `crates/seamline-six-eido/` conditional incident compiler (after lifting
  `seamline-eido::pidf` optional country, round-trip-safe float formatting,
  optional `<gp:method>`, and `<gp:usage-rules>` + adding injective
  `unit-role-<hex>` `AgentId` construction): whole-document `Exact | Projected
  | Blocked` paired with `subset_exact: bool`, default `G-08` unit-level role
  agent (optional `require_crew_agents = true` strict mode), hard block on
  missing/empty `secondaryUnitStatus`, reverse-subset projector, `seamline six
  eido` CLI, and optional Direct-mode `GET /six/v1/feeds/{feed}/incidents/{id}/eido`
  (disabled by default, read-only, explicit EIDO grant).
- Exchange-only `Prefer: wait` long-poll (`RFC 7240 §4.3`, per-feed `watch`
  notifier, bounded global/feed/peer waiters, auth recheck on wakeup,
  `Preference-Applied`) + `SixClient` / `pull --watch --wait` timeout and
  post-fetch timestamp fixes. Direct mode stays `longPoll: false`.

*Explicit deferrals (homed in Phases 4–6 below):* Direct-mode file watching,
native STA-024 ingest, production Postgres/SQLCipher/KMS/HSM/SIEM adapters,
read-only Scoped Bearer tokens, FTS/search query APIs, non-incident `0`-root
fleet EIDO compilation, and multi-instance active-active exchange coordination.
JWT issuance and identity-provider hosting remain outside the reference runtime.

*Boundaries:* stays view-only, mTLS-only, and CAD-scoped (reports, photos, and
archival RMS remain outside scope).

### Phase 4 — Real-World CAD Ingestion, Export Sidecars, & Deployment Integrations *(Planned — TBD)*

*Goal:* let agencies publish honest, policy-projected `SIX` feeds from existing
CADs without needing vendor SDKs or proprietary NDAs, and attach real
deployment storage/security backends against concrete agency requirements.

*Candidate scope (adjust before starting):*
- Export sidecars watching/polling existing CAD outputs (CSV, XML, JSON, or
  SMTP exports -> `seamline-map` -> `SIX` observation or explicit roster feeds),
  plus Direct-mode file watching & change detection with atomic replacement and
  publication validation.
- Direct `SIX` emission from `seamline-ticketscad` alongside EIDO, plus native
  STA-024 ingestion into `SIX` preserving authoritative native EIDO bytes and
  PIDF-LO `<gp:usage-rules>` restrictions.
- A second unmodified open-source external CAD integration (e.g., Resgrid Core)
  to prove adapter portability across independent data models.
- Concrete agency deployment integrations built on Phase 3's seams: encrypted
  PostgreSQL (e.g. `sqlx`) and/or SQLCipher storage backends, deployment KMS/HSM
  `rustls` resolvers, and external SIEM outbox shippers selected against real
  agency requirements.
- Mapping ergonomics for complex consolidated centers (multiple fire and law
  agencies under one PSAP, overlapping beats/`dispatchGroup`s, 3D
  grade-separated jurisdictional boundaries, verbatim field-override locations
  without fabricated `civic`/`point`/`servingAgencies`, and never inferring
  serving jurisdiction from postal `civic.city`).

### Phase 5 — Modular Presentation Layer, Fast Operational Search, & Web/Fleet Interop *(Planned — TBD)*

*Goal:* keep presentation decoupled from protocol/storage while providing a
fast, agency-tailorable operational view, search experience, and fleet/web
interoperability where demonstrated consumers need them.

*Candidate scope (adjust before starting):*
- `seamline-board` consuming `SIX` v0.1 feeds natively alongside STA-024
  (Holding / Active / Recently Closed bands, Home Agency & Home Units filters,
  off-incident Fleet Readiness view, attributed/expiring scene-security display
  with no unsafe green shortcuts).
- Fast, modern Google-style full-text and structured search APIs & ranking
  across live and retained CAD calls (backed by Phase 3's pluggable
  storage/index seam — supporting address, common place, unit, explicitly
  authorized narrative indexing, retention-aware index deletion, offline search,
  and area queries such as `beat` or distinct reporting/map boxes wherever
  authorized source or local index metadata supplies them, without conflating
  beats with reporting boxes; CAD call records only, never RMS).
- Non-incident `0`-root fleet EIDO compilation (`NENA-STA-021 §2.4`) and
  STA-024 fleet interoperability keyed by issuing agency and resource identity.
- Optional read-only Scoped Bearer compatibility (`spec/http.md §5.2`,
  short-lived audience- and feed-scoped credentials over TLS 1.3 for a
  demonstrated web/cloud consumer; `PUT` and generation resets stay strictly
  mTLS-only).
- Modular, configurable view presets (columns, filters, local-vs-common toggles,
  agency groupings) so centers can tailor screens without forking the backend.
- Optional offline-capable, vendor-neutral map view (open vector/tile stack
  such as MapLibre + PMTiles/GeoJSON/GeoPackage — no proprietary map API
  lock-in) honoring 2D/3D coordinates, `placeName`, uncertainty rings, staging
  locations, and unit AVL pins (`FleetResource.point`, distinguishing fresh,
  stale, and age-unknown positions via `point.observedAt` independently of feed
  freshness) — displaying overridden free-text locations verbatim in the call
  list without noisy clutter, omitting a pin when `point` is absent, and never
  silently auto-geocoding another agency's unverified text.

### Phase 6 — Coordination Extensions, Active-Active Scale, & Open CAD Backend Skeleton *(Horizon — TBD)*

*Goal:* extend the proven read-only standards core into optional inter-PSAP
coordination, multi-instance exchange scale, and a clean, vendor-neutral
backend skeleton that agencies or open CAD projects can build tailored
operational frontends on top of.

*Candidate scope (adjust before starting):*
- Multi-instance active-active exchange deployment: database-wide fencing and
  coordination, distributed change notification beyond process-local `watch`,
  failover, cross-node audit delivery coordination, and active-active
  acceptance tests.
- Modular `SIX` v0.2+ extensions: explicit cross-CAD incident linking,
  attributed/expiring `statusInquiry` (e.g., scene-security confirmation
  requests), and mutual-aid requests for service / resource sharing.
- Clean command/event API boundary separating agency-tailored dispatch UIs and
  workflows from the standards-driven incident/unit/jurisdiction core so
  compliance or UI changes never force throwing away an entire CAD stack.
- Pluggable, open-format tiered GIS & routing subsystem (`NENA-STA-006.2`
  polygons/centerlines in open spatial formats like PostGIS/GeoPackage/GeoJSON
  + `RFC 5222` LoST/ECRF/LVF concepts — ingesting county exports without
  proprietary map API lock-in):
  1. *Local authoritative layer:* PSAP GIS + a separate local agency overlay
     (common places, mileposts, ramps, 3D overpasses, Fire boxes, PD beats, and
     separate PD reporting/map boxes for area searches & stats) surviving
     county GIS refreshes; drives per-discipline ESB polygon routing (never
     USPS `civic.city`), dynamic `dispatchGroup` console assignment & hot-call
     splitting, PD beat display for unit selection, and **configurable
     per-agency Fire/EMS dispatch strategies** — explicit station-order run
     cards (`call type` apparatus complement + `box` station order honoring
     real road barriers/access, never naive straight-line distance), road-network
     AVL closest-unit dispatch (with configurable home-district/travel
     penalties to prevent units being pulled repeatedly out of their home
     area), or hybrid modes without forcing one model on every agency.
  2. *Coordinate-first, pin-drop, & live AVL workflows:* accept direct
     `lat/lon` (and DMS/USNG) entry or click-to-drop-pin call creation on the
     map (point-in-polygon jurisdiction/beat/box lookup + nearest cross-streets,
     preserving `point.method`), preserve beats and reporting/map boxes as
     distinct first-class searchable area keys, and ingest live unit AVL feeds
     (`point`, `observedAt`, stale-AVL flagging) for map tracking, optional
     road-network AVL routing, and proximity-ranked location search.
  3. *Offline regional buffer:* surrounding county/multi-county GIS and PSAP
     boundary polygons cached locally so out-of-jurisdiction addresses can
     surface **candidate owning PSAPs** offline (even without ANI/ALI/WPH2),
     flagging coverage limits, boundary staleness, and ambiguous/overlapping
     matches explicitly while preserving the unverified transfer path.
  4. *Federated peer aliases (future versioned `SIX` extension):* optional
     cacheable peer-shared common-place / landmark and boundary-hint feeds
     defined under an explicit versioned `SIX` extension contract (Rule 2) with
     sharing policy and provenance — kept strictly separate from local
     authoritative routing layers so peer updates never override local GIS
     authority.
  5. *Never hard-block panicked callers:* forgiving fuzzy GIS search for
     call-taking, non-blocking verbatim override + async geoverification for
     field-initiated stops, and an explicit unverified/transfer capture state
     (with optional clearly labeled non-authoritative lookup strictly for
     finding the right PSAP to transfer to).
- Opt-in, default-withheld restricted compartments (caller/person/vehicle data
  under explicit access policy) and downstream reporting bridges (e.g., NERIS).

*Gate:* Phase 6 capabilities require: (1) independent `SIX` v0.1
implementations proving the read-only baseline first ([spec/README.md](../spec/README.md)),
and (2) explicit entries in **Decisions** before implementation updating
**Rule 10** (view-only boundary) and any affected Thesis **Non-goals**
(replacing a CAD, CAD-to-mobile/MDT, or CAD-to-records / downstream reporting).

## Proof gate

This is more than an experiment when all of these hold:

1. An incident from a CAD this project did not write reaches the board as
   valid EIDO, with no change to that CAD.
2. Two sources with different local codes appear on one screen in common
   terms.
3. Every planted defect is reported by its expected check, and an independent
   checker agrees wherever the two overlap.
4. Someone who has never seen the project runs the demo from the README alone.
5. A working dispatcher says the board shows what they would need, and what is
   missing is written down.
6. Someone who knows the standard has read GAPS.md and confirmed or disputed
   its entries.

## Decisions

| Date | Decision | Where |
|---|---|---|
| 2026-11-30 | EIDO (NENA-STA-021.1b, `eidoVersion` 1.0) is the only format between systems | [GAPS.md](GAPS.md), G-17 |
| 2026-11-30 | View-only before any write path | Rule 10 |
| 2026-11-30 | Rust, for a model the compiler enforces and one file to deploy | `Cargo.toml` |
| 2026-11-30 | Invented data only | Rule 1 |
| 2026-11-30 | An agency's codes are explained in a plain file, not in code | `fixtures/mappings/` |
| 2026-11-30 | An unmapped code refuses the conversion | [GAPS.md](GAPS.md), G-13 |
| 2026-11-30 | NENA's schema is fetched and pinned, never committed | [GAPS.md](GAPS.md), G-01 |
| 2026-11-30 | The schema-dependent tests and CLI fail closed when the schema is absent, unless waived on purpose (`SEAMLINE_SKIP_SCHEMA_TESTS=1` or `--no-schema`) | `nena_schema.rs`, `seamline-cli` |
| 2026-11-30 | M1 (real external CAD source) comes ahead of M2 (transport) and M3 (board); checker + mapping + gap register are primary deliverables | `docs/ROADMAP.md` |
| 2026-11-30 | Every checker rule must have a planted defect in `mutate::MUTATIONS`, enforced by unit test | `crates/seamline-check/src/mutate.rs` |
| 2026-12-03 | Reusable mapping (`mapping_version = 1`) and adapter live in `seamline-map`, separate from synthetic scenarios in `seamline-sim` | `docs/ARCHITECTURE.md` |
| 2026-12-03 | Validate emitted PIDF-LO payloads independently against authoritative IETF/IANA/OGC XSDs via `xmllint` | `scripts/validate-pidf-xsd.sh` |
| 2026-12-03 | Select TicketsCAD v4 over Resgrid Core as the first M1 container source (2 containers + immediate signed webhooks + REST v1 vs. 9-container stack) | M1 candidate evaluation |
| 2026-12-03 | Combine verified webhook state (`IncidentStore`) with External API v1 REST fetches in `seamline-ticketscad` because TicketsCAD omits assignments and notes from `GET /incidents/<id>` | [GAPS.md](GAPS.md), G-29–G-31 |
| 2026-12-03 | Carry full narratives whenever available; show an explicit truncated/incomplete-narrative badge on the M3 board when an upstream CAD cannot supply full notes | [GAPS.md](GAPS.md), G-30 |
| 2026-12-03 | Keep Seamline's current profile incident-scoped and record off-incident fleet unit readiness separately rather than conflating fleet status with incident lifecycle | [GAPS.md](GAPS.md), G-36 |
| 2026-12-03 | Target `NENA-STA-024.1.1-2025` (`emergency-ent1.1` / `1.0` WebSocket subscribe/notify + `/IncidentData/v1` REST retrieval) over real mutual TLS with local replaceable PEM CA/certs; refuse `qualFilter` (`m4`/`expr`) with `406` and push write commands with `501` | [GAPS.md](GAPS.md), G-37–G-42 |
| 2026-12-03 | Separate Holding vs. Active queue bands on the M3 board, default to NENA common plain-English labels (with optional local-code reveal), flag feeds stale after 30s missed pulse while preserving last-known calls, never auto-merge across CAD IDs, and signal incomplete narratives over STA-024 via `[INCOMPLETE NARRATIVE]` advisory notes | [GAPS.md](GAPS.md), G-43–G-44 |
| 2026-12-03 | Dual-license repository and independently authored artifacts under `MIT OR Apache-2.0` | `LICENSE-MIT`, `LICENSE-APACHE` |
| 2026-12-31 | Publish **Seamline Incident Exchange (`SIX` v0.1)** (`MIT OR Apache-2.0`) under `spec/` and `conformance/`: a minimal, read-only, epistemically honest JSON/HTTPS protocol (atomic roster + detail timeline + fleet readiness + two-axis `capture × disclosure` quality + attributed/expiring scene-security reports + 3-tier agency model) with a deterministic conditional compiler to NENA EIDO 1.0 / STA-024 and dual Rust + Python conformance runners (updating Rules 2 & 4) | [spec/README.md](../spec/README.md), [conformance/README.md](../conformance/README.md) |
| 2026-12-31 | Ship Phase 2 Rust `SIX` v0.1 runtime (`seamline-six`, `seamline-check::six`, `seamline-map/six`, `seamline six check\|adapt\|serve\|push\|pull`) with explicit TLS 1.3 mTLS, publisher-side per-recipient `DisclosurePolicy`, durable 3-bucket `ReceiverEngine` (`30m` closed retention / `60m` observation aging defaults), and conditional feed `PUT` on hosted exchange; keep CAD-only boundary (no RMS reports/photos/archival search) and defer conditional EIDO compiler, Bearer, long-poll, and board UI `SIX` integration to Phase 3 | `crates/seamline-six/`, `docs/ARCHITECTURE.md` |
| 2026-12-31 | Supersede the earlier single-bucket Phase 3 deferral with a living 6-phase generalized roadmap: Phase 3 focuses on pluggable storage/compliance/audit/PKI seams, conditional `SIX -> EIDO` gateway compilation, and optional Bearer/`Prefer: wait`; Phase 4 covers CAD ingestion/export sidecars and second open CAD proof; Phase 5 covers modular `seamline-board` `SIX` UI + fast CAD call search; Phase 6 holds bidirectional extensions and open CAD backend seams behind the `spec/README.md` multi-implementation prerequisite and explicit Rule 10 / Non-goal Decisions | `docs/ROADMAP.md` |
| 2026-12-31 | Lock Phase 3 blueprint: separate opt-in `seamline-six-sqlite` external portability crate (`rusqlite` bundled, safe API, zero SQLite build in default `seamline-six`/`seamline-cli`) + slim `seamline-six-eido` incident compiler (`Exact\|Projected\|Blocked` + `subset_exact`, default `G-08` injective `unit-role-<hex>` agent with optional `require_crew_agents`, hard block on missing `secondaryUnitStatus`, optional Direct `/eido` disabled by default) + bounded transactional `AuditOutbox` (`best_effort` vs. `required`, protective actions never blocked) + `rustls` resolver injection/live reload + Exchange-only `Prefer: wait` long-poll; defer Scoped Bearer, Postgres/SQLCipher/KMS/SIEM drivers, Direct file watching, native STA-024 ingest, fleet `0`-root EIDO, and multi-instance HA into Phases 4–6 | `docs/ROADMAP.md`, `spec/profiles/us-nena.md`, [GAPS.md](GAPS.md) G-46–G-47 |

## Open, and the owner's to decide

- **Name.** "Seamline" (and `SIX`) are working names.
- **Outside contact.** Asking NENA what license its schema carries (G-01),
  and whether to show this to the author of the independent test
  specification or to anyone else who knows the standard. Gate item 6 depends
  on it.

## Keeping this current

- A milestone is done when its exit test has run and the result is written
  here, not before.
- New direction goes in Decisions before the code that follows it.
- Finished work moves to a Shipped section with its evidence and its limits.
- A number here comes from a run. If the run changes, the number changes.
