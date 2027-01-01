# Seamline

[![CI](https://github.com/FieldmouseWorks/seamline/actions/workflows/ci.yml/badge.svg)](https://github.com/FieldmouseWorks/seamline/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)
[![Rust >= 1.97](https://img.shields.io/badge/rust-%3E%3D%201.97%20(2024)-orange.svg)](Cargo.toml)

Two neighboring 911 centers running different CAD vendors usually cannot see
each other's active incidents without an expensive, proprietary interface — even
though national standards already exist: NENA's **Emergency Incident Data
Object** (`NENA-STA-021.1b`) and **EIDO Conveyance** (`NENA-STA-024.1.1-2025`).

**Seamline** tackles that gap from both ends under **`MIT OR Apache-2.0`**:

1. **Seamline Incident Exchange (`SIX` v0.1)** — a small, free-to-adopt HTTP/JSON
   inter-CAD protocol ([spec/](spec/README.md)), offline Draft 2020-12 JSON
   Schemas ([spec/schemas/](spec/schemas/)), RFP acceptance language
   ([spec/extensions/procurement.md](spec/extensions/procurement.md)), and an
   adversarial conformance suite ([conformance/](conformance/README.md)) that
   small/open CADs and existing commercial-CAD export sidecars can adopt without
   86 pages of NG9-1-1 WebSocket machinery or unlicensed vendor schemas.
2. **Open Rust reference implementation of NENA EIDO & STA-024** — independent
   conformance checker, agency code mapper, live external CAD adapter
   (unmodified TicketsCAD v4), mutual-TLS STA-024 transport, and strictly
   view-only multi-agency board — with every standards gap, CAD mismatch, and
   implementation choice written down beside the code in
   [docs/GAPS.md](docs/GAPS.md).

> **Operational boundary:** Reference implementation, not certified for
> production 911 operations. All agencies, people, incidents, and addresses in
> this repository are invented (`.example` domains only). Never feed real
> incident data, PII, or Criminal Justice Information (CJI) into Seamline.

![Seamline view-only multi-agency board showing Harlow County 911 and Pinecrest Metro 911 converging over mTLS NENA-STA-024](docs/assets/board-overview.png)
*Two independent mutual-TLS `NENA-STA-024` feeds (`emergency-ent1.1`) — Harlow County 911 (`STRF`/`MVAI`), Pinecrest Metro 911 ten-codes (`SIG-F`/`10-50I`/`10-97`), and a synthetic reproduction of TicketsCAD v4's observed 120-byte note truncation ([M1 live proof](docs/ROADMAP.md#m1-a-source-this-project-did-not-design-built-2026-12-03-reflect-open)) — converging into common plain-English terms across separate Holding and Active bands.*

> **Work in dispatch or PSAP operations?** Would you trust this screen during a
> mutual-aid call, and what would you need to see before sending units?
> [Share dispatcher feedback](https://github.com/FieldmouseWorks/seamline/issues/new?template=dispatcher-feedback.yml)
> — no Rust or coding required.

---

## Run the board in one command

**Prerequisites:** Rust toolchain `>= 1.97` (edition 2024; `rust-toolchain.toml`
selects `stable`). No external schemas or services are required for the board
demo.

```bash
git clone https://github.com/FieldmouseWorks/seamline.git
cd seamline
cargo run -p seamline-cli -- board demo
```

This generates a local test CA, starts two independent mutual-TLS
`NENA-STA-024` notifiers publishing synthetic incidents from two agencies with
different local codebooks, and serves the dark-mode CAD console on
`http://127.0.0.1:18080`.

Click any call to inspect its narrative, 2D/3D PIDF-LO coordinates, observed
snapshot timeline, and raw EIDO JSON. Press **`L`** to toggle each neighbor's
local CAD codes beside the NENA common labels, **`C`** for recently closed
calls, and **`/`** to filter.

Press `Ctrl-C` to stop, then try live playback — streaming real unit dispatches,
status changes, and closures over the mTLS STA-024 WebSockets every few seconds
so you can watch a call move from **Holding** into **Active** in real time:

```bash
cargo run -p seamline-cli -- board demo --live
```

Or run the fault-injection variant (combinable with `--live`) to drop
Pinecrest's STA-024 notifier after 10 seconds and watch its last-known calls
stay visibly flagged instead of disappearing silently:

```bash
cargo run -p seamline-cli -- board demo --drop-pinecrest-after 10
```

<details>
<summary>Screenshot: live stale-feed / FEED LOST handling when one agency drops</summary>

![Seamline board displaying FEED LOST alert banner and striped stale rows for Pinecrest Metro 911 while Harlow County 911 stays live](docs/assets/board-stale-feed.png)

</details>

### Run the `SIX` v0.1 CLI validator & conformance suite (zero external schemas required)

```bash
cargo run --locked -p seamline-cli -- six check conformance/valid/*.json
cargo test --locked -p seamline-check -p seamline-six
```

<details>
<summary>What a minimal valid SIX v0.1 feed looks like (~35 lines of JSON over HTTPS)</summary>

```json
{
  "version": "0.1",
  "kind": "incidents",
  "publisher": "cad.harlowcounty911.example",
  "agency": "harlowcounty911.example",
  "feed": "pinecrest-fire",
  "generation": "75f68886-2515-4e8d-aeb7-183827dc578c",
  "sequence": 1,
  "publishedAt": "2026-12-03T17:40:05Z",
  "registries": {
    "incidentType": "nena:sta021.1b:3.2",
    "incidentStatus": "nena:sta021.1b:3.3"
  },
  "source": {
    "mode": "roster",
    "closures": "explicit",
    "coverage": "complete",
    "verifiedAt": "2026-12-03T17:40:04Z"
  },
  "incidents": [
    {
      "id": "inc-001",
      "revision": 1,
      "openedAt": "2026-12-03T17:40:00Z",
      "updatedAt": "2026-12-03T17:40:00Z",
      "type": { "local": "STRF", "text": "STRUCTURE FIRE", "common": "FSTRU" },
      "status": { "local": "PND", "common": ["Active"], "queue": "holding" },
      "priority": { "local": "P1", "common": 10 },
      "disciplines": ["fire", "ems"],
      "location": { "text": "418 N Granary St, Riverbend, KS" },
      "units": [],
      "quality": {
        "units": { "capture": "complete", "disclosure": "full" },
        "notes": { "capture": "complete", "disclosure": "full" }
      }
    }
  ]
}
```

That document passes Draft 2020-12 schema and registry checks as-is; pair it
with the complete HTTPS binding (discovery document, TLS 1.3 authentication,
`ETag`, and `Cache-Control` in [spec/http.md](spec/http.md)) — no NENA schema
fetch, WebSocket server, or vendor SDK required.

</details>

### Run the EIDO checker and 35-defect self-test

Requires `curl` and `sha256sum` (or `shasum` on macOS) to fetch NENA's pinned,
SHA-256 verified OpenAPI schemas into git-ignored `vendor-nena/` (NENA's
repositories declare no license — see [G-01](docs/GAPS.md#g-01)):

```bash
scripts/fetch-nena-schema.sh --with-sample
cargo run -p seamline-cli -- demo --scenario overpass --out out/overpass
cargo run -p seamline-cli -- check --format json out/overpass/5-ons.eido.json
cargo test --workspace
```

---

## What we actually found in the standards

Building an end-to-end implementation against an unmodified external CAD
(`openises/TicketsCAD` v4) and all 86 pages of `NENA-STA-024.1.1-2025` produced
**47 documented gaps, ambiguities, CAD mismatches, and implementation choices**
in [docs/GAPS.md](docs/GAPS.md). A few concrete findings:

| Finding | Evidence / Impact | Gap ID |
|---|---|---|
| **NENA's OpenAPI schema catches only 5 of 35 planted defects.** | Misspelled member names, invalid Chapter 3 code-list values, dangling `$ref`s, wrong component targets, and duplicate owning agencies all validate cleanly against the schema alone. `seamline-check` adds 28 text rules and proves every rule fires via a 35-defect self-test. | [G-04](docs/GAPS.md#g-04) |
| **NENA's own sample EIDO fails RFC 4479 XSD validation and uses bare UUIDs.** | Independent `xmllint` validation against IETF/OGC XSDs fails NENA's `Sample call transfer EIDO.json` (missing mandatory `<dm:deviceID>` inside `<dm:device>`), and seven components use bare UUIDs instead of `urn:emergency:uid:eidodatacomponent:...`. | [G-06](docs/GAPS.md#g-06), [G-20](docs/GAPS.md#g-20) |
| **STA-024 specifies subscriber-supplied `m4` filters and POSIX `expr` evaluation (`qualFilter`).** | Section 3.5.1 defines optional subscriber-supplied `m4` macros expanded inside a 911 notifier (explicitly warning implementors to neutralize `m4`'s `syscmd` shell escape). Seamline never executes `m4`/`expr` and refuses `qualFilter` with `406 Not Acceptable`. | [G-39](docs/GAPS.md#g-39) |
| **Published `websocket.yaml` (v1.1) has broken wrapper schemas and typos.** | Outer wrapper schemas omit their wrapper key from `required` (so `{}` matches every `oneOf` branch), v1.1 push schemas misspell `requestAwarenes` / `cancelREequest`, and status `408` is missing from the YAML enum. | [G-37](docs/GAPS.md#g-37) |
| **No `Pending` / `Holding` common incident status exists in STA-021.** | Section 3.3 defines 10 common incident statuses (`Active`, `ResourcesAssigned`, ...) but none for queued unassigned calls — and naive inference from zero active units wrongly reverts cleared-while-open calls back to Holding. `seamline-board` guards against Holding regression (`Active (Units Cleared)`), and `SIX` v0.1 models `status.queue` explicitly (`holding`, `scheduled`, `working`, `open_unassigned`, `closed`, `cancelled`, `unknown`). | [G-22](docs/GAPS.md#g-22) |
| **Real CAD APIs truncate or omit narratives with no EIDO completeness flag.** | Unmodified TicketsCAD v4 truncates API webhook `note_preview` at 120 bytes and omits Web UI note bodies entirely, while EIDO `NotesType` has no completeness field. Seamline emits an `[INCOMPLETE NARRATIVE]` advisory note that lights up a warning badge on the board. | [G-30](docs/GAPS.md#g-30), [G-43](docs/GAPS.md#g-43) |

**Reproduce the sample EIDO findings yourself** (after `scripts/fetch-nena-schema.sh --with-sample`; XSD step requires `xmllint` and `python3`):

```bash
cargo run -p seamline-cli -- check vendor-nena/sample-call-transfer.json
scripts/validate-pidf-xsd.sh vendor-nena/sample-call-transfer.json
```

---

## How it fits together

Only documented open wire formats cross between systems: **Seamline Incident
Exchange (`SIX` v0.1)** ([spec/](spec/README.md)) for lightweight HTTP/file
feeds, and **EIDO JSON (`NENA-STA-021.1b`) / STA-024** for NG9-1-1 gateways.
Each agency keeps its own CAD codes in a plain, versioned TOML mapping file
(`mapping_version = 1`), and local codes always travel beside their common
registry values so nothing local is lost.

```text
  Harlow County 911 (STRF, MVAI, ONS)   ──► Mapping TOML ─┐
  Pinecrest Metro 911 (SIG-F, 10-50I)   ──► Mapping TOML ─┼─► Open Wire Formats
  TicketsCAD v4 (webhooks + REST v1)    ──► Mapping TOML ─┘       │
                                                                  ├──► SIX v0.1 Runtime (MIT OR Apache-2.0 — seamline-six + seamline six CLI)
                                                                  │      seamline six check | adapt | serve | push | pull | eido | retention
                                                                  │      pluggable storage (FsStore / opt-in seamline-six-sqlite), transactional AuditOutbox,
                                                                  │      TLS 1.3 mTLS + live PKI reload, conditional PUT, Exchange Prefer: wait,
                                                                  │      conditional SIX -> EIDO compiler (seamline-six-eido + optional Direct /eido)
                                                                  │      spec/ + Draft 2020-12 schemas + conformance/ (Rust + Python parity smoke)
                                                                  │
                                                                  ├──► NENA EIDO / STA-024 Transport & Board
                                                                  │      seamline-convey (STA-024 mTLS: WS + /IncidentData/v1)
                                                                  │        (convey serve checks schema + 28 rules on ingest)
                                                                  │      seamline-board (view-only CAD console: Holding/Active/Closed,
                                                                  │        30s stale detection, raw rule checks per incident)
                                                                  │
                                                                  └──► Independent EIDO Verification (CLI / CI)
                                                                         seamline-check (OpenAPI schema + 28 rules + 35-defect self-test)
                                                                         scripts/validate-pidf-xsd.sh (xmllint IETF/OGC PIDF-LO XSDs)
```

### Workspace crates

| Crate | What it does |
|---|---|
| [`seamline-eido`](crates/seamline-eido) | Typed EIDO profile, validated injective identifiers (`unit-role-<hex>`), RFC 5139/5491/4119 2D & 3D PIDF-LO writer (optional country, round-trip coordinates, `<gp:usage-rules>`), and all 12 Chapter 3 code lists. |
| [`seamline-check`](crates/seamline-check) | Independent raw-JSON checker against NENA's schema + 28 rules (35-defect self-test) and embedded `SIX` v0.1 Draft 2020-12 schemas + US registries (never uses `seamline-eido`'s structs/ID builders or `seamline-six` structs). |
| [`seamline-six`](crates/seamline-six) | `SIX` v0.1 runtime crate: typed wire model, synchronous CAS storage contracts + crash-safe `FsStore`, deterministic retention sweeps/purges, closed-enum transactional `AuditOutbox`, per-recipient `DisclosurePolicy`, durable `PublisherStore`, 3-bucket `ReceiverEngine`, `EidoResolver` contract, and explicit TLS 1.3 mTLS HTTP server / hosted exchange conditional `PUT` / Exchange `Prefer: wait` long-poll / `rustls` PKI live reload / client (`http` feature). |
| [`seamline-six-sqlite`](crates/seamline-six-sqlite) | External opt-in SQLite portability reference (`rusqlite` bundled, depends only on `seamline-six` with default features disabled) proving transactional CAS backends, recipient-partitioned structured incident indexing, and `SqliteAuditSink` without adding SQLite to default builds. |
| [`seamline-six-eido`](crates/seamline-six-eido) | Conditional incident `SIX -> EIDO` compiler (`Exact \| Projected \| Blocked` + `subset_exact`), agency profiles, independent `seamline-check` + reverse-subset projection gate, and optional Direct-mode `/eido` resolver. |
| [`seamline-map`](crates/seamline-map) | Reusable versioned mapping files (`mapping_version = 1`), source-agnostic incident model, fail-closed collision-checked EIDO adapter, and optional conservative `SIX` v0.1 adapter (`six` feature). |
| [`seamline-sim`](crates/seamline-sim) | Synthetic multi-discipline CAD scenarios (`structure_fire`, `freeway_overpass_crash`, `pinecrest_incidents`). |
| [`seamline-ticketscad`](crates/seamline-ticketscad) | Live adapter for unmodified TicketsCAD v4 (`X-Webhook-Signature-V2` verification, External API v1 client, state bridge, civic/datetime normalization, incomplete-narrative advisories). |
| [`seamline-convey`](crates/seamline-convey) | NENA-STA-024.1.1-2025 mTLS conveyance: WebSocket subscribe/notify (`emergency-ent1.1`/`1.0`), Retrieval Service (`/IncidentData/v1`), local replaceable test CA, pre-parse size caps, and section 3.14 JSONL audit logging. |
| [`seamline-board`](crates/seamline-board) | Strictly view-only multi-agency CAD console subscribing to multiple STA-024 mTLS feeds with separate Holding/Active/Closed bands, common labels + local-code reveal, server-side HTML stripping, 30s stale-feed detection, and SSE live updates. |
| [`seamline-cli`](crates/seamline-cli) | The `seamline` binary (`sim`, `adapt`, `check`, `demo`, `codes`, `ticketscad`, `convey`, `board`, `six [check\|adapt\|serve\|push\|pull\|eido\|retention]`; opt-in `--features sqlite`). |

### Project documentation

- [AGENTS.md](AGENTS.md) — fast repository map, boundaries, and verification commands for contributors and coding agents.
- [spec/README.md](spec/README.md) — **Seamline Incident Exchange (`SIX` v0.1)**: free-to-adopt (`MIT OR Apache-2.0`) open inter-CAD protocol specification, JSON Schema 2020-12 definitions, US NENA/APCO EIDO profile, fleet extension, and RFP procurement language.
- [conformance/README.md](conformance/README.md) — adversarial positive, negative, and multi-step sequence test suite verified in Rust (`seamline-check`) with a minimal zero-dependency Python 3 parity smoke check (`scripts/check-six-conformance.py`).
- [docs/GAPS.md](docs/GAPS.md) — all 47 documented standards gaps, ambiguities, CAD mismatches, and implementation choices.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — crate boundaries, CLI contracts, and security/trust boundaries.
- [docs/ROADMAP.md](docs/ROADMAP.md) — thesis, rules that hold, milestone evidence/limits, and open decisions.
- [CONTRIBUTING.md](CONTRIBUTING.md) — setup, rules, recipes for adding checker rules or CAD adapters, and where help is wanted.
- [SECURITY.md](SECURITY.md) — trust boundaries and private vulnerability reporting.

---

## More walkthroughs

### Check any EIDO or browse Chapter 3 registries

```bash
cargo run -p seamline-cli -- demo --scenario fire --out out/fire
cargo run -p seamline-cli -- check --self-test out/fire/6-clo.eido.json
cargo run -p seamline-cli -- check --format json out/overpass/5-ons.eido.json
cargo run -p seamline-cli -- codes incident-type --filter MVA
```

Both `seamline check` and `seamline demo` fail closed if NENA's schema file is
missing; pass `--schema <path>` to point at a copy elsewhere, or `--no-schema`
to explicitly run the rules alone. Schema-dependent tests also fail without
fetched schemas unless waived with `SEAMLINE_SKIP_SCHEMA_TESTS=1`.

### Independent PIDF-LO XSD validation

This optional check requires `python3` and `xmllint` on `PATH`. Debian and Ubuntu
provide them in `python3` and `libxml2-utils`. The first run downloads the schemas
into `vendor-ietf/`. Subsequent runs use the local copies to validate every
embedded PIDF-LO XML payload (`locationByValue`, `crossStreetByValue`,
`intersectingStreetByValue`) against authoritative IETF/IANA/OGC XSD schemas
(`RFC 3863`, `4119`, `4479`, `5139`, `OGC GML 3.1.1`):

```bash
scripts/validate-pidf-xsd.sh out/fire/*.eido.json out/overpass/*.eido.json
```

### Multi-process NENA-STA-024 conveyance over mutual TLS

Move EIDOs between separate OS processes using `emergency-ent1.1` WebSocket
subscribe/notify, Seamline's local mTLS ingest endpoint (`POST /publish`), and
the STA-024 Retrieval Service (`/IncidentData/v1/incidents/{incidentID}`):

```bash
cargo run -p seamline-cli -- convey init-ca --out out/m2-pki

# Terminal 1 (notifier — WebSocket + Retrieval API + local /publish ingest):
cargo run -p seamline-cli -- convey serve --bind 127.0.0.1:18443 \
  --ca out/m2-pki/ca.pem --cert out/m2-pki/server.pem --key out/m2-pki/server.key

# Terminal 2 (subscriber — STA-024 emergency-ent1.1 WebSocket):
cargo run -p seamline-cli -- convey subscribe \
  --url wss://localhost:18443/IncidentData/subscribe \
  --ca out/m2-pki/ca.pem --cert out/m2-pki/client.pem --key out/m2-pki/client.key \
  --min-rate 5 --out out/m2-received

# Terminal 3 (publish into Seamline's local /publish ingest endpoint, then fetch via STA-024 Retrieval API):
cargo run -p seamline-cli -- convey publish --url https://localhost:18443 \
  --ca out/m2-pki/ca.pem --cert out/m2-pki/client.pem --key out/m2-pki/client.key \
  --delay-ms 200 out/overpass/*.eido.json

cargo run -p seamline-cli -- convey get --url https://localhost:18443 \
  --ca out/m2-pki/ca.pem --cert out/m2-pki/client.pem --key out/m2-pki/client.key \
  --incident urn:emergency:uid:incidentid:z4d2026z2d008801:cad.harlowcounty911.example
```

Or attach the multi-agency board to external STA-024 mTLS notifiers:

```bash
cargo run -p seamline-cli -- board serve \
  --bind 127.0.0.1:18080 \
  --ca out/m2-pki/ca.pem --cert out/m2-pki/client.pem --key out/m2-pki/client.key \
  --min-rate 10 --stale-after 30 \
  --source "harlow=Harlow County 911=wss://localhost:18443/IncidentData/subscribe" \
  --source "pinecrest=Pinecrest Metro 911=wss://localhost:18444/IncidentData/subscribe"
```

### Live TicketsCAD v4 adapter (synthetic sandbox)

Stream incidents from a **synthetic** unmodified `openises/TicketsCAD` v4 test
sandbox via signed webhooks (`X-Webhook-Signature-V2`) and External API v1, or
pull a single incident. For local HTTP testing, configure TicketsCAD with
`external_api_require_tls = 0`, allowlist the listener host in
`settings.webhook_url_allowlist`, point the webhook URL at `http://<host>:18082/webhook`,
and subscribe to canonical event names (see [G-35](docs/GAPS.md#g-35)):

```bash
export TICKETSCAD_URL="http://127.0.0.1:18081"
export TICKETSCAD_TOKEN="..."
export TICKETSCAD_WEBHOOK_SECRET="..."

cargo run -p seamline-cli -- ticketscad listen \
  --bind 0.0.0.0:18082 \
  --source-offset -05:00 \
  --out out/ticketscad
cargo run -p seamline-cli -- ticketscad pull --incident 1 --source-offset -05:00
```

### The agency mapping file

An agency keeps its own codes. A versioned TOML file (`mapping_version = 1`)
declares what each local code means in NENA's common registries; compare
[fixtures/mappings/harlow-county-911.toml](fixtures/mappings/harlow-county-911.toml)
and
[fixtures/mappings/pinecrest-metro-911.toml](fixtures/mappings/pinecrest-metro-911.toml)
(two fictional centers with completely different local codes converging to the
same EIDO common values). Every Chapter 3 common value is validated on load
(`agencyType` and `agentRole` remain unchecked pending `NENA-STA-010`, see
[G-07](docs/GAPS.md#g-07)), and any unmapped local code stops conversion by name.

---

## Where help is wanted

Seamline is looking for contributors across four distinct perspectives — see
[CONTRIBUTING.md](CONTRIBUTING.md) for setup, rules, concrete starter tasks,
and step-by-step recipes:

- **Working dispatchers & PSAP staff:** Run `seamline board demo`, review the
  board layout and fictional agency mappings, and tell us what a dispatcher
  working a neighbor's call still needs on screen.
- **NG9-1-1 / NENA standards reviewers:** Confirm, dispute, or expand the 47
  entries in [docs/GAPS.md](docs/GAPS.md) — especially auditing `NENA-STA-010`
  registries ([G-06](docs/GAPS.md#g-06), [G-07](docs/GAPS.md#g-07)) and
  verifying our `STA-024` findings ([G-37](docs/GAPS.md#g-37)–[G-42](docs/GAPS.md#g-42)).
- **CAD & interoperability testers:** Run `seamline check` on synthetic EIDOs
  from other tools, test `seamline convey` against another STA-024 peer, or
  build a sibling source adapter crate (e.g., Resgrid Core or a CAD XML/CSV
  export).
- **Rust & frontend developers:** Add keyboard row navigation on the board,
  add `NENA-STA-010` registry checks, expand the EIDO profile (`calls`,
  `persons`, `vehicles`, `alarms`), add a map pin view for 2D/3D PIDF-LO
  coordinates on `seamline-board`, or add SARIF output to `seamline check`.

---

## Credit

Rules `R1` to `R12` follow the rule set of the static check published with
Jungeun Kim's *EIDO Incident Transfer Acceptance Test Specification*, version
0.1 (2026, DOI [`10.5281/zenodo.24136814`](https://doi.org/10.5281/zenodo.24136814)),
whose scripts are MIT-licensed. EIDO and its code lists are NENA's; the common
incident types and disposition codes come from APCO ANS `2.103.2-2019` and
`1.111.2-2018`.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE),
at your option.
