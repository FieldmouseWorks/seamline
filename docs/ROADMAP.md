# Roadmap

**Status: M0 technical fixes applied on 2026-11-30; direction and milestone
order agreed, awaiting owner's dispatcher review and repo decisions below.**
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

1. a checker anyone can run against an EIDO (human or JSON output for CI/RFPs),
   with the evidence for each rule;
2. a way for an agency to state what its own codes mean, as a plain file;
3. the list of gaps in the standards, each with a choice and its reason;
4. a view-only shared incident board, as the demonstration that it works.

Non-goals: replacing a CAD, handling 911 calls, carrying real incident data or
criminal justice information, CAD to mobile or operational CAD to records (no
universal standard exists, though EIDO/NERIS/NEMSIS/NIBRS touch downstream
reporting), certification claims, and redistributing NENA's material.

## Shape

A **source** is whatever a CAD offers: an export, an interface, a webhook. An
**adapter** reads it and, using that agency's **mapping file**, writes
**EIDO**. The **checker** judges any EIDO, whoever built it. **Transport**
moves EIDOs between systems the way the conveyance standard describes. The
**board** subscribes and shows incidents from several sources in one format.
Only EIDO crosses between systems.

## Rules that hold

These are true of the code today. A change that breaks one is a change of
direction and goes in Decisions first.

1. Invented data only. Fictional agencies, on the reserved `.example` domain.
2. EIDO is the only format between systems.
3. Local codes travel beside their common values. Nothing local is lost.
4. A local code the mapping does not cover stops the conversion and is named.
   Nothing is guessed.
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
planted defects reported by the expected check`; `cargo test --workspace`
passes all 39 tests; `scripts/validate-pidf-xsd.sh out/*/*.eido.json` reports
0 failures.
*Dispatcher questions:* are the unit status and incident status mappings in
[Harlow County 911](../fixtures/mappings/harlow-county-911.toml) how you
would read them? Is `incidentOwningAgencyIndicator` best placed on the
consolidated dispatch center or the primary jurisdictional agency? Is anything
a neighbor would need to see missing from an EIDO?
*Not in this milestone:* new features.

### M1. A source this project did not design

*Why first:* it tests the least-tested assumption. So far the only sources are
synthetic scenarios written alongside `seamline-map`.
*Candidate evaluation (2026-12-03, from raw repos):*
- **TicketsCAD v4 (recommended first):** 2-container stack (`mariadb:11` +
  local PHP/Apache `app`, optional `scheduler`), auto-installs schema and
  seeds demo types/units (`NEWUI_SEED_DEMO=true`), **immediate** signed
  outbound webhooks (`X-Webhook-Signature-V2` HMAC-SHA256, replay-safe; only
  retries use the 1-minute scheduler) plus a Bearer-token External REST API v1
  (`incidents.php`, `assignments.php`, `incident-actions.php`, `responders.php`).
  Rootless `podman` is confirmed available on this machine.
- **Resgrid Core (deferred to later):** 9-container stack (MSSQL Express,
  Redis, RabbitMQ, MongoDB, ELK, plus 4 .NET services with hardcoded subnet
  IPs and 2–5 minute wait timers). Richer domain model and NERIS support, but
  far heavier for a first reproducible container test harness.
*Outcome:* an incident entered through unmodified TicketsCAD v4 running in
local `podman` containers triggers a `seamline-ticketscad` adapter (webhook
trigger + External API v1 snapshot fetch -> `seamline-map`), emitting EIDOs
that pass `seamline check` and `scripts/validate-pidf-xsd.sh`.
*Proposed exit test:* an automated run creates an incident, assigns a unit,
adds a note, and closes it in TicketsCAD v4; every emitted EIDO passes
`seamline check` (0 schema errors, 0 rule failures) and XSD validation, and
every field that would not map cleanly is recorded in `docs/GAPS.md`.
*Not in this milestone:* transport, the board, patches to TicketsCAD.

### M2. Moving EIDOs between systems

*Outcome:* one process publishes incident changes and another subscribes and
receives them, using the messages NENA-STA-024 defines.
*First task:* read NENA-STA-024 in full and add its gaps to GAPS.md. It has
not been read yet, so the exit test is set after that, not now.
*Known choice:* the project's own test certificates, replaceable by real
credentials (GAPS.md, G-12).
*Not in this milestone:* requests for service between centers, discovery, any
write path.

### M3. The board

*Outcome:* a view-only page showing incidents from at least two sources in one
format, updating as they change.
*Proposed exit test:* both sources appear on one screen in common terms; when
a source stops sending, the board shows its incidents as stale instead of
silently freezing.
*Dispatcher questions:* does it show what you would need of a neighbor's
active and holding incidents? What is missing?
*Not in this milestone:* any control that changes an incident.

### Later, unordered

Requests for service between centers. NERIS export. Calls, persons and
vehicles. A commercial CAD as a source.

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

## Open, and the owner's to decide

- **Name.** "Seamline" is a working name.
- **License.** `MIT OR Apache-2.0` is the current working default, not yet finalized.
- **Publishing.** Whether and when this gets a public repository (local-only commit for now).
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
