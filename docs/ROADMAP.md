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

**Step one: one made-up source to checked EIDO** (2026-11-30, hardened after
M0 review).

- A simulated multi-operator structure fire in six snapshots, a mapping file,
  a collision-checked adapter, an independent checker (text + JSON output),
  CLI registry lookup (`seamline codes`), and the `seamline` command.
- Evidence: all six snapshots pass NENA's schema and 28 rules (`R1`–`R12`,
  `S1`–`S16`); 35 of 35 planted defects are reported by the expected check
  (with a unit test enforcing that every rule has a planted defect); 37 tests
  pass with zero Clippy warnings (`-D warnings`). NENA's sample call-transfer
  EIDO passes with only its expected `S9` warning (bare UUIDs).
- Finding: NENA's schema alone reports 5 of the 35 planted defects.
- Limits: no real system has read this output. The source was written
  alongside the adapter, so it maps cleanly by construction. What is inside a
  location is checked only by this project's own rules. The owner's
  dispatcher review of the mapping file and generated EIDO is still open.

## Milestones

Each milestone has one outcome, an exit test that is a command with an
expected result, a list of what it leaves out, and ends with **Reflect**:

- update GAPS.md with everything the milestone found;
- record anything that changed direction under Decisions;
- the owner judges the result as a dispatcher, and that judgement is written
  down;
- confirm or change the next milestone before starting it.

### M0. Review step one

*Outcome:* the owner has run the demo, inspected the mapping file, a generated
EIDO (`out/4-ons.eido.json`), and the gap list, and corrected what a
dispatcher would not accept.
*Exit test:* `cargo run -p seamline-cli -- demo --out out` exits 0 and prints
`35 of 35 planted defects reported by the expected check`, and `cargo test
--workspace` passes all 37 tests. The owner's corrections are applied or
recorded.
*Dispatcher questions:* are the unit status and incident status mappings in
[the example file](../fixtures/mappings/harlow-county-911.toml) how you would
read them? Is `incidentOwningAgencyIndicator` best placed on the consolidated
dispatch center or the primary jurisdictional agency? Is anything a neighbor
would need to see missing from an EIDO?
*Not in this milestone:* new features.

### M1. A source this project did not design

*Why first:* it tests the least-tested assumption. So far the only source is
one written to fit.
*Outcome:* reusable mapping/adapter primitives are split out of `seamline-sim`
([ARCHITECTURE.md](ARCHITECTURE.md)), an incident entered in an open-source
CAD someone else wrote becomes a valid EIDO with no change to that CAD, and a
second made-up agency with different local codes maps to the same common
values.
*First tasks:* confirm a candidate runs on this machine in containers
(evaluate TicketsCAD v4 — noting its outbound webhooks run on a 1-minute cron
tick and addresses are less structured — alongside Resgrid Core's REST API).
Pick the primary source and set the exit test after that.
*Proposed exit test:* `seamline check` passes on an EIDO made from an incident
entered through that CAD's own screen, and every field that would not map is
in GAPS.md.
*Not in this milestone:* transport, the board, patches to the CAD.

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
