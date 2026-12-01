# Gaps and choices

This project applies the standards that exist. Where a standard leaves
something open, where two of its parts disagree, or where it assumes something
this project cannot have, the choice made here is written down below with the
evidence for it. Each entry can be reopened; none is hidden in code.

Entry numbers (`G-01`, `G-02`, ...) are stable identifiers grouped by topic,
not sequential reading order.

Sources read: NENA-STA-021.1b (the EIDO standard) and the schema and sample in
NENA's `EIDO-JSON` repository at commit `1ea5750`. Section numbers are that
standard's. NENA-STA-010 (i3) and NENA-STA-024 (conveyance) are referred to but
have not been read line by line for this step.

## About the published files

**G-01. NENA's schema files carry no license.**
The `NENA911/EIDO-JSON` repository declares none, so copying its files into an
open-source repository is not clearly allowed.
*Choice:* never commit them. `scripts/fetch-nena-schema.sh` downloads the
schema, pinned to one commit and checked by SHA-256, into a git-ignored
folder. The tests that need it fail without it, unless waived on purpose with
`SEAMLINE_SKIP_SCHEMA_TESTS=1` for a build that has no network. Code-list
values are committed; the standard's descriptions of them are not.
*Open:* ask NENA what license they intend.

**G-02. The schema is an OpenAPI 3.0 document, not a JSON Schema.**
*Choice:* validate its schema objects as JSON Schema draft 7, with format
checking on. Two independent validators (Rust `jsonschema`, Python
`jsonschema`) agree on NENA's sample and on every EIDO built here.

**G-03. Person and vehicle content points into a large tree of NIEM files.**
One of the two references is written with a doubled slash
(`NIEMComponents//nc.yaml`).
*Choice:* do not follow them; anything under those two members is accepted.
Persons and vehicles are outside the current profile (G-18).

**G-04. The schema accepts much that the text forbids.**
It does not forbid members it does not define, so a misspelled name validates
and its content is lost. It does not check code-list values, the "at least
one" counts the text requires (including non-empty `agencyComponent`),
either-or rules, identifier formats, or that references resolve to the right
component kind.
Measured here: of 35 defects planted in a valid EIDO, the schema alone reports
5. An independent study found 4 of 10 (Kim, 2026).
*Choice:* 28 rule checks on top of the schema, 12 following that study's rule
set (`R1`–`R12`) and 16 added here (`S1`–`S16`), plus a self-test that plants
defects covering every rule and confirms the expected check reports each one.

**G-05. The text and the schema disagree in places.**
- The incident's dispositions are `disposition` in the text's table and
  `dispositionComponent` in the schema.
- The text lists `alarmsSensorComponent`; the schema, `alarmsSensorsComponent`.
- The text gives a merge direction as `Split`; the schema's list has `SPLIT`.
- The schema has `dispositionDescriptionText`; the text's table does not.
- The incident type list (3.2) contains `FVEH` and `MAYDAY` twice.
- Unit statuses are spelled `EnRoute` and `OnScene`; incident statuses,
  `ResourcesEnroute` and `ResourcesOnscene`.
- The text's example incident identifier is written `Incidentid` once and
  `incidentid` elsewhere.

*Choice:* follow the schema for member names, since it is what a validator
enforces. Compare the fixed part of identifiers without regard to case.

**G-17. The revision is pinned.**
Everything here targets NENA-STA-021.1b and `eidoVersion` "1.0". A 021.1.1
revision was merged into NENA's repository in June 2025 and reverted in
May 2026.

## Identity and trust

**G-06. Identifier formats are defined in another standard.**
Agency, agent, element, call and incident identifiers are defined in
NENA-STA-010.
*Choice:* the forms the EIDO text and NENA's sample show: a DNS domain name
for an agency, `local@agency` for an agent, a host name for a system,
`urn:emergency:uid:incidentid:<unique>:<system>` for an incident,
`urn:emergency:uid:callid:<unique>:<system>` for a call, and
`urn:emergency:uid:eidodatacomponent:<unique>:<agency>` for other components
(2.1). The checker treats DNS domain names and URN prefixes case-insensitively
per RFC 1035 and RFC 8141, while the adapter emits canonical lower-case forms
and sanitizes spaces or slashes in CAD logins/unit names. NENA-STA-010 also
sets length bounds (10–32 characters on `callid` unique strings); this project
does not yet enforce length bounds until NENA-STA-010 is read line by line.
NENA's own sample identifies seven components with bare UUIDs instead of the
`eidodatacomponent` URN, so rule S9 warns and does not fail.
Fictional agencies here use the reserved `.example` domain.

**G-07. Three code lists live outside the EIDO standard.**
Agent roles, agency types (`urn:emergency:service:responder`) and call states
belong to registries defined in NENA-STA-010 and IANA emergency registries.
This project has not yet read NENA-STA-010 line by line to extract and pin
their authoritative tables. Two real discrepancies are already visible:
- NENA's own sample writes `"Call Taking"` while IETF draft
  `draft-rosen-ecrit-emergency-registries-02` writes `"Calltaking"` (and
  NENA-STA-010 uses camelCase forms such as `calltaking` / `dispatching`).
- NENA's own sample (`Sample call transfer EIDO.json`) puts `"psap"` in
  `agencyType`, even though `psap` lives under `urn:emergency:service:sos.psap`
  rather than `urn:emergency:service:responder`.
*Choice:* these three values come from the mapping file and are not checked
yet. `"Dispatching"` is the EIDO text's example; `"Responder"`, used for a
unit's crew, is a placeholder.
*Open:* read NENA-STA-010 Section 10 / IANA registries in full, verify the
`"psap"` and casing discrepancies, and check against them.

**G-08. A unit's agency is reachable only through its agents.**
A unit must name at least one agent (2.20), and it is the agent that names an
agency. A CAD feed usually knows which agency a unit belongs to and often
does not share who is on it.
*Choice:* one agent per unit, named after the unit (`e41@riverbendfire.example`),
carrying the agency.

**G-21. Who owns the incident.**
One agency at most may be marked as owning an incident (2.6). A CAD feed does
not say who that is.
*Choice:* the dispatch center whose CAD the incident came from.

**G-12. The standard assumes NG9-1-1 credentials.**
EIDOs must travel over TLS, and only between systems authenticated under i3
(4, Security Impacts). A project outside an NG9-1-1 network cannot obtain
those credentials.
*Choice, for when transport is added:* mutual TLS with a certificate authority
of the project's own, built so real credentials can replace it. Nothing is
transmitted in this step.

## Location

**G-09. PIDF-LO describes where a person or device is; an incident is neither.**
Its `entity` attribute is mandatory.
*Choice:* `pres:<incident>@<agency>`.

**G-10. An address and its coordinates are one place described two ways.**
*Choice:* one PIDF-LO with a `<tuple>` for each, following RFC 5491 rules 2
and 3, not two location components that a receiver could not tell apart.

**G-14. A CAD has one incident location; the standard has several kinds.**
*Choice:* send it as `CurrentIncident`, since an EIDO states what the sender
knows now.

**G-20. Nothing independent checks what is inside a location.**
NENA's schema treats a location by value as plain text, so only this project's
own rules look inside it: that the XML is well formed (R3) and holds an
address or a shape (S12). The PIDF-LO written here has not been validated
against the PIDF-LO schemas, and no receiving system has read it. The element
order follows the schema in RFC 5139.
*Open:* validate against the IETF schemas, and against a real receiver.

**G-24. NENA CLDXF requires spelled-out street elements; real CADs abbreviate.**
NENA-STA-004 (CLDXF) spells out street directionals and types (`North`,
`Street`) rather than USPS/CAD abbreviations (`N`, `ST`). Most CAD exports
carry abbreviated or unparsed street strings.
*Choice:* the synthetic scenario emits CLDXF-compliant spelled-out values
(`North`, `Street`, `West`), and real-source adapters (M1+) will have to
document whether they pass raw CAD tokens through or expand them.

## Mapping local codes to common ones

**G-13. A local code the mapping does not cover.**
The standard asks for the common value that "most closely corresponds".
*Choice:* the adapter refuses to convert and lists every unmapped code. It
never guesses and never drops data quietly. A common value that is not in its
registry is refused when the mapping file is read.

**G-15. Disposition codes 46 to 100 are listed as reserved.**
*Choice:* refuse them.

**G-22. No `Pending` or `Holding` common incident status exists.**
Section 3.3 (`EIDO-IncidentStatus-Common`) defines ten values (`Active`,
`Cancelled`, `Closed`, `FireUnderControl`, `NewLocation`, `ReOpened`,
`ResourcesAssigned`, `ResourcesEnroute`, `ResourcesOnscene`,
`StructureCleared`) and no value for a queued call awaiting dispatch. On a
shared board, distinguishing active-dispatched from holding calls is a core
dispatcher need.
*Choice:* map local `PND` to `["Active"]`, keeping `"PND"` in
`incidentStatusInternalText`; a board distinguishes holding calls by the
absence of `ResourcesAssigned` / `emergencyResourceComponent`.

**G-11. An EIDO wants a "last updated" time and author on every component.**
A CAD feed usually carries far fewer.
*Choice:* the most specific time and author the feed has: a note uses its own
timestamp and author (`note.by`), a location uses `location_updated_at` and
`location_updated_by` when present (falling back to `created_at` and
`updated_by`), a unit uses its own status time, and agencies and agents record
their join/creation time without `updatedByAgentReference`. Where the feed
carries no per-component author (units, dispatches, dispositions), the
operator who made the incident's latest change stands in.

**G-16. An EIDO is a snapshot, not a history (2).**
*Choice:* each change produces a complete new EIDO. Every note still attached
to the incident is sent every time, as 2.15 requires.

**G-23. Snapshot delivery drops earlier unit milestone timestamps.**
Because each `EmergencyResource` carries only its current status and one
`lastUpdateTimeStamp`, once a unit moves from Dispatched to EnRoute to OnScene
to Cleared, its earlier milestone timestamps disappear from subsequent EIDOs.
*Choice, for M2/M3:* a receiving board that wants a call's timeline must
record each incoming EIDO update as it arrives (or display narrative notes),
since later snapshots will not repeat prior status times.

**G-19. Notes are HTML.**
*Choice:* text from a CAD is always escaped into one paragraph, so it can
never be read as markup. A receiver must still treat incoming notes as
untrusted and sanitize or strip HTML before rendering in a browser
(`docs/ARCHITECTURE.md`).

## Not built yet, and where it attaches

**G-18. Outside the current profile.**
- Calls, callbacks, persons, vehicles, alarms, links and merges: more
  components in `seamline-eido`, checked by the same rules (`S13`–`S16`
  already check person roles, vehicle relationships, report number types, and
  call/agency/agent/element identifiers in raw JSON).
- Moving EIDOs between systems (NENA-STA-024, WebSocket subscribe and notify),
  and the board that subscribes: M2 and M3.
- Requests for service between centers, the write path: defined by the same
  conveyance standard.
- A real CAD as a source: split reusable mapping/adapter code out of
  `seamline-sim`, then add a source adapter module and mapping file (M1).
- CAD to mobile and operational CAD to records: no universal protocol exists
  for CAD-to-MDT or live CAD↔RMS workflows (though EIDO itself, plus NERIS,
  NEMSIS and NIBRS/NIEM, cover pieces of downstream reporting). Out of scope
  for now.
