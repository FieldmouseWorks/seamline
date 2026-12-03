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

**G-20. PIDF-LO validation against the IETF/OGC XSD schemas.**
NENA's OpenAPI schema treats `locationByValue`, `crossStreetByValue` and
`intersectingStreetByValue` as plain strings, so JSON Schema validation never
looks inside them. This project adds well-formedness (`R3`) and
address-or-shape (`S12`) rules in Rust, plus an independent offline XSD
validator (`scripts/validate-pidf-xsd.sh`) running `xmllint` (`libxml2`)
against the authoritative RFC 3863 (`pidf.xsd`), RFC 4479 (`data-model.xsd`),
RFC 4119 (`geopriv10.xsd`, `basicPolicy.xsd`), RFC 5139 (`civicAddr.xsd`) and
OGC GML 3.1.1 (`gml.xsd`) schemas fetched into git-ignored `vendor-ietf/`.
*Measured here:* all 24 PIDF-LO payloads emitted across the 12 snapshots of
both scenarios (`fire` and `overpass`, including 2D `EPSG::4326`, 3D
`EPSG::4979`, `<ca:LMK>`, `<ca:LOC>`, `crossStreetByValue` and
`intersectingStreetByValue`) validate with 0 errors. Running the exact same
XSD validator against NENA's own `Sample call transfer EIDO.json` fails: its
`<dm:device id="target123-1">` omits the mandatory RFC 4479 `<dm:deviceID>`
child element.
*Open:* test emitted PIDF-LOs against a real receiving NG9-1-1 / CAD system.

**G-24. NENA CLDXF requires spelled-out street elements; real CADs abbreviate.**
NENA-STA-004 (CLDXF) spells out street directionals and types (`North`,
`Street`) rather than USPS/CAD abbreviations (`N`, `ST`). In practice, even
production NG9-1-1-aware consolidated CAD geofiles carrying `SITE_NGUID`
identifiers still store abbreviated prefixes/suffixes (`N`, `NE`, `SW`) and
2–4 character street types (`ST`, `AVE`, `RD`, `BLVD`), alongside house-number
suffixes (`<ca:HNS>`), building/unit numbers, common place names and up to
five alternate street names per segment.
*Choice:* `seamline-eido` supports `<ca:HNS>`, `<ca:LMK>`, `<ca:LOC>`,
`<ca:FLR>`, `<ca:BLD>` and `<ca:UNIT>` in RFC 5139 order; the synthetic
scenarios emit CLDXF-compliant spelled-out values (`North`, `Street`, `West`).
Real-source adapters (M1+) must state whether they pass raw CAD tokens through
or expand them via a USPS-to-CLDXF table.

**G-25. Grade-separated overpasses, directional freeways, ramps, mileposts and rail corridors.**
In a consolidated CAD geofile, hundreds of street segments are grade-separated
stacked segments (overpasses crossing surface streets at identical 2D
coordinates), divided limited-access carriageways split by direction of travel
(`NB`/`SB`/`EB`/`WB`), named ramps, highway/transit mileposts and railroad
corridors. RFC 5139 `<ca:civicAddress>` was designed for buildings and has no
structured elements for travel direction, ramp ID, milepost number or grade
level; 2D `EPSG::4326` points erase elevation completely.
*Choice:* support optional 3D WGS 84 coordinates (`urn:ogc:def:crs:EPSG::4979`
per RFC 5491 section 5.2.1) when altitude is known, carry corridor/deck/lane/
milepost detail in `<ca:LMK>`, `<ca:LOC>` and `locationDescriptionText`, and
link surface roads underneath via `crossStreetByValue` /
`intersectingStreetByValue`. Receiving CADs still cannot parse deck/lane
semantics from structured fields alone.

**G-26. Per-street-side and per-address jurisdiction overrides.**
Real consolidated CAD geofiles routinely split municipality and agency
jurisdiction between the left and right sides of a street segment (or lanes on
a corridor), apply explicit Police/Fire overrides to thousands of individual
segments and specific buildings, and flag border corridors for automatic
multi-agency response. A receiving system cannot reliably infer responding
jurisdictions from coordinates or simple polygon lookup alone.
*Choice:* treat the sending CAD as authoritative for resolved agency and unit
assignments and carry all involved agencies explicitly in `agencyComponent`
and `dispatchComponent`.

**G-27. Non-aligned multi-discipline boundaries vs. EIDO's single owner and single dispatch group.**
In a consolidated Police/Fire/EMS center, Police boundaries, Fire response
districts, EMS zones and specialty-unit zones (e.g. K9 fallback chains) do not
align 1-to-1; a single freeway overpass crash can involve State Patrol on the
deck, Municipal PD underneath, a Fire District and County EMS—each on separate
beats, boxes and radio talkgroups. Yet EIDO allows at most one
`incidentOwningAgencyIndicator: true` (R10), has no `"Primary"` or
`"Jurisdictional"` value in `EIDO-AgencyRole` (3.1), and offers a single
scalar `beatOrDispatchGroupText` string on `incidentComponent`.
*Choice:* keep the consolidated dispatch center as `incidentOwningAgencyIndicator: true`
(owner of the CAD incident record), include every responding agency with its
own `dispatchComponent`, and note the single `beatOrDispatchGroupText`
limitation explicitly.

**G-28. Partial-discipline clearances and per-agency dispositions on joint calls.**
On a multi-discipline incident, Fire and EMS routinely clear or transport well
before Police finish a crash investigation or report. EIDO attaches
`dispositionComponent` to `incidentComponent` rather than to individual
`dispatchComponent` or `agencyComponent` entries, so multi-agency dispositions
share one flat list with only a single `dispositionPrimaryIndicator` boolean.
*Choice:* represent partial-discipline clearance through unit statuses
(`Cleared` / `Transporting` while Police units remain `OnScene`) and record
all closing disposition codes in order on `incidentComponent` at close,
leaving per-agency disposition attribution as an open EIDO limitation.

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

## Real external CAD integration (M1: unmodified TicketsCAD v4)

Observed directly against unmodified TicketsCAD v4 (`openises/TicketsCAD`)
running in local rootless `podman` containers over its External API v1 and
signed outbound webhooks (`X-Webhook-Signature-V2`). Zero patches were applied
to TicketsCAD.

**G-29. External API read/write asymmetry: assignments and notes cannot be fetched via REST.**
`GET /api/external/v1/incidents/<id>` returns only the `ticket` row (`t.*`),
`in_type_name` and `primary_responder_name` — no unit assignments and no
incident action notes. `api/external/v1/assignments.php` accepts only
`POST`/`PATCH`/`DELETE` (`405` on `GET`), and
`api/external/v1/incident-actions.php` accepts only `POST` (`405` on `GET`).
Because EIDO requires complete snapshots carrying every active unit and every
active narrative note (2.15, G-16), a pure trigger-then-fetch adapter cannot
reconstruct assignments or post-creation notes from REST alone — and a cold
restart mid-incident loses pre-existing assignments and action notes.
*Choice:* `seamline-ticketscad::state::IncidentStore` maintains per-incident
assignments, notes and disposition slugs from the verified webhook stream and
combines them with authoritative REST fetches of `incidents/<id>` and
`responders/<id>`. `seamline ticketscad pull` documents that REST-only pulls
carry only the `ticket` row and initial description.
*Open:* durable local state or an upstream read endpoint in TicketsCAD would
be needed for crash-safe restart recovery mid-incident.

**G-30. Narrative note truncation (120 bytes) and missing text on Web UI notes.**
Because External API v1 has no `GET` endpoint for action notes, the only
source of post-creation narrative is the `incident.note_added` webhook — and
TicketsCAD's two write paths behave differently:
- Notes posted via External API v1 (`api/external/v1/incident-actions.php`)
  emit `details.note_preview` truncated with PHP's byte-oriented
  `substr($note, 0, 120)`. Confirmed on the live wire: a 175-byte note arrived
  cut mid-word at byte 120, with characters 121+ unrecoverable via API.
- Notes entered by a dispatcher in the Web UI (`api/incident-update.php`) emit
  `details: {"ticket_id": N}` with no note text at all.
*Choice:* include `ticket.description` (and distinct `ticket.comments`) in
full from REST as the initial EIDO note(s), append webhook note text when
present, never invent text for silent Web UI note events, and emit explicit
fidelity warnings whenever a `note_preview` reaches 120 bytes or a Web UI note
arrives without text. Dispatcher review (2026-12-03): always carry the full
narrative whenever a source can provide it; when an upstream CAD truncates or
omits notes with no API workaround, the M3 board must display an explicit
incomplete/truncated-narrative indicator so a dispatcher never assumes they are
reading the complete log.

**G-31. `responder.status_changed` overloads `target_id` with `assign_id` and omits `ticket_id` and `responder_id`.**
When a unit's assignment status changes via
`PATCH /incidents/<id>/assignments/<aid>`, TicketsCAD emits
`event_type: "responder.status_changed"` with `target_type: "responder"`,
`target_id: <assign_id>`, and `details: {"assign_id": <aid>, "new_status": ...}`
— omitting both `ticket_id` and `responder_id`.
*Choice:* `IncidentStore` records an `assign_id -> (ticket_id, responder_id)`
reverse index on `assign.created` so subsequent status webhooks resolve cleanly
to the affected incident and unit, and emits a diagnostic warning if an unknown
`assign_id` arrives from before adapter startup.

**G-32. Mixed timezones inside the same CAD and the same webhook.**
TicketsCAD webhook envelopes (`timestamp`, `data.event_time`) emit UTC
RFC 3339 (`2026-12-03T17:45:20Z`), whereas `ticket` and `responder` columns
(`date`, `problemstart`, `problemend`, `updated`, `status_updated`) and
`details.problemend` emit timezone-less MySQL wall-clock strings
(`2026-12-03 12:45:20`) in the install's `settings.timezone`
(`America/New_York`, `-05:00` by default) — and unset dates may appear as
`0000-00-00 00:00:00`.
*Choice:* `--source-offset` (e.g. `-05:00`, defaulting to `+00:00`) makes the
local wall-clock offset explicit, ignores `0000-00-00...` sentinels, and
normalizes every timestamp in an emitted EIDO to one uniform RFC 3339 offset.
*Open:* a fixed offset does not automatically cross DST transitions; IANA
timezone support would be needed for long-running production deployments.

**G-33. Single free-text `street` string vs. RFC 5139 / CLDXF structured civic elements.**
TicketsCAD stores an incident's street address as one unparsed `street` string
(`"418 N Granary St"`) plus `city`, `state` and `address_about`, with no
`HNO`/`HNS`/`PRD`/`RD`/`STS`/`POD` columns, no postal code, and no country
code; unset coordinates can appear as `null` or `(0.0, 0.0)`.
*Choice:* `seamline-ticketscad::normalize::parse_street_address` applies a
conservative US street parser (leading house number and optional suffix,
optional pre/post directional and USPS street suffix expanded to CLDXF full
words, `address_about` to `<ca:LOC>`, remaining tokens to `<ca:RD>`) and
treats `(0.0, 0.0)` as absent coordinates with a warning. Free-text
intersections, highway mileposts or non-US formats remain best-effort inside
`<ca:RD>`.

**G-34. Coarse status/severity scales, numeric-only `_by` and `disposition_id`, and single-org model.**
TicketsCAD tickets carry only three status values (`1` Closed, `2` Open, `3`
Scheduled — no incident-level `ResourcesAssigned`/`ResourcesEnroute`/
`ResourcesOnscene`), three default severities (`0` Normal, `1` Medium, `2`
High), numeric `_by` user IDs with no `/users` External API endpoint, numeric
`disposition_id` on `GET /incidents/<id>` with no `/dispositions` endpoint
(while `incident.status_changed` webhooks carry `details.disposition.code`),
and a single-organization default (`org_id = 1`).
*Choice:* map TicketsCAD's honest status labels (`Open`, `Scheduled`, `Closed`)
and severities (`0`, `1`, `2`) in `fixtures/mappings/ticketscad-demo.toml`
instead of synthesizing local statuses the CAD does not store; resolve numeric
`_by` IDs through `(actor_id, actor_name)` pairs learned from webhooks
(falling back to `user-<id>` on cold REST pull); accept both disposition slugs
and numeric IDs in the mapping; and map units via `DEFAULT` (with `ORG-<id>`
opt-in for multi-org installs).

**G-35. Duplicate webhook event families and local TLS/SSRF configuration.**
Subscribing with wildcards (`*` or `incident.*`) delivers both canonical audit
events (`incident.status_changed`, `incident.closed`, `incident.note_added`)
and legacy browser-refresh events (`incident.close`, `incident.update`,
`incident.note`). Outbound webhooks also enforce an SSRF guard that blocks
private/link-local hosts unless explicitly listed in
`settings.webhook_url_allowlist`, and External API v1 rejects plain HTTP with
`426 https_required` unless `external_api_require_tls = 0` for local testing.
*Choice:* subscribe explicitly to canonical event names, ignore legacy aliases
in `parse_webhook_event`, enforce a 1 MiB body cap and constant-time
`X-Webhook-Signature-V2` + timestamp replay checks (`300s`) before JSON
parsing, and deduplicate retries/replays by `X-Webhook-Delivery`.

**G-36. Off-incident unit readiness (fleet status) vs. incident-scoped EIDOs.**
In real dispatch operations, units have statuses even when not assigned to any
call — available in quarters, available on radio, out of service mechanical,
training, meal, shift change, unmanned. EIDO's `EIDO-SecondaryUnitStatus-Common`
(3.10) includes many of those states (`Station`, `InService`, `OutofService`,
`EquipmentIssues`, `Training`, `Meal`, `OffDuty`, `Unmanned`), and the OpenAPI
schema leaves `incidentComponent` optional — yet the root EIDO `$id` is still
defined as an Incident Tracking Identifier (`urn:emergency:uid:incidentid:...`,
2.4), making standalone fleet readiness awkward to model as an incident object.
*Choice:* Seamline's current profile is incident-scoped (every emitted EIDO
describes one incident and the units attached to it); standalone off-call unit
status monitoring is noted as a separate operational surface outside the
incident-only profile for now.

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
- Additional external CAD sources (e.g. Resgrid Core or a commercial CAD
  export): attach as sibling adapter crates depending on `seamline-map`,
  following the same boundary established by `seamline-ticketscad` in M1.
- CAD to mobile and operational CAD to records: no universal protocol exists
  for CAD-to-MDT or live CAD↔RMS workflows (though EIDO itself, plus NERIS,
  NEMSIS and NIBRS/NIEM, cover pieces of downstream reporting). Out of scope
  for now.
