# Informative Guide: Agency Procurement & RFP Language

**License:** `MIT OR Apache-2.0`

Public safety standards rarely fail on technical merit — they stall because standards bodies lack enforcement authority and legacy CAD contracts leave interoperability undefined or priced as proprietary add-ons. Agencies have the strongest lever in the ecosystem: **clear, testable RFP acceptance criteria**.

---

## 1. Conformance Roles to Specify in RFPs

| Role | When an Agency Should Require It |
|---|---|
| **`Observation Exporter`** | Minimum acceptable floor for legacy/paging-only feeds (MUST NOT be accepted as a substitute for active-call visibility). |
| **`Roster Publisher`** | Required whenever an agency wants accurate neighboring active/holding call visibility, unit statuses, and clean call closures. |
| **`Receiver`** | Required for regional situational-awareness boards, CAD neighbor-view modules, and mobile command viewers. |
| **`Exchange`** | Required for county/regional hubs bridging multiple CADs behind agency firewalls via outbound HTTPS. |
| **`EIDO Gateway`** | Required when bridging into statewide NG9-1-1 ESInets (`NENA-STA-021.1b` / `NENA-STA-024.1.1-2025`). |

---

## 2. Model RFP Acceptance Clause

Agencies may freely adapt and include the following clause in CAD, regional board, or mutual-aid procurement specifications (dual-licensed `MIT OR Apache-2.0`):

> **Open Read-Only Incident Export & Interoperability.**
> The supplier shall provide a supported, documented, read-only mechanism for exporting agency-authorized incident information (and, where procured, off-incident resource readiness) to an independently selected receiving system or sidecar adapter. The mechanism may be native or adapter-based, shall not require vendor-exclusive receiving software or third-party NDAs to consume the agency's own exported data, and shall preserve the CAD as the sole System of Record.
>
> Prior to final acceptance, the supplier shall:
> 1. Demonstrate the declared conformance role (**Roster Publisher** for active-call visibility; initial-dispatch-only observation feeds shall not satisfy a Roster Publisher requirement) against the published open conformance suite using synthetic test incidents;
> 2. Document all unavailable, truncated, initial-entry-only, or policy-filtered fields and verify that the feed surfaces those limitations accurately via structured quality metadata;
> 3. Demonstrate clean recovery after adapter interruption, duplicate delivery, and feed staleness without silently dropping updates or misclassifying cleared calls as Holding;
> 4. Disclose in writing all one-time implementation fees, recurring interface/connector licensing charges, and rate/export limits; and
> 5. Provide advance written notice prior to shipping breaking changes to the export contract.

---

## 3. Practical Commercial Proposition

This model asks zero proprietary database disclosure, zero inbound CAD write access, zero global codebook replacement, and zero public-facing CAD server exposure from an incumbent CAD vendor — making compliance cheaper to ship than to fight in procurement.
