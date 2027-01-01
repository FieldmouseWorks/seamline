# US NENA / APCO Interoperability Profile — v0.1

**License:** `MIT OR Apache-2.0`

This profile defines how `SIX` Core v0.1 maps to United States NG9-1-1 public-safety standards — specifically **NENA-STA-021.1b** (EIDO 1.0), **NENA-STA-024.1.1-2025** (EIDO Conveyance), **APCO ANS 2.103.2-2019** (Common Incident Types), **APCO ANS 1.111.2-2018** (Common Dispositions), and **IETF RFC 4119 / 5139 / 5491 / 7459** (PIDF-LO).

---

## 1. Feed-Level Registry Identifiers

US deployments declare standard registry packs once in the feed envelope:

```json
{
  "registries": {
    "incidentType": "nena:sta021.1b:3.2",
    "incidentStatus": "nena:sta021.1b:3.3",
    "disposition": "nena:sta021.1b:3.5",
    "primaryUnitStatus": "nena:sta021.1b:3.9",
    "secondaryUnitStatus": "nena:sta021.1b:3.10",
    "resourceType": "nena:sta021.1b:3.11"
  }
}
```

- Registry identifiers name a specific published edition; they are never fetched over HTTP.
- Core JSON Schema does **not** embed third-party code enumerations or copyrighted descriptions. Registry conformance tools validate codes against separately versioned, locally installed registry packs.
- **Agency External Identifiers (`agencies[].externalIds[]`):**
  - `"ori"`: FBI/NCIC Originating Agency Identifier (9-character string, preserving exact casing/zeros).
  - `"fdid"`: USFA/NERIS Fire Department Identifier (string preserving leading zeros, e.g. `"00123"`).

---

## 2. Deterministic Conditional EIDO Compiler

A universal lossless `Core → EIDO` conversion is impossible if Core honestly supports limited sources (unmapped local types, dispatch-only pages without crew/agent records, free-text highway descriptions, or policy-withheld fields). Instead, an **EIDO Gateway** implements a deterministic conditional compiler:

```text
compile(
    authorizedIncident,
    agencyProfile,
    identitySnapshot,
    registrySet
) -> {
    eido?: EidoV1_0,
    fidelity: "exact" | "projected" | "blocked",
    subsetExact: boolean,
    diagnostics: Diagnostic[]
}
```

### 2.1 Compiler Contracts

1. **Determinism:** Identical inputs and identity snapshot MUST emit byte-identical component `$id`s and EIDO structure. Never derive component URNs or agent IDs by lossy punctuation stripping that can collide distinct local IDs (`A-123` vs `A1-23`, `E 41` vs `e-41` vs `E/41`).
2. **No Invented Operational Facts:** If required EIDO fields are missing (for example, `type.common` is `null` because a local code is unmapped, or an exported unit omits required `status.secondary` tokens per NENA-STA-021 §3.10), return `fidelity: "blocked"`, `subsetExact: false`, and `eido: null` with actionable diagnostics rather than guessing a common code or silently dropping the unit.
3. **Whole-Document Fidelity vs. Enumerated Subset Equality:** Because every valid `SIX` v0.1 incident requires operational fields EIDO cannot natively represent (`status.queue`, `revision`, `quality`) and may also carry `detailRevision`, `dispositions[].agency`, `safety.reports[]`, and `unitHistory`, gateways MUST NOT claim unrestricted `project(compile(x)) == x` equality and MUST NOT artificially award whole-document `fidelity: "exact"` to a full v0.1 incident. Instead, gateways report:
   - `fidelity: "exact"` (with `subsetExact: true`) ONLY when every authorized input fact survives with zero lossy fields or synthetic projections;
   - `fidelity: "projected"` with `subsetExact: true` when every field in the **enumerated EIDO-exportable intersection** survives lossless round-trip while losses outside that intersection are explicitly diagnosed;
   - `fidelity: "projected"` with `subsetExact: false` when a valid EIDO is produced but a diagnosed limitation also affects an enumerated field (for example, coordinate uncertainty or non-ellipsoidal vertical reference);
   - `fidelity: "blocked"` (with `subsetExact: false`, no EIDO output) when prerequisites fail.

   The explicitly enumerated intersection comprises:
   - `trackingId`, `number`
   - `type.{local, text, common}`
   - `status.{local, common}`
   - `priority.{local, common}`
   - structured `location.{civic, point, placeName}`
   - `units[].{callsign, kind, status}`
   - plain-text `remark` bodies (HTML-escaped on compile, decoded on project)
   - `dispositions[].{local, common}`
4. **Unit Role Agents (`G-08`):** Because EIDO requires an `agentComponent` reference per `emergencyResourceComponent` while `SIX` unit assignments do not carry individual crew records, gateways MAY emit one explicitly designated unit-level role agent (using an injective agency-scoped ID with no fabricated person name, reported as `fidelity: "projected"` with a `UNIT_ROLE_AGENT` diagnostic) unless strict policy (`require_crew_agents`) blocks uncrewed unit export.
5. **Native EIDO Preservation:** When ingesting from an EIDO-native peer (such as a commercial CAD speaking STA-024), the gateway retains the authoritative native EIDO (serving it at `GET /six/v1/feeds/{feed}/incidents/{id}/eido` where policy allows) and projects Core JSON for lightweight consumers — never promising an arbitrary `EIDO → Core → EIDO` round trip.

### 2.2 Field Crosswalk Highlights

| SIX Core Field | NENA-STA-021.1b (EIDO 1.0) | Fidelity / Notes |
|---|---|---|
| `trackingId` | Root `$id` (`urn:emergency:uid:incidentid:...`) | Exact when genuine; generated from durable `identityLedger` + `agencyProfile` only when issuing a new EIDO. |
| `type.{local, text, common}` | `incidentTypeInternalCode`, `incidentTypeInternalText`, `incidentTypeCommonRegistryText` | Exact when `common` mapped; `blocked` if unmapped. |
| `status.{local, common, queue}` | `incidentStatusInternalText`, `incidentStatusCommonRegistryText` | `projected`: EIDO §3.3 has no `Holding`, `Scheduled`, or `open_unassigned` token ([G-22](../../docs/GAPS.md#g-22)). |
| `priority.{local, common}` | `incidentPriorityInternalText`, `incidentCommonPriorityNumber` (`0..=10`) | Exact. |
| `location.{civic, point, crossStreets, placeName, detail}` | `locationComponent` (`CurrentIncident`, RFC 5139/5491 2D `EPSG::4326` or 3D `EPSG::4979` PIDF-LO) | Exact for structured civic + 2D/3D point; `projected` for free-text-only or indoor vertical references. Preserve RFC 4119 `<gp:usage-rules>` retransmission/retention restrictions when projecting incoming PIDF-LO to Core! |
| `units[]` | `emergencyResourceComponent` + `dispatchComponent` + `agentComponent` | `projected`: EIDO requires an agent per unit ([G-08](../../docs/GAPS.md#g-08)); `assignmentId` and `dispatchedAt` have no direct single-field equivalent. |
| `detail.timeline[]` (`remark`) | `notesComponent` (`<p>`-escaped HTML5) | Plain text escaped on compile; stripped on project ([G-19](../../docs/GAPS.md#g-19)). Unit status timeline milestones are not carried in EIDO snapshots ([G-23](../../docs/GAPS.md#g-23)). |
| `dispositions[]` | `incidentComponent.dispositionComponent[]` | `projected`: STA-021 §2.14 permits zero, one, or multiple `dispositionPrimaryIndicator: true` entries, but lacks per-agency disposition attribution ([G-28](../../docs/GAPS.md#g-28)). |
| `quality` (`capture × disclosure`) | No native EIDO field ([G-43](../../docs/GAPS.md#g-43)) | Emitted as an explicit system-originated `[INCOMPLETE NARRATIVE]` / fidelity advisory note only when compatibility mode is enabled. |
| `safety.reports[]` | No native EIDO field | Preserved in Core Detail; MUST NOT be flattened into unattributed narrative claims. |

---

## 3. Non-Incident Fleet Readiness (`STA-021 §2.4` + `STA-024`)

Per NENA-STA-021.1b §2.4 (p. 14), an EIDO exchanged outside an incident uses unique string **`0`** (`urn:emergency:uid:incidentid:0:<element>`).

- Gateways bridging [extensions/fleet.md](../extensions/fleet.md) (`kind: "resources"`) to STA-024 resource subscriptions/discovery MUST key fleet records by `(issuingElement / agency, resourceId)` — **never** by the shared root `$id`, which would cause resources to overwrite each other.
- Beware published `STA-024` `websocket.yaml` defects on `resourceDiscoveryResponse` documented in [docs/GAPS.md](../../docs/GAPS.md#g-37).

---

## 4. STA-024 Conveyance & Prior Art

- Gateways bridging `SIX` to NG9-1-1 ESInets implement `NENA-STA-024.1.1-2025` (`emergency-ent1.1` / `1.0` WebSocket subscribe/notify + `/IncidentData/v1/incidents/{id}` Retrieval Service) with mandatory mutual TLS (PCA-traceable credentials in production i3 deployments per STA-024 §3.2; note S/AL & ECRF discovery are optional per §3.1).
- `qualFilter` (`m4` / POSIX `expr`) MUST remain disabled (`406 Not Acceptable`, [G-39](../../docs/GAPS.md#g-39)).
- **Prior Art Note:** Before evolving future streaming or mutual-aid bindings, compare against the [IJIS/DHS CAD-to-CAD technical package](https://ijis.org/cadtocadpilot/) (AsyncAPI WebSocket + informative REST/SOAP bindings) and adopt any clean, openly usable conventions rather than duplicating effort.
