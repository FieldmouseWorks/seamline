# Extension: Fleet / Resource Readiness (`kind: "resources"`) — v0.1

**Status:** Optional v0.1 Conformance Capability
**License:** `MIT OR Apache-2.0`
**Schema:** [../schemas/resource-feed.schema.json](../schemas/resource-feed.schema.json)

## Purpose

Dispatchers routinely monitor a top-level **Units** view alongside **Active Calls** to see off-incident unit availability (available in quarters, available on radio, out of service mechanical, training, staffed/unmanned) across neighboring mutual-aid jurisdictions without conflating fleet readiness with incident lifecycles ([docs/GAPS.md](../../docs/GAPS.md#g-36)).

## Contract

1. **Shared Envelope:** Reuses the exact `SIX` HTTP binding (`GET /six/v1/feeds/{feed}`, `ETag`, gzip, optional `Prefer: wait`) with `"kind": "resources"` and `"resources": [...]` instead of `"incidents"`.
2. **Identity:** Canonical resource identity is **`(agency, id)`**. `callsign` is the radio display label and MAY differ from stable `id`.
3. **Assignment Cross-Reference:** When a resource is currently assigned to a shared incident, it MAY include `assignedIncident: { publisher, id, assignmentId? }` — while keeping fleet availability lifecycle independent of incident lifecycle.
4. **Optional AVL:** A resource MAY carry `point` (2D/3D WGS 84 + `observedAt` + `uncertaintyM`) subject to explicit disclosure policy.
5. **Authority Invariant:** Reporting a resource as `"Available"` is purely situational awareness. It grants **zero authority** for a neighboring agency to dispatch or task that resource.
6. **NENA EIDO Mapping:** Compiles to NENA-STA-021.1b §2.4 non-incident EIDOs (unique string `0`: `urn:emergency:uid:incidentid:0:<element>`). Gateways and stores MUST key fleet records by `(agency, id)` (or `(issuingElement, resource.$id)`), NEVER by the shared root `$id`.
