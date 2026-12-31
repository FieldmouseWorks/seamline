# Seamline Incident Exchange (`SIX`) Core Specification — v0.1

**License:** `MIT OR Apache-2.0`
**Key words:** `MUST`, `MUST NOT`, `REQUIRED`, `SHOULD`, `SHOULD NOT`, and `MAY` are used as in RFC 2119 / RFC 8179.

---

## 1. Scope and Authority Boundaries

`SIX` Core v0.1 standardizes **read-only publication and observation of emergency incidents** between disparate dispatch systems, sidecars, regional boards, and allied response organizations.

### 1.1 Non-Negotiable Authority Invariant

**Each publishing system remains the sole authority (System of Record) over its own incidents, resources, remarks, and release policy.**

- Level 0 (`SIX` Core) is strictly **read-only**. Receiving an incident feed grants zero authority to create local calls automatically, tone/page units, modify remote incidents, or dispatch another agency's resources.
- The model is framed around **organizations, incidents, resources, observations, and requests**. Traditional Police, Fire, and EMS PSAPs are first-class profiles, while non-PSAP partners (mobile crisis / 988 centers, search and rescue, highway/DOT desks, campus safety, utilities, private EMS) can publish valid feeds without claiming to be a PSAP.

### 1.2 Epistemic Honesty

`SIX` is an executable agreement about what a receiving dispatcher is entitled to believe:

1. **Local facts are preserved verbatim** alongside optional common registry codes.
2. **Uncertainty is explicit.** A missing, unmapped, technically truncated, or policy-redacted field MUST be represented honestly — never fabricated or silently presented as empty.
3. **Source limits are declared.** A dispatch-only paging feed MUST NOT impersonate an authoritative active-call roster.

---

## 2. Envelope, Agency Model, and Clocks

A `SIX` Core incident feed is a single UTF-8 JSON document conforming to [schemas/incident-feed.schema.json](schemas/incident-feed.schema.json).

### 2.1 Feed Envelope Fields

| Field | Required | Meaning |
|---|---|---|
| `version` | Yes | Protocol version string (`"0.1"`). |
| `kind` | Yes | `"incidents"` for incident feeds (see [extensions/fleet.md](extensions/fleet.md) for `"resources"`). |
| `publisher` | Yes | Lowercase DNS hostname/identifier of the authenticated publishing system (e.g. `cad.harlow.example`). |
| `agency` | Yes | Lowercase DNS identifier of the originating dispatch center or publishing organization (e.g. `harlow.example`). |
| `agencies` | No | Directory of participating agencies referenced in the feed, each with `id`, `name`, optional `externalIds[]` (`system`, `value` as strings preserving leading zeros, e.g. `ori`, `fdid`). |
| `feed` | Yes | Stable recipient-scoped feed slug (e.g. `pinecrest-fire`). |
| `generation` | Yes | Opaque writer generation ID (UUID recommended). Changes ONLY on an explicit publisher reset requiring fresh reconciliation. |
| `sequence` | Yes | Strictly increasing non-negative integer incremented on every feed replacement (including source verification heartbeats). |
| `publishedAt` | Yes | RFC 3339 UTC timestamp when this feed representation was generated. |
| `registries` | No | Map of feed-default namespaced registry identifiers (e.g. `incidentType: "nena:sta021.1b:3.2"`). Registry IDs are identifiers only; receivers MUST NOT dereference them over the network. |
| `mappingRevision` | No | Opaque version string identifying the agency codebook mapping active when this feed was built. |
| `source` | Yes | Source class, closure capability, coverage, and upstream verification clock (§2.3). |
| `incidents` | Yes | Array of authorized incident projections. |

### 2.2 Three-Tier Agency Model

To support consolidated PSAPs, holding calls with no units assigned yet, and mutual-aid unit tracking, `SIX` separates three distinct agency concepts:

1. **Publishing System / PSAP (`publisher`, `agency`):** The CAD instance and dispatch center publishing the feed.
2. **Serving Jurisdiction (`incident.servingAgencies[]`):** The intended responding PD, Fire District, EMS, or allied agency (with optional per-agency `discipline`, `beat`, `dispatchGroup`, `radioChannel`). Present even while a call is `holding` with zero units assigned.
3. **Resource Owner (`units[].agency`):** The agency that owns each assigned unit.

**Standard Filter Semantics:**
- **Home Agency** matches incidents whose `servingAgencies[]` includes the configured agency (even with `units: []`).
- **Home Units** matches incidents having at least one **currently active (non-cleared) assignment** in `units[]` whose `agency` equals the configured agency — including calls published by neighboring centers. Once all home units clear, the call MUST stop matching Home Units.

### 2.3 Two Source Classes and Three Independent Clocks

Every feed declares `source`:

```json
{
  "mode": "roster",
  "closures": "explicit",
  "coverage": "complete",
  "verifiedAt": "2026-12-03T17:59:38Z",
  "lastObservationAt": "2026-12-03T17:59:33Z"
}
```

- **`source.mode`:**
  - `"roster"`: Represents the publisher's current authorized inventory of active/holding (and recently closed) incidents.
  - `"observations"`: Represents incidents observed via an export or notification stream (e.g. dispatch paging, email/SMTP, one-way XML drop). MUST NOT be treated as an authoritative active-call inventory.
- **`source.closures`:** `"explicit"` | `"inferred"` | `"unavailable"`.
- **`source.coverage`:** `"complete"` | `"partial"` | `"unknown"`.

Receivers MUST track **three independent clocks** and never conflate them:

1. **Transport age:** Time since the receiver's last successful HTTP `200`/`304` fetch.
2. **Source verification age (`source.verifiedAt`):** Time since the publisher actually confirmed the upstream CAD was readable. An intermediary exchange MUST NEVER advance `source.verifiedAt` on a publisher's behalf. A passive listener (such as an SMTP inbox receiving no mail) MUST set `verifiedAt: null`. Receivers MUST evaluate freshness using exact sub-second duration comparisons (never truncating to whole seconds) and MUST reject implausibly future `source.verifiedAt` timestamps exceeding a small forward clock-skew tolerance (recommended default: **5 seconds**) as unverified.
3. **Incident age (`incident.updatedAt`):** Time since the incident itself last changed. A quiet incident can still be current and live.

---

## 3. Incident, Detail, Quality, and Safety Model

### 3.1 Identity and Ordering

- Canonical incident identity is **`(publisher, id)`**. `id` MUST be allocated once per source incident lifetime and persisted across adapter restarts; display call numbers (`number`) can repeat, change, or collide and MUST NOT replace `id`.
- If a genuine upstream NENA Incident Tracking Identifier exists, carry it in `trackingId`. Publishers MUST NOT fabricate ESInet tracking IDs where none exist.
- **Ordering uses strictly increasing durable `revision` integers — NEVER timestamps.** Multiple distinct dispatch transitions routinely share identical second-granularity CAD timestamps.
- `detailRevision` is an independent monotonically increasing integer for the incident's detail document (timeline/remarks/safety), so unit status changes on the roster do not invalidate unchanged narratives — and policy redactions MUST bump `detailRevision`.

### 3.2 Incident Roster Fields

| Field | Required | Semantics |
|---|---|---|
| `id` | Yes | Stable publisher-scoped incident identifier. |
| `number` | No | Local CAD display incident/CFS number. |
| `trackingId` | No | Genuine upstream NENA tracking URN, if issued. |
| `revision` | Yes | Monotonic integer (`>= 1`) incremented on any change to this incident. |
| `detailRevision` | No | Monotonic integer (`>= 1`) incremented on detail/remark/redaction changes. |
| `openedAt` | Yes | RFC 3339 timestamp when incident opened, or `null` if unknown. Receivers compute live elapsed time locally from `openedAt`. |
| `updatedAt` | Yes | RFC 3339 timestamp of last observed incident change, or `null` if unknown. |
| `type` | Yes | `{ local, text?, common?, unmapped? }`. An unmapped local code MUST emit `common: null` (or omit `common`) with `unmapped: true` — it MUST NOT suppress the incident from the feed. |
| `status` | Yes | `{ local, common?, queue }`. |
| `priority` | No | `{ local?, common? }`. `priority.common` is an **integer `0..=10` where `10` is highest priority** (aligned with NENA-STA-021 §2.9). Unknown common priority MUST be omitted (never defaulted to `0`) and sorted separately from ranked calls. |
| `disciplines` | No | Unique array of `"police" | "fire" | "ems" | "crisis" | "rescue" | "other" | "unknown"`. `"unknown"` MUST NOT be combined with any known discipline. |
| `servingAgencies` | No | Array of `{ agency, discipline?, beat?, dispatchGroup?, radioChannel? }`. |
| `radioChannel` | No | Primary working radio channel/talkgroup (subject to disclosure policy). |
| `location` | Yes | Location object (§3.4). |
| `units` | No | Array of current unit assignments (§3.5). |
| `dispositions` | No | Array of `{ local?, common?, agency?, primary? }` (`primary` optional; zero, one, or multiple primary dispositions permitted per NENA-STA-021 §2.14). |
| `safetyReportAvailable` | No | Boolean indicator that one or more structured safety reports exist on Detail. Rosters MUST NOT display an unqualified "SAFE TO ENTER" badge. |
| `quality` | Yes | Two-axis epistemic quality map (§3.6). |

### 3.3 Exact Queue Classification (`status.queue`)

| Value | Meaning |
|---|---|
| `scheduled` | Awaiting a planned future activation. |
| `holding` | Awaiting **initial** dispatch (requires positive source evidence or complete capture with zero prior assignments). |
| `working` | Operational response is in progress (does NOT require a physical vehicle; covers phone crisis intervention, group dispatch, etc.). |
| `open_unassigned` | Previously worked, still open in CAD, with no currently active assignments confirmed. |
| `closed` | Source explicitly closed the incident. |
| `cancelled` | Source explicitly cancelled the incident. |
| `unknown` | Available evidence cannot establish the operational phase. |

**Invariant:** An incident that has previously been worked (`working`) MUST NOT regress to `holding` merely because its assigned units cleared while the incident remains open. When assignment history is complete, it transitions to `open_unassigned`; after an uncertain restart without assignment history, it becomes `unknown`.

### 3.4 Location

```json
{
  "text": "418 N Granary St, Riverbend, KS",
  "placeName": "Granary Elevator",
  "civic": {
    "country": "US", "state": "KS", "city": "Riverbend",
    "houseNumber": "418", "prefixDirection": "North",
    "street": "Granary", "streetType": "Street",
    "building": "A", "floor": "2", "unit": "B"
  },
  "crossStreets": ["Mill Road", "Depot Avenue"],
  "detail": "North conveyor loading bay",
  "point": {
    "lat": 38.5012, "lon": -98.2507, "altitudeM": 334.2,
    "verticalRef": "wgs84_ellipsoidal", "uncertaintyM": 12.0, "method": "GPS"
  }
}
```

- `placeName` ("Common Name") is independent of street address — a call with `placeName` and no street address is valid and MUST be preserved.
- `point.lat` and `point.lon` are all-or-nothing (half-pairs MUST be rejected).
- Floor designation (`civic.floor`), WGS 84 ellipsoidal altitude (`altitudeM`), and height above ground are distinct facts and MUST NOT be conflated.
- At least one of `text`, `placeName`, `civic`, `point`, or `availability: "unknown" | "withheld"` MUST be present.

### 3.5 Unit Assignments (`units[]`)

Separate **assignment identity** (`assignmentId`) from **resource identity** (`id`) and **radio callsign** (`callsign`) so a unit clearing and later being re-dispatched to the same incident remains unambiguous:

```json
{
  "assignmentId": "a-992",
  "agency": "riverbendfire.example",
  "id": "resource-184",
  "callsign": "E41",
  "kind": { "local": "ENG1", "common": "StructureFireEngineType1" },
  "status": { "local": "ONS", "primary": "NotAvailable", "secondary": ["OnScene"] },
  "active": true,
  "dispatchedAt": "2026-12-03T17:44:10Z",
  "statusAt": "2026-12-03T17:49:20Z"
}
```

- `active`: `true` while assigned to the incident; `false` once cleared/released while retained on the incident snapshot.
- Unknown timestamps (`dispatchedAt`, `statusAt`) MUST remain `null`/omitted — receivers MUST NOT present inferred arrival times as observed CAD timestamps.

### 3.6 Two-Axis Quality (`capture × disclosure`)

Every domain collection (`units`, `notes`, `unitHistory`, `location`, `safety`) carries two independent axes:

| Axis | Allowed Values | Meaning |
|---|---|---|
| `capture` | `complete`, `partial`, `unknown` | What the publisher/adapter can technically observe from the source CAD. |
| `disclosure` | `full`, `filtered`, `withheld`, `unknown` | What agency release policy allows **this recipient** to receive. |

Optional `reasons[]` machine tokens (e.g. `"upstream_preview"`, `"initial_entry_only"`, `"observed_since_startup"`, `"unmapped_code"`, `"policy_redacted"`) clarify *why* capture or disclosure is restricted.

- Missing quality entries default to `{ "capture": "unknown", "disclosure": "unknown" }`.
- An empty array (`units: []`, `timeline: []`) establishes "genuinely none exist" **ONLY** when `capture == "complete"` **and** `disclosure == "full"`.
- **Metadata sensitivity:** Release policy governs quality metadata itself. Where revealing that restricted notes exist is sensitive, the publisher MAY emit `disclosure: "unknown"` with no counts or reasons.

### 3.7 Incident Detail and Chronological Timeline

Served at `GET /six/v1/feeds/{feed}/incidents/{id}` ([schemas/incident-detail.schema.json](schemas/incident-detail.schema.json)), bound explicitly to `(publisher, feed, id, revision, detailRevision)`.

- **`timeline[]`**: Unified chronological event log containing `"remark"` entries (plain UTF-8 text ONLY — never raw HTML!) and `"unit_status"` / `"incident_status"` transitions, each with a stable `id`, `kind`, `at` (RFC 3339 or `null`), and optional `sequence` for resolving identical timestamps. Viewers typically render newest-first.
- **`quality.notes` and `quality.unitHistory`** are tracked independently so a CAD that provides full remarks but only observed-since-startup unit milestones can state both accurately.
- **Caller / person PII is excluded from Core v0.1.** Any future restricted-person compartment MUST default to `withheld` and require explicit recipient authorization. Release policy MUST apply to free-text remarks as well as structured fields.
- Small/static feeds MAY inline a bounded `timeline` directly on the roster when within size limits; busy feeds SHOULD serve narratives via the detail endpoint so unit status updates do not balloon roster bandwidth.

### 3.8 Scene Security Reports (`safety.reports[]`)

Because *"is the scene secure for Fire/EMS to enter?"* is a life-safety question where ambiguity kills, `SIX` models scene security strictly as **attributed, scoped, expiring reports** — never a bare boolean:

```json
{
  "safety": {
    "reports": [
      {
        "id": "report-31",
        "sceneStatus": "reported_secure",
        "reportedByAgency": "riverbendpd.example",
        "source": "dispatcher_confirmed",
        "scope": "North entrance and exterior staging",
        "appliesTo": ["fire", "ems"],
        "assertedAt": "2026-12-03T17:49:20Z",
        "expiresAt": "2026-12-03T17:51:20Z"
      }
    ]
  }
}
```

- `sceneStatus`: `"reported_secure"` | `"not_secure"` | `"staging_required"` | `"unknown"`.
- Optional `stagingLocation` reuses the common `location` schema.
- **Strict Non-Inference Rule:** Publishers and receivers MUST NEVER infer `reported_secure` from narrative text, AI summaries, unit statuses, incident types, or silence.
- **Mandatory Safeguards for Positive Reports:** Whenever `sceneStatus == "reported_secure"`, the report MUST include `reportedByAgency`, `source` (`"dispatcher_confirmed"` or `"on_scene_command"`), non-empty `scope`, non-empty `appliesTo`, `assertedAt`, and `expiresAt`.
- **Evaluation Rule:** An expired (`now >= expiresAt`), stale-feed, withdrawn, conflicting, or unverified report MUST NOT yield a current positive scene-secure indication; effective status MUST fall back to `"unknown"` (or preserve active conflict/not-secure warnings). Agency policy determines expiry duration.

---

## 4. Reconciliation Rules

Receivers MUST implement all of the following invariants:

1. **Atomic Validation:** Validate an entire feed document before atomically replacing local view state. A malformed feed MUST leave prior state intact and raise a parse/validation alert.
2. **Generation & Sequence Ordering:**
   - Within the same `generation`, a lower `sequence` is stale and ignored; an identical `sequence` with identical payload is a no-op duplicate; an identical `sequence` with different content is a **protocol error**.
   - A new `generation` resets feed reconciliation cleanly without deleting cached terminal closures prematurely.
3. **Incident Revision Ordering:** Within `(publisher, id)`, apply updates strictly by increasing `revision`, never by `updatedAt`. Older revisions MUST NOT overwrite newer revisions or resurrect `closed`/`cancelled` calls.
4. **Detail Revision & Redaction Hygiene:** Never attach a cached detail document with `detailRevision < roster.detailRevision` to a newer roster entry. When `detailRevision` advances (or `quality.notes.disclosure` tightens to `withheld`/`filtered`), receivers MUST immediately suppress superseded cached sensitive text until the new authorized detail is fetched.
5. **Failed Reads & Partial Rosters:** A failed upstream CAD read MUST NEVER be published as an authoritative empty roster (`incidents: []` with `coverage: "complete"`). A feed with `coverage != "complete"` MUST NOT remove previously known incidents.
6. **Disappearance vs. Closure:**
   - Terminal `closed`/`cancelled` incidents SHOULD be retained in the roster for a bounded reconciliation window (recommended: 15 minutes).
   - Disappearance from a `roster` feed indicates **loss of visibility**, NOT confirmed closure, unless explicitly preceded by `closed`/`cancelled`.
   - Withdrawal of recipient authorization MUST cause the receiver to purge restricted incident content per sharing policy.
7. **Observation Aging:** In `mode: "observations"` with `closures: "unavailable"`, a local receiver timeout MAY move old entries into an "aged observations" state, but MUST NEVER set `queue` to `closed`.
8. **Network Loss:** Losing transport reachability preserves permitted last-known incidents behind unmistakable stale/feed-lost indicators and active elapsed-since-pulse timers.

---

## 5. Binding Summary

`SIX` Core is transport-decoupled so a small CAD can emit an atomic local JSON file while a network gateway handles TLS and peering. The normative HTTP binding — `GET /six/v1`, `GET /six/v1/feeds/{feed}`, `GET /six/v1/feeds/{feed}/incidents/{id}`, optional `GET .../eido`, optional RFC 9110 conditional `PUT` regional exchange, RFC 9457 Problem Details errors, gzip, strong `ETag`, RFC 7240 `Prefer: wait`, and TLS 1.3 / mTLS / scoped Bearer — is defined in [http.md](http.md).

---

## 6. Conformance Roles and Extensibility

### 6.1 Conformance Roles

Implementations declare conformance per role rather than as an all-or-nothing monolith:

| Role | What the Implementation Proves |
|---|---|
| **Observation Exporter** | Emits valid `mode: "observations"` feeds with honest `closures` and `quality` metadata; never claims an authoritative roster. |
| **Roster Publisher** | Publishes and reconciles an authoritative `mode: "roster"` inventory with monotonic `(generation, sequence)` and `revision`, accurate `source.verifiedAt`, and terminal closure retention. |
| **Receiver** | Passes all positive, negative, and multi-step adversarial sequence tests in [conformance/](../conformance/README.md) (ordering, staleness, redaction suppression, safety expiry/conflict, Home Agency / Home Units filtering). |
| **Exchange** | Enforces publisher identity, `If-Match` generation fencing, per-recipient feed isolation, retention limits, and NEVER advances `source.verifiedAt` on a publisher's behalf. |
| **EIDO Gateway** | Implements the deterministic conditional `Core ↔ NENA-STA-021.1b` / `STA-024` profile in [profiles/us-nena.md](profiles/us-nena.md) with independently verified fidelity diagnostics. |

### 6.2 Three-Layer Validation

1. **Structural validity:** JSON Schema 2020-12 with RFC 3339 format assertions enabled.
2. **Registry validity:** Common codes verified against locally installed registry packs matching the feed's declared `registries` identifiers.
3. **Mapping validity:** Agency domain sign-off confirming local codes genuinely correspond to common registry semantics (never over-claiming e.g. generic crash → injury).

### 6.3 Extensibility

- Generic untyped `"extras": {}` catch-alls are **forbidden** in Core.
- Extensions use namespaced keys (`"ext:<namespace>:<name>"`) advertised in discovery (`GET /six/v1`).
- Optional extensions MAY be ignored by receivers that do not recognize them. Any extension that alters authorization, safety interpretation, or required field semantics MUST be listed in `criticalExtensions[]`; a receiver that does not understand a listed critical extension MUST refuse or visibly quarantine the record rather than silently misinterpreting it.
