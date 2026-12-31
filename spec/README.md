# Seamline Incident Exchange (`SIX`) — v0.1 Specification

> **Status:** Draft v0.1 (working name: *Seamline Incident Exchange*, abbreviated `SIX` pending a second independent implementation).
> **License:** Dual-licensed under **`MIT OR Apache-2.0`** across every independently authored artifact in this directory (specification text, JSON Schemas, examples, and conformance fixtures). See [LICENSE-MIT](../LICENSE-MIT) and [LICENSE-APACHE](../LICENSE-APACHE).

## Design Principle

> **Make it easy to publish what you know. Make it impossible to claim more than you know. Make every additional capability earn its complexity.**

`SIX` is a small, free-to-adopt protocol for sharing emergency incident and fleet information between different Computer-Aided Dispatch (CAD) systems, sidecars, regional boards, and allied response partners (mobile crisis, search and rescue, highway operations, campus safety, private EMS) — while staying anchored to existing adopted standards (**NENA-STA-021.1b** EIDO, **NENA-STA-024.1.1-2025** Conveyance, **APCO** common code registries, **IETF PIDF-LO**, **RFC 9110** HTTP, **RFC 7240** `Prefer: wait`, **RFC 9457** Problem Details, and **JSON Schema 2020-12**).

No membership, hosted service, central registry, NDA, or certification fee is required to implement or deploy `SIX`.

## Reading Order (~20 Minutes for Core)

| Document | Purpose | Status in v0.1 |
|---|---|---|
| [core.md](core.md) | Normative data model, identity, epistemic quality, reconciliation, safety reports, and conformance roles | **Mandatory Core** |
| [http.md](http.md) | Atomic JSON file & HTTPS binding (`ETag`, gzip, RFC 7240 `Prefer: wait`, RFC 9110 `PUT`, RFC 9457 errors, peering, TLS/mTLS/Bearer) | **Mandatory Core** |
| [extensions/fleet.md](extensions/fleet.md) | Off-incident fleet / unit readiness feed (`kind: "resources"`) | Optional v0.1 capability |
| [profiles/us-nena.md](profiles/us-nena.md) | US NENA/APCO registry identifiers, deterministic conditional EIDO compiler, STA-024 gateway | Optional capability |
| [extensions/procurement.md](extensions/procurement.md) | Vendor-neutral RFP acceptance language and conformance role matrix | Informative |

## Machine-Readable Schemas (`MIT OR Apache-2.0`)

All schemas target **JSON Schema Draft 2020-12** with `format` assertions explicitly enabled (RFC 3339 `date-time`):

- [schemas/common.schema.json](schemas/common.schema.json)
- [schemas/discovery.schema.json](schemas/discovery.schema.json)
- [schemas/incident-feed.schema.json](schemas/incident-feed.schema.json)
- [schemas/incident-detail.schema.json](schemas/incident-detail.schema.json)
- [schemas/resource-feed.schema.json](schemas/resource-feed.schema.json)

## Conformance & Verification

See [conformance/README.md](../conformance/README.md) for the positive, negative, and multi-step adversarial test suite, verified by the primary Rust independent validator and production `ReceiverEngine` (`cargo test --locked -p seamline-check -p seamline-six`), the standalone CLI (`seamline six check`), and a minimal zero-dependency Python 3 parity smoke check (`python3 scripts/check-six-conformance.py`).

## Informative Future Roadmap (Deferred Beyond v0.1)

v0.1 freezes strictly read-only observation, roster publication, detail timelines, attributed scene-security reports, and optional fleet feeds. Future capabilities will ship as separate versioned extensions (`ext:<namespace>:<name>`) only after independent v0.1 implementations prove the baseline:

- **Cross-Agency Incident Linking (Level 1):** Explicit asserted/mutually-confirmed `"related"`/`"unlink"` references between separate local CAD incidents without auto-merging or mutating peer databases (mapping to `NENA-STA-021.1b` `linkComponent`).
- **Opt-In Transactional Mutual Aid & Status Inquiries (Level 2):** Separately authorized durable inbox for `requestForService` and structured `statusInquiry` (e.g. confirming scene security for Fire/EMS entry), preserving strict `received ≠ accepted ≠ units en route` semantics aligned with `NENA-STA-024 §§3.8.1.11–12` (`182`/`180`/`200`).
- **Signed Snapshots:** Publisher-origin integrity over regional exchanges using an adopted signing profile (such as **RFC 9421 HTTP Message Signatures** or **RFC 7515** detached JWS) with complete test vectors.
- **By-Reference Multimedia & Restricted PII Compartments:** Authorized by-reference pointers (RFC 7852 precedent — `mediaType`, `sizeBytes`, `sha256`, `href`, `expiresAt`, never inline blobs) and opt-in caller/person/CJI compartments defaulting to `disclosure: "withheld"`.

## Licensing & Third-Party Standards Boundary

- Every file under `spec/` and `conformance/` is independently authored and licensed under `MIT OR Apache-2.0`.
- `SIX` references NENA, APCO, and IETF specifications by edition and section without redistributing NENA's unlicensed YAML schemas ([docs/GAPS.md](../docs/GAPS.md#g-01), [G-37](../docs/GAPS.md#g-37)) or copyrighted prose.
- Apache-2.0 §3 provides an explicit contributor patent grant for the software and artifacts in this repository; if `SIX` later grows into a multi-organization standards working group, a dedicated standards patent policy should be established separately.
- All examples and fixtures use invented data and reserved `.example` domains (RFC 2606) only.
