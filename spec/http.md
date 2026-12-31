# Seamline Incident Exchange (`SIX`) HTTP Binding — v0.1

**License:** `MIT OR Apache-2.0`

This document defines the mandatory network binding for `SIX` v0.1 over HTTPS, built directly on adopted HTTP standards (**RFC 9110**, **RFC 7240**, **RFC 9457**, **RFC 9700**, **RFC 9852**) so ordinary HTTP clients, reverse proxies, and static file hosts can participate without WebSocket state machines or message brokers.

---

## 1. Endpoints and Error Format

| Method & Path | Required For | Purpose |
|---|---|---|
| `GET /six/v1` | All HTTP servers | Capability discovery manifest ([schemas/discovery.schema.json](schemas/discovery.schema.json)): supported versions, authorized feeds, roles, limits, extensions, and default registry editions. |
| `GET /six/v1/feeds/{feed}` | Mandatory (Level 0) | Atomic operational roster or observation feed ([schemas/incident-feed.schema.json](schemas/incident-feed.schema.json), or [schemas/resource-feed.schema.json](schemas/resource-feed.schema.json) for `kind: "resources"`). |
| `GET /six/v1/feeds/{feed}/incidents/{id}` | Optional Detail capability | Full incident detail including chronological `timeline` and structured `safety.reports[]` ([schemas/incident-detail.schema.json](schemas/incident-detail.schema.json)). |
| `GET /six/v1/feeds/{feed}/incidents/{id}/eido` | Optional EIDO Gateway capability | Authorized individual NENA-STA-021.1b EIDO 1.0 (`Content-Type: application/emergency.eido+json; version="1"`), subject to applicable auth and data-rights policy. |
| `PUT /six/v1/feeds/{feed}` | Optional Exchange capability | Atomic publisher creation or replacement of one feed at a hosted/regional exchange. |

- **One Mandatory Feed Representation:** `GET /six/v1/feeds/{feed}` ALWAYS returns the `SIX` JSON envelope (`Content-Type: application/json; charset=utf-8`). Native EIDO exchange uses the dedicated `/incidents/{id}/eido` endpoint or standard `NENA-STA-024` endpoints so receivers never implement two competing roster envelopes.
- **Standard Error Responses (RFC 9457):** HTTP `4xx`/`5xx` error responses SHOULD use `Content-Type: application/problem+json` (**RFC 9457** Problem Details for HTTP APIs) with `type`, `title`, `status`, and `detail`.

---

## 2. Caching, Compression, and Limits

1. **Conditional Requests (RFC 9110):**
   - Servers MUST return a strong `ETag` that changes whenever `(generation, sequence)` changes.
   - Compressed (`gzip`) and uncompressed representations MUST carry distinct strong `ETag` values per RFC 9110 §8.8.3.3 (e.g. `"g8-4821-gzip"` vs `"g8-4821"`).
   - Clients SHOULD send `If-None-Match`; unchanged feeds return `304 Not Modified` with empty body.
   - Responses carrying operational incident data MUST include `Cache-Control: private, no-store` so shared proxies never cache emergency records.
2. **Compression:** Servers and clients SHOULD support `Accept-Encoding: gzip`.
3. **Pre-Parse Size Ceilings:**
   - Default ceilings (advertisable in `GET /six/v1`): **1 MiB** compressed / **10 MiB** decompressed for a roster feed; **1 MiB** decompressed for a single incident detail document.
   - Receivers MUST enforce both compressed and decompressed byte caps before handing bytes to a JSON parser.

---

## 3. Polling Defaults and Optional Low-Latency Long-Poll

### 3.1 Baseline Polling (Mandatory)

Recommended initial operational targets (configurable per deployment):
- Receiver poll interval: **5 seconds**
- Upstream CAD verification interval (`source.verifiedAt`): **10 seconds**
- Stale-feed alert threshold: **30 seconds** without fresh transport OR upstream source verification

### 3.2 Optional Long-Poll (`Prefer: wait`, RFC 7240)

Servers advertising `longPoll` in `GET /six/v1` support RFC 7240 §4.3 on `GET /six/v1/feeds/{feed}`:

```http
GET /six/v1/feeds/pinecrest-fire HTTP/1.1
If-None-Match: "g8-4821-gzip"
Prefer: wait=20
Accept-Encoding: gzip
```

- If a newer `(generation, sequence)` is already available or arrives within `wait` seconds (clamped to server max, e.g. `30s`), the server responds immediately with `200 OK` and `Preference-Applied: wait=20`.
- If the wait expires with no change, the server responds `304 Not Modified`.
- Servers that do not implement long-poll ignore `Prefer` per RFC 7240 and reply immediately (`200` or `304`).

---

## 4. Topologies and Regional Exchange Publication (`PUT`)

### 4.1 Direct Peering vs. Regional Exchange (NAT-Friendly Default)

```text
Direct:
  CAD A -> Sidecar A <--- HTTPS GET --- Sidecar B <- CAD B
                     --- HTTPS GET --->

Both sites behind firewalls/NAT (adoption default):
  CAD A -> Sidecar A -- outbound TCP 443 (PUT/GET) --+
                                                     +--> Regional Exchange
  CAD B -> Sidecar B -- outbound TCP 443 (PUT/GET) --+
```

- A county, regional authority, or participating agency can host the exchange.
- **Transparency:** A regional exchange can inspect data in transit/rest; deployments unwilling to delegate that trust use direct peering over an approved private network.

### 4.2 Conditional `PUT` & Generation Fencing (RFC 9110 §13.1)

Because `generation` identifiers are opaque and unordered, exchanges MUST enforce explicit RFC 9110 §13.1 preconditions on `PUT /six/v1/feeds/{feed}`:

1. **Initial Feed Creation:** Publishers MUST send `If-None-Match: *` when bootstrapping a feed that does not yet exist (`201 Created` with strong `ETag`; `412 Precondition Failed` if already created).
2. **Normal Replacement (Same Generation):** Publishers MUST send `If-Match: "<current-strong-etag>"` with the same `generation` and strictly higher `sequence` (`200 OK` with new strong `ETag`; `412 Precondition Failed` if stale ETag, `409 Conflict` if non-increasing `sequence`).
3. **Authorized Generation Reset:** Starting a new `generation` requires presenting `If-Match: "<current-strong-etag>"` (proving the publisher observed the prior head, fencing zombie writers from an old generation) with a new `generation` UUID and `sequence: 0` (or an explicit out-of-band administrative reset).
4. **Exchange Integrity Rules:**
   - Bind each authenticated publisher identity strictly to its authorized `publisher` namespace and `feed` list.
   - NEVER modify `source.verifiedAt` or fabricate heartbeats on a publisher's behalf.
   - Isolate per-recipient feeds strictly so Agency B cannot read Agency C's authorized feed.

---

## 5. Transport Security and Authentication

### 5.1 Decoupling File Export from Network Security

A CAD or sidecar MAY write an atomic JSON feed file locally (write-temp-then-rename) using OS filesystem permissions, while a dedicated reverse proxy or network gateway handles TLS, certificates, and access control.

### 5.2 Network Authentication Profiles

All network bindings MUST use **HTTPS with TLS 1.3** (RFC 9852 direction; TLS 1.2 permitted only where legacy platform policy mandates it). Anonymous production feeds are **FORBIDDEN**.

1. **Mutual TLS (mTLS — Reference Default):** Client X.509 certificate authenticated against an explicit peer/regional CA bundle (or NG9-1-1 PCA bundle where applicable). Enrollment uses locally generated keys, a short-lived single-use invitation, out-of-band agency/endpoint verification, and explicit reciprocal feed grants with rotation and immediate revocation.
2. **Optional Read-Only Compatibility (Scoped Bearer over TLS):** For web/cloud environments behind TLS-terminating load balancers where mTLS is impractical, short-lived, audience-restricted, feed-scoped `Authorization: Bearer <token>` credentials conforming to RFC 9700 §2.3 MAY be used. Tokens MUST NOT appear in URLs or query strings.

### 5.3 Deferred: Publisher-Signed Snapshots

End-to-end publisher signing over untrusted regional exchanges is **deferred from v0.1** (no custom signature header is defined in v0.1). When added in a future extension, it SHOULD adopt an existing standard profile — such as **RFC 9421 (HTTP Message Signatures)** or **RFC 7515 (detached JWS)** — backed by complete interoperability fixtures and downgrade-prevention rules.
