# Seamline

Working name. An open reference implementation of the standards that already
exist for moving incident information between dispatch systems, with every gap
in those standards written down beside the choice made for it.

The format is NENA's Emergency Incident Data Object (EIDO, NENA-STA-021.1b).
All data in this repository is invented; the agencies, people and addresses do
not exist.

**Status:** an experiment. Not for production, and not for real incident data.

## What is here

| Crate | What it does |
|---|---|
| `seamline-eido` | Typed EIDO profile, validated identifiers, RFC 5139/5491 2D & 3D PIDF-LO writer, and Chapter 3 code lists. |
| `seamline-check` | Independent raw-JSON checker against NENA's schema and 28 rules from the standard's text, plus a 35-defect self-test covering every rule. |
| `seamline-map` | Reusable versioned mapping files (`mapping_version = 1`), source-agnostic incident model, and collision-checked EIDO adapter. |
| `seamline-sim` | Synthetic multi-discipline CAD scenarios (`structure_fire`, `freeway_overpass_crash`, `pinecrest_incidents`). |
| `seamline-ticketscad` | Live adapter for unmodified TicketsCAD v4 (`X-Webhook-Signature-V2` verification, External API v1 client, state bridge, civic/datetime normalization, incomplete-narrative advisories). |
| `seamline-convey` | NENA-STA-024.1.1-2025 mTLS conveyance: WebSocket subscribe/notify (`emergency-ent1.1`/`1.0`), Retrieval Service (`/IncidentData/v1`), local replaceable test CA, and section 3.14 audit logging. |
| `seamline-board` | View-only multi-agency CAD console subscribing to multiple STA-024 mTLS feeds with separate Holding/Active/Closed bands, common labels + optional local-code reveal, 30s stale-feed detection, and SSE live updates. |
| `seamline-cli` | The `seamline` command (`sim`, `adapt`, `check`, `demo`, `codes`, `ticketscad`, `convey`, `board`). |

- [docs/ROADMAP.md](docs/ROADMAP.md) holds the direction, the milestones and the decisions.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) documents crate boundaries, CLI contracts and M2/M3 security boundaries.
- [docs/GAPS.md](docs/GAPS.md) lists where the standards leave something open or disagree with themselves, and what this project does in each case.

## Prerequisites

- Rust toolchain `>= 1.97` (edition 2024)
- `curl` and `sha256sum` to fetch NENA's pinned OpenAPI schema
- Optional: `xmllint` (`libxml2`) and `python3` to run independent IETF/OGC XSD validation on embedded PIDF-LO XML

## Try it

Run from the repository root (the default schema and mapping paths are relative
to it):

```bash
scripts/fetch-nena-schema.sh --with-sample                          # NENA's schema, pinned and checksummed; not committed
cargo run -p seamline-cli -- demo --scenario fire --out out/fire    # structure fire (Fire + EMS)
cargo run -p seamline-cli -- demo --scenario overpass --out out/overpass  # joint PD + State Patrol + Fire + EMS overpass crash
cargo run -p seamline-cli -- check --format json out/overpass/5-ons.eido.json
cargo run -p seamline-cli -- codes incident-type --filter MVA
cargo test --workspace
```

To independently validate every emitted PIDF-LO payload against the
authoritative IETF/IANA/OGC XSD schemas (`RFC 3863`, `4119`, `4479`, `5139`,
`OGC GML 3.1.1`):

```bash
scripts/validate-pidf-xsd.sh out/fire/*.eido.json out/overpass/*.eido.json
# On NixOS: nix-shell -p libxml2 --run "scripts/validate-pidf-xsd.sh out/fire/*.eido.json out/overpass/*.eido.json"
```

To stream live incidents from an unmodified TicketsCAD v4 instance via signed
webhooks (`X-Webhook-Signature-V2`) and External API v1, or pull a single
incident:

```bash
export TICKETSCAD_URL="http://127.0.0.1:18081"
export TICKETSCAD_TOKEN="..."
export TICKETSCAD_WEBHOOK_SECRET="..."

cargo run -p seamline-cli -- ticketscad listen \
  --bind 0.0.0.0:18082 \
  --source-offset -05:00 \
  --out out/ticketscad
cargo run -p seamline-cli -- ticketscad pull --incident 1 --source-offset -05:00
```

To move EIDOs between two separate processes using **NENA-STA-024.1.1-2025**
over mutual TLS (`emergency-ent1.1` WebSocket subscribe/notify + Retrieval API):

```bash
cargo run -p seamline-cli -- convey init-ca --out out/m2-pki
# Terminal 1 (notifier):
cargo run -p seamline-cli -- convey serve --bind 127.0.0.1:18443 \
  --ca out/m2-pki/ca.pem --cert out/m2-pki/server.pem --key out/m2-pki/server.key
# Terminal 2 (subscriber):
cargo run -p seamline-cli -- convey subscribe \
  --url wss://localhost:18443/IncidentData/subscribe \
  --ca out/m2-pki/ca.pem --cert out/m2-pki/client.pem --key out/m2-pki/client.key \
  --min-rate 5 --out out/m2-received
# Terminal 3 (publisher):
cargo run -p seamline-cli -- convey publish --url https://localhost:18443 \
  --ca out/m2-pki/ca.pem --cert out/m2-pki/client.pem --key out/m2-pki/client.key \
  --delay-ms 200 out/overpass/*.eido.json
```

To launch the **view-only multi-agency shared incident board** (M3) in one
command — spinning up two independent mTLS STA-024 feeds (Harlow County 911 +
Pinecrest Metro 911 with ten-codes) and opening the CAD console on
`http://127.0.0.1:18080`:

```bash
cargo run -p seamline-cli -- board demo
# Optional: watch live stale-feed detection by dropping Pinecrest after 10s:
cargo run -p seamline-cli -- board demo --drop-pinecrest-after 10
```

Or attach the board to existing external STA-024 mTLS notifiers:

```bash
cargo run -p seamline-cli -- board serve \
  --bind 127.0.0.1:18080 \
  --ca out/m2-pki/ca.pem --cert out/m2-pki/client.pem --key out/m2-pki/client.key \
  --min-rate 10 --stale-after 30 \
  --source "harlow=Harlow County 911=wss://localhost:18443/IncidentData/subscribe" \
  --source "pinecrest=Pinecrest Metro 911=wss://localhost:18444/IncidentData/subscribe"
```

Both `seamline check` and `seamline demo` fail closed if NENA's schema file is
missing; pass `--schema <path>` to point at a copy elsewhere, or `--no-schema`
to explicitly run the rules alone. Schema-dependent tests (including STA-024
WebSocket schema checks) also fail without fetched schemas unless waived on
purpose with `SEAMLINE_SKIP_SCHEMA_TESTS=1`.

M1 proved live EIDO generation from an unmodified external CAD (TicketsCAD v4
in rootless `podman`), M2 proved multi-process EIDO conveyance over mutual TLS
using NENA-STA-024.1.1-2025, and M3 proved the view-only multi-agency board
consuming two independent mTLS STA-024 feeds with separate Holding/Active
queues, incomplete-narrative warnings, and 30-second stale-feed detection.

## The mapping file

An agency keeps its own codes. A versioned TOML file (`mapping_version = 1`)
says what each code means in the standard's common lists; compare
[fixtures/mappings/harlow-county-911.toml](fixtures/mappings/harlow-county-911.toml)
and
[fixtures/mappings/pinecrest-metro-911.toml](fixtures/mappings/pinecrest-metro-911.toml)
(two fictional centers with completely different local codes converging to the
same EIDO common values). Every common value is checked when the file is
read, and an unmapped local code stops conversion by name. Use `seamline codes`
to browse valid values in any embedded Chapter 3 registry.

## Credit

Rules R1 to R12 follow the rule set of the static check published with Jungeun
Kim's *EIDO Incident Transfer Acceptance Test Specification*, version 0.1
(2026, DOI 10.5281/zenodo.24136813), whose scripts are MIT-licensed. EIDO and
its code lists are NENA's; the common incident types and disposition codes
come from APCO ANS 2.103.2-2019 and 1.111.2-2018.

## License

Working default: MIT or Apache-2.0, at your option (see `docs/ROADMAP.md`
under open decisions).
