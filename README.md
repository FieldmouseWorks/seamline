# Seamline

Working name. An open reference implementation of the standards that already
exist for moving incident information between dispatch systems, with every gap
in those standards written down beside the choice made for it.

The format is NENA's Emergency Incident Data Object (EIDO, NENA-STA-021.1b).
This first step takes an incident from a made-up CAD feed, converts it to
EIDO, and checks the result. All data is invented; the agencies, people and
addresses do not exist.

**Status:** an experiment. Not for production, and not for real incident data.

## What is here

| Crate | What it does |
|---|---|
| `seamline-eido` | Types for a small profile of EIDO. Invalid values are refused when built or parsed. |
| `seamline-check` | Independent raw-JSON checker against NENA's schema and 28 rules from the standard's text, plus a 35-defect self-test covering every rule. |
| `seamline-sim` | A made-up CAD feed, a mapping file for its codes, and the adapter from one to EIDO. |
| `seamline-cli` | The `seamline` command (`sim`, `adapt`, `check`, `demo`, `codes`). |

- [docs/ROADMAP.md](docs/ROADMAP.md) holds the direction, the milestones and the decisions.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) documents crate boundaries, CLI contracts and M2/M3 security boundaries.
- [docs/GAPS.md](docs/GAPS.md) lists where the standards leave something open or disagree with themselves, and what this project does in each case.

## Prerequisites

- Rust toolchain `>= 1.97` (edition 2024)
- `curl` and `sha256sum` to fetch NENA's pinned OpenAPI schema

## Try it

Run from the repository root (the default schema and mapping paths are relative
to it):

```bash
scripts/fetch-nena-schema.sh --with-sample         # NENA's schema, pinned and checksummed; not committed
cargo run -p seamline-cli -- demo --out out        # a structure fire in six snapshots, converted and checked
cargo run -p seamline-cli -- check out/4-ons.eido.json
cargo run -p seamline-cli -- check --format json out/4-ons.eido.json
cargo run -p seamline-cli -- codes incident-type --filter FSTRU
cargo test --workspace
```

Both `seamline check` and `seamline demo` fail closed if NENA's schema file is
missing; pass `--schema <path>` to point at a copy elsewhere, or `--no-schema`
to explicitly run the rules alone. The three schema-dependent tests also fail
without it unless waived on purpose with `SEAMLINE_SKIP_SCHEMA_TESTS=1`.

No real system has read these EIDOs yet. They pass NENA's schema and all 28
rules here; everything beyond schema conformance rests on this project's own
checks until tested against a real receiver.

## The mapping file

An agency keeps its own codes. A plain file says what each one means in the
standard's common lists; see
[fixtures/mappings/harlow-county-911.toml](fixtures/mappings/harlow-county-911.toml).
Every common value is checked when the file is read, and a code the file does
not cover stops the conversion by name. Use `seamline codes` to browse valid
values in any embedded Chapter 3 registry without reading source code.

## Credit

Rules R1 to R12 follow the rule set of the static check published with Jungeun
Kim's *EIDO Incident Transfer Acceptance Test Specification*, version 0.1
(2026, DOI 10.5281/zenodo.24136813), whose scripts are MIT-licensed. EIDO and
its code lists are NENA's; the common incident types and disposition codes
come from APCO ANS 2.103.2-2019 and 1.111.2-2018.

## License

Working default: MIT or Apache-2.0, at your option (see `docs/ROADMAP.md`
under open decisions).
