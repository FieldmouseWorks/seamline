# Security Policy

## Scope and operational status

Seamline is an open reference implementation of NENA EIDO (`NENA-STA-021.1b`)
and EIDO Conveyance (`NENA-STA-024.1.1-2025`). It is **not certified for
production 911 operations** and must **never** be fed live incident data,
personal information (PII/PHI), agency credentials, or Criminal Justice
Information (CJI).

**Do not include real agency names, real CAD exports, real incident numbers,
keys, or CJI in GitHub issues, pull requests, or security reports.**

Even as a reference implementation, Seamline models real public-safety trust
boundaries in code:

- `#![forbid(unsafe_code)]` across the entire Rust workspace.
- Mutual TLS (`rustls`) enforced on all `seamline-convey` server endpoints
  (WebSocket subscribe/notify, `/IncidentData/v1`, and `/publish`), with
  replaceable PEM trust stores; client connectors take explicit caller-supplied
  `wss://` / `https://` URLs.
- Constant-time HMAC-SHA256 verification (`X-Webhook-Signature-V2`), timestamp
  replay window, delivery deduplication, and a 1 MiB pre-parse body cap on
  `seamline-ticketscad` webhooks.
- Pre-parse frame caps (`64 KiB` subscribe requests, `10 MiB` EIDO payloads) and
  zero `m4` / `expr` execution: `seamline-convey` refuses `qualFilter` on
  otherwise valid subscriptions with `406 Not Acceptable` (and malformed or
  conflicting subscription requests with `400`, see
  [docs/GAPS.md](docs/GAPS.md#g-39)).
- Server-side HTML stripping on untrusted EIDO `notesActionComments` and strict
  read-only HTTP methods on `seamline-board`.

## Reporting a vulnerability

If you discover a security bug — such as an mTLS verification bypass, webhook
signature/replay bypass, XSS in `seamline-board`, memory-exhaustion / frame-cap
bypass, or parser panic on untrusted input:

1. **Please do not open a public issue** for an unpatched vulnerability.
2. Report it privately using GitHub Security Advisories:
   <https://github.com/FieldmouseWorks/seamline/security/advisories/new>
3. Include a minimal **synthetic** reproduction (never real incident data), the
   affected crate(s), and any suggested fix if you have one.

We will acknowledge reports and coordinate a fix and disclosure timeline as
promptly as possible.
