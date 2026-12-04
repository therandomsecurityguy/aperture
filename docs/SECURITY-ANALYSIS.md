# Aperture security analysis — December 2026

Scope: full repository at the release-cycle commit (sensor Go module,
server TypeScript, CI workflows, contract fixtures). Method: dependency
audits (`npm audit`, `govulncheck`), manual code review of the
security-critical paths, and the standing CI gates.

## Summary

| Area | Result |
|---|---|
| Go dependencies (govulncheck) | **0 vulnerabilities** |
| npm dependencies | **0 vulnerabilities** after fixes below |
| PQC-only rule (CI audit) | holds — 86 files scanned |
| Cross-language crypto interop | passes both directions |
| Findings fixed in this pass | 2 dependency issues, 1 hardening gap |
| Residual risks | documented below, none blocking |

## Fixed in this pass

### 1. zod < 4.6.6 — memory exhaustion (HIGH, GHSA-mrhx-c7xc-m3w5)
Oversized constrained collections could exhaust memory during
validation — directly relevant since ingest validates untrusted sensor
payloads. **Fixed:** upgraded to zod ^4.6.7. All 60 tests pass on v4
(schema API compatible for our usage); the shared contract fixtures
still validate identically on both sides.

### 2. esbuild ≤ 0.24.2 via drizzle-kit (MODERATE, GHSA-67mh-4wv8-2f99)
Dev-server request forgery. Dev-only toolchain, never shipped, but
**fixed** via an npm override pinning `@esbuild-kit/core-utils`'s
esbuild to ^0.25.12. `npm audit` now reports 0.

### 3. Unbounded request bodies (hardening gap)
`arrayBuffer()` on ingest/capture and `req.json()` on control endpoints
had no wire-size cap — a memory-exhaustion vector independent of zod.
**Fixed:** route-level `bodyLimit` (ingest 32 MB, capture 64 MB) plus a
global 1 MB JSON cap on `/api/*` (binary routes exempted).

## Reviewed and found sound

- **Crypto:** ML-KEM-1024 + AES-256-GCM seal format byte-identical across
  Go/TS; header authenticated as AAD; fresh encapsulation per seal;
  deterministic ML-DSA vectors match; fail-closed paths tested (wrong
  key, tamper, truncation, missing keys). No classical asymmetric
  primitives anywhere in controlled code (CI-enforced).
- **Secrets handling:** raw secrets never ship (on-device redaction +
  schema canary rejecting unmasked evidence); user tokens stored as
  sha256 hashes only; decoy values shown once, fingerprints only;
  capture is ciphertext-only with audit-logged retrieval.
- **Injection surfaces:** all DB access via Drizzle parameterized
  queries (no string-built SQL); dashboard uses hono/html escaping (no
  raw interpolation of user data); sensor `exec.Command` calls use
  fixed argv (no shell interpolation) — the mcp-proxy upstream command
  is operator-supplied by design, not remote input.
- **AuthZ:** viewer row-scoping pinned server-side regardless of
  request; admin-only mutations; sensor tokens a separate credential
  class; hold/review decisions single-shot + audit-logged.
- **Enforcement:** fail-closed matrix tested (missing class, unknown
  rule, stale cache, malformed request ⇒ hold); kill switch applies
  mid-flight and even in observe mode.
- **Parsers:** bounded reads everywhere (JSONL line cap, file byte caps,
  SQL length filters); malformed input skipped, never fatal.

## Residual risks (accepted, tracked)

| Risk | Severity | Notes |
|---|---|---|
| Release binaries unsigned (checksums only) | medium | Plan §6.3: platform signing is classical; ML-DSA release signature accompanies it when signing infra lands. Verify SHA256SUMS until then. |
| Dashboard has no auth (read-only views) | medium | Server-rendered pages assume a trusted network today; the React dashboard slice adds the token gate. Do not expose the port publicly before then. |
| Self-hosted runner on dev Mac | low | Private repo + PR guard (`if: != pull_request`); keep the guard if visibility ever changes. |
| Windows ACL inspection not implemented | low | `worldReadable` is unix-only; Windows credential-exposure grading understates until the Phase-1 spike lands. |
| OIDC browser flow not implemented | low | JIT provisioning exists; full federated login lands with the React dashboard. Token auth is the current human path. |
| In-memory dedup maps (ingest batch cache) | low | Bounded (10k evict); Postgres ledger is authoritative when configured. |

## Standing gates (CI)

- `scripts/audit-crypto.mjs` — PQC-only rule, every run
- `scripts/interop.mjs` — cross-language crypto vectors, every run
- `npm audit` / `govulncheck` — recommend adding to CI as a nightly job
  (currently run manually per release; see backlog)
- Schema privacy canaries + redaction tests — every run

## Recommendation

Ship the release cycle with these fixes. Add a nightly dependency-audit
job and gate the dashboard behind auth in the React slice (in progress).
