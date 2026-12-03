# Aperture

> Agentic security observability — a lightweight cross-platform sensor
> (macOS / Linux / Windows) and central server that answer: **what agents
> are running, what can they reach, what did they do, and was any of it risky?**

Aperture combines a proven telemetry-collection architecture (typed source adapters,
dedup-by-design ingest, lossless collector push, fingerprinted findings) with
the security use-case surface of AI-native identity security
(shadow-AI discovery, NHI inventory, lethal-trifecta risk scoring,
observe-then-enforce runtime governance).

**All Aperture-controlled cryptography is post-quantum only** — ML-KEM-1024
sealing, ML-DSA signatures, AES-256-GCM. No RSA/ECDH/X25519 anywhere in our
code paths; CI enforces this.

## Status

Phase 0 — foundations. See the full plan in `docs/PLAN.md`.

| Component | What exists |
|---|---|
| `sensor/` (Go) | PQC crypto module (seal/open, ML-DSA sign/verify), cross-OS source path registry with Windows mappings, contract fixture validation |
| `server/` (TypeScript) | Zod event schema v1 (single source of truth), PQC capture-key module + `capture keygen` CLI, contract fixture validation |
| `contract/` | Shared event fixtures + PQC cross-language vectors, tested by BOTH pipelines |
| `scripts/` | Crypto algorithm audit (fails CI on classical asymmetric primitives), cross-language interop check |

## Layout

```
sensor/          Go module — the endpoint sensor (single static binary target)
  crypto/        ML-KEM-1024 + AES-256-GCM sealing, ML-DSA-65/87 signatures
  paths/         On-device source path registry (macOS / Linux / Windows)
  contract/      Fixture loader/validator mirroring server Zod schema
server/          TypeScript (ESM, strict) — central server
  src/schema/    Zod event schema v1 (single source of truth for API shapes)
  src/crypto/    PQC seal/open + keygen (ML-KEM-1024, AES-256-GCM)
  src/cli/       aperture-server CLI (capture keygen, …)
contract/        Cross-language fixtures: events/*.json + pqc-vectors.json
scripts/         audit-crypto.mjs, interop.mjs
docs/            PLAN.md, HOUSE-RULES.md, WINDOWS-PATHS.md
```

## Quick start (development)

```bash
# Sensor (Go >= 1.26)
cd sensor && go test ./... && go run ./cmd/aperture-sensor paths --json

# Server (Node >= 22)
cd server && npm install && npm test && npm run typecheck

# Cross-language contract + PQC interop
node scripts/interop.mjs

# Crypto audit (also runs in CI)
node scripts/audit-crypto.mjs
```

## House rules

Strict TS (`noUncheckedIndexedAccess`, `verbatimModuleSyntax`), ESM-only,
Zod schemas are the single source of truth for API shapes, Go structs mirror
them with shared contract fixtures tested in both pipelines. Migrations will
be append-only. **PQC-only crypto** — see `docs/HOUSE-RULES.md`.
