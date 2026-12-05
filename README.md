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

Phase 1 in progress — sensor MVP. See the full plan in `docs/PLAN.md`.

| Component | What exists |
|---|---|
| `sensor/` (Go) | PQC crypto; cross-OS path registry; **12 adapters** (Claude Code, Codex, Cursor, OpenCode, Gemini CLI, Copilot CLI, Goose, Aider, Warp, Zed, Claude Desktop/Cowork, ChatGPT Desktop); discovery scanners; on-device redaction; cursors/outbox; lossless sealed push; background collector; sealed capture upload; opt-in enforcement (decision endpoint + kill switch + MCP proxy with result redaction); decoy planting/watch |
| `server/` (TypeScript) | Zod event schema v1; PQC crypto; sealed ingest; collector health; Postgres persistence; identity graph + Agent 360; findings engine; observe-mode policy + projections; dashboard (overview/findings/agents/machines/policy/**posture/governance**); RBAC + exports; Slack alerts; governance (holds, decoys, reviews); sealed capture; enforcement control plane; **credential-posture analytics** (age/exposure/recurrence, deterministic machine grades) |
| `contract/` | Shared event fixtures + PQC cross-language vectors, tested by BOTH pipelines |
| `scripts/` | Crypto algorithm audit (fails CI on classical asymmetric primitives), cross-language interop check |

### Try it

```bash
# Scan this machine (read-only; nothing leaves the box)
cd sensor && go run ./cmd/aperture-sensor scan

# Preview a push
go run ./cmd/aperture-sensor push --dry-run

# End-to-end with Postgres persistence:
docker compose up -d postgres
cd server
APERTURE_DB_URL=postgres://aperture:aperture@127.0.0.1:5435/aperture \
APERTURE_INGEST_PRIVATE_SEED=<seed> APERTURE_TOKENS=<token> npx tsx src/serve.ts
# (keygen: cd sensor && go run ./cmd/aperture-sensor capture keygen — vault the seed)
# then, with APERTURE_SERVER_URL / APERTURE_TOKEN / APERTURE_INGEST_PUBLIC_KEY set:
cd ../sensor && go run ./cmd/aperture-sensor push
# query: /api/v1/stats /api/v1/sessions /api/v1/actions?class=dangerous /api/v1/machines/db
```

## Layout

```
sensor/          Go module — the endpoint sensor (single static binary target)
  crypto/        ML-KEM-1024 + AES-256-GCM sealing, ML-DSA-65/87 signatures
  paths/         On-device source path registry (macOS / Linux / Windows)
  redact/        Secret catalog + on-device redaction (raw secrets never ship)
  sources/       Adapter contract, classification, ids/attribution
    claudecode/  Claude Code JSONL (requestId dedup, Bedrock detection)
    codex/       Codex rollouts (function_call buffering, legacy fallback)
    cursor/      Cursor state.vscdb composer metadata (bounded range scan)
    opencode/    OpenCode SQLite adapter (sessions + tool events)
    geminicli/   Gemini CLI chats (token backfill, cache split)
  scan/          Discovery scanners: MCP configs, credential homes, inventory, hooks, skills
  collector/     Background schedule install/self-heal (launchd/systemd/schtasks)
  state/         SQLite cursors + push outbox (ack-gated watermarks)
  push/          Lossless sealed push client (ML-KEM app-layer seal mandatory)
  capture/       Opt-in sealed transcript upload (fail-closed without key)
  enforce/       Loopback decision point: class policy, trifecta, kill
                 switch, stale-cache fail-closed, hook response shapes
  mcpproxy/      MCP stdio enforcement shim (tools/call gating, scoping,
                 sensitive-field result redaction)
  decoy/         Canary planting + read/removal watch (fingerprint only)
  contract/      Fixture loader/validator mirroring server Zod schema
server/          TypeScript (ESM, strict) — central server
  src/schema/    Zod event schema v1 (single source of truth for API shapes)
  src/crypto/    PQC seal/open + keygen (ML-KEM-1024, AES-256-GCM)
  src/api/       Sealed ingest endpoint (dedup, fail-closed)
  src/cli/       aperture-server CLI (capture keygen, …)
contract/        Cross-language fixtures: events/*.json + pqc-vectors.json
web/             React dashboard (Vite) — token-gated, served at /app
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

## React dashboard

```bash
cd web && npm install && npm run build   # server serves it at /app
# or live development (proxies /api to :8788):
npm run dev
```

Token-gated sign-in (sensor token or user token); pages: overview,
findings (with lifecycle actions), agents + Agent 360, machines,
posture, policy projection, approval holds (approve/deny inline).

## House rules

Strict TS (`noUncheckedIndexedAccess`, `verbatimModuleSyntax`), ESM-only,
Zod schemas are the single source of truth for API shapes, Go structs mirror
them with shared contract fixtures tested in both pipelines. Migrations will
be append-only. **PQC-only crypto** — see `docs/HOUSE-RULES.md`.
