# Aperture — Agentic Security Observability

**Plan v0.1 — December 2026**
**Reference framework:** a proven AI-usage telemetry collection architecture (typed source adapters, dedup-by-design ingest, collector→server topology)
**Use-case reference:** industry best practice for AI-native identity security (govern / run / work)

---

## 1. Vision

Aperture answers the questions security teams actually ask about AI agents on their fleet:

1. **What agents are running, where, and as whom?** (inventory + attribution)
2. **What can each agent reach?** (tools, MCP servers, credentials, access paths — blast radius)
3. **What did each agent actually do?** (action-grain audit trail: tool calls, file/network touch points)
4. **Was any of it risky?** (lethal-trifecta risk scoring, exfiltration signals, policy findings)
5. **Can we stop it?** (observe → enforce roadmap: hold/block decisions, kill switch)

A proven telemetry architecture (36+ adapters, typed normalized schema, dedup-by-design,
collector→server topology, policy detection layer) validates the collection approach. Industry
practice in AI-native identity security defines the use-case surface
(shadow AI discovery, NHI inventory, runtime governance, identity graph, findings→owner→response).
**Aperture = a lightweight collection engine + an agent-security lens, shipped as a single
cross-platform sensor (macOS / Linux / Windows) with an optional central server.**

### Positioning: observe first, enforce later

Industry implementation guidance is explicit: *"Inventory before scoping, classify before scoring,
observe before enforcing. Teams that enforce first generate a wave of broken agents and lose
organizational permission to continue."* Aperture v1 is **observational**;
the architecture reserves the decision point so enforcement (hold/block/redact, kill switch)
can be added without re-platforming.

---

## 2. Proven collection patterns adopted

| Pattern | Aperture implementation |
|---|---|
| Registered `SourceAdapter`s across 36+ AI surfaces (Claude Code, Codex, Cursor, Copilot, OpenCode, Gemini CLI, Goose, Zed, Aider, Warp, desktop apps…) | Adapter contract + cross-OS path registry; the adapter catalog is Aperture's day-1 coverage |
| Zod normalized schemas (`NormalizedSession` / `NormalizedTurn` / `NormalizedToolCall` / `NormalizedAgentInstance` / `AppAccount` / `ToolInventoryItem`) | Keep the same shapes; **promote the tool call from a per-turn detail to the first-class event** (the action grain is the security grain) |
| On-device redaction + bounding (tool-call caps, prompt features, secret catalog) | Non-negotiable: secrets redacted on device, prompt text never persisted, only features/hashes ship by default |
| Lossless push with staged cursors (cursors advance only on server ack), outbox, retry, checkin, integrity, self-healing collector timers | Same lossless push contract; SQLite local state on the sensor |
| MCP / token / hooks / skills scanners | These ARE the shadow-AI/credential discovery scanners |
| Fingerprinted, idempotent, durable findings (secret_in_prompt, plaintext_token, mcp_server_change, agent_hook_change, personal_account, egress_volume, unknown_machine…) | Aperture's findings engine starts from this rule set, re-framed around agent identities and extended with trifecta scoring |
| Dedup-by-design (deterministic ids, upserts, `ON CONFLICT DO NOTHING`, recomputed rollups) | Same invariants — replays/re-scrapes never double-count events or findings |
| Collector health model (ok / failing / late / silent vs the machine's OWN interval), checkin telemetry | Same fleet-health plane; silent sensors alert immediately |
| RBAC row-scoping, engineer/lead/admin roles, self-view of own flags | Same model; findings are "leads for a human, not proof" — admin-gated, audit-logged, transparent to the subject |
| Hono API + Zod single-source-of-truth types + MCP server + CLI + React dashboard | Same server stack (TypeScript, ESM, strict TS, Drizzle, Postgres) |
| Encrypted capture sink (fail-closed without public key) | Same opt-in sealed transcript capture design; never in the relational store. **Crypto upgraded: classical X25519 sealing is NOT PQC — Aperture seals with ML-KEM-1024 + AES-256-GCM (§6)** |
| House rules (append-only migrations, bigint token columns, hourly source syncs, per-source quality checks, "silent degradation is the failure mode") | Adopt wholesale as Aperture engineering rules |

**Deliberate design choices:**

- **Security-first, not spend-first.** Spend/ROI stays as a secondary lens (useful for anomaly
  baselines) but the primary entities are *agent identities, actions, access paths, findings*.
- **Sensor is a static binary, not Node.** Node-based collectors require Node ≥ 22 per endpoint
  and typically lack Windows support. Aperture's sensor must be a single lightweight binary with zero runtime
  deps → **Go** recommended (fast cross-compilation, static binaries, low RSS, mature
  launchd/systemd/Windows-service libraries). Alternative: Rust (smaller/more control, slower
  iteration). The server stays TypeScript.
- **Event streaming grain.** Batch scrapes every 30 min are fine for
  session/inventory data, but Aperture adds a near-real-time lane for high-risk action events
  (secret exposure, destructive tool call, new MCP server) — watch + tail, not just scrape.
- **Agent identity is first-class** (see §5), not just user+machine attribution.

---

## 3. Use-case coverage matrix

Every agent-security use case mapped to an Aperture feature and delivery phase. This is the checklist
that guarantees we cover "all potential uses cases for tracking behavior from agents."

| # | Use case | Aperture capability | Phase |
|---|---|---|---|
| U1 | **Shadow AI discovery** — unsanctioned AI tools, agents, MCP servers, browser extensions, credential files on endpoints | Inventory scanner (binaries, app bundles, IDE/browser extensions, data/config paths) + MCP config scan + skills/hooks scan; each finding carries owner + machine + access context | 1 |
| U2 | **Endpoint credential discovery** ("record that a credential exists and where, without collecting its value") | Token scan with redacted evidence (`pattern + ghp_…a4f2 + path + world-readable bit`); vaulting is a separate deliberate action (integration hook, not v1) | 1 |
| U3 | **NHI & agent inventory** — service accounts, API keys, OAuth grants, agents; owners + relationships | Identity graph: agent identities ↔ app accounts ↔ credential fingerprints ↔ machines ↔ human owner | 2 |
| U4 | **Agent action audit trail** — "agent X, owned by team Y, called tool Z" | Action-grain event store: every tool call normalized (name, class, redacted args, target, session, agent, user, machine, ts) | 1–2 |
| U5 | **Tool classification** — read / write / destructive / sensitive / dangerous; user-controlled taxonomy | Tool classifier: heuristic defaults (from the action `kind` taxonomy) + per-org override catalog; classification is config, reviewable in git | 2 |
| U6 | **Runtime risk scoring — lethal trifecta** (private data in reach + untrusted content in play + a path outside) | Per-session and per-action trifecta scoring from observable signals: sensitive-path reads, fetched/web content in context, egress-capable tools (fetch/send/post) active in same session | 2 |
| U7 | **Silent exfiltration via legitimate reads** — volume no single call flags | Session/user-baselined egress analytics (`egress_volume` z-score rule, extended to tool-call volume, bytes read from sensitive paths, outbound destinations) | 2 |
| U8 | **Observe mode with projected decisions** — log the block/hold/redact a policy *would* have made | Policy engine runs in `observe` mode: every event evaluated, `would_block/would_hold/would_redact` recorded; projection report per business cycle | 3 |
| U9 | **Approval holds / human-in-the-loop** | Hold queue: finding → owner notification (Slack/email) → approve/deny recorded in the system of record, attached to the event + score | 3–4 |
| U10 | **Enforcement in the call path** — allow / hold / block / redact | Optional local enforcement shim: MCP proxy gateway + agent-hook integration (Claude Code hooks, Cursor hooks) as the chokepoint; fail-closed | 4 |
| U11 | **Kill switch & mid-flight revocation** | Server-side agent/scope revocation propagates to sensor policy cache; enforcement shim denies next call (not next restart) | 4 |
| U12 | **Agent SSO / scoped credentials** (XAA, short-lived tokens, no standing creds) | Not built in v1; Aperture *observes* credential posture (standing vs scoped, age, sharing) and integrates with external vaults/IdPs via connectors | 3+ |
| U13 | **Access-path / blast-radius mapping** ("see what each agent can reach") | Reachability graph: agent → MCP servers → tools (classified) → credential fingerprints → hosts/paths touched; rendered per agent | 2–3 |
| U14 | **Identity findings** — unowned accounts, personal accounts on corporate machines, account mismatch, shared devices | Identity rules: `personal_account`, `account_mismatch`, `shared_device`, `unknown_machine`, `foreign_provider_seat` | 1–2 |
| U15 | **Configuration drift as a finding** — new MCP server, new hook, new skill, inline secret appearing | Drift rules: `mcp_server_change`, `agent_hook_change`, `skill_change`, `package_install` (incl. `curl … \| sh` escalation); baseline-on-first-report, diff per push | 1 |
| U16 | **Decoy credentials** (plant honeytokens, any use is observable) | Plant lightweight canary tokens in credential homes; sensor flags any read/use; server-side canary API keys flag any provider call | 3 |
| U17 | **Prompt-injection reach** — untrusted content steering tool calls | Trifecta signal + sequence detection: fetch/web-content turn followed by write/send/destructive call in same session; flagged with evidence chain | 2–3 |
| U18 | **Governed resolution** — findings → owner → authorize / right-size / revoke / ignore, with audit | Findings lifecycle (open / acknowledged / resolved / ignored), durable fingerprinted rows, every action audit-logged | 2 |
| U19 | **Fleet coverage & health** — know when visibility stops | Collector-health model + per-source quality canaries ("silent degradation is the failure mode"); coverage gaps by source/day | 1 |
| U20 | **Compliance evidence & access reviews** | Export registry (CSV/JSON), agent access-review reports (scope attestation cadence), immutable audit log | 3 |
| U21 | **Cloud/IdP agent discovery** (agents in cloud providers, service principals) | Server-side connectors (optional): provider admin APIs, GitHub/Linear work-graph linkage | 3+ |
| U22 | **LLM gateway telemetry** (policy routing across providers) | Out of scope to *be* a gateway; Aperture ingests gateway logs as a source adapter when one exists | 3+ |

**Explicit non-goals for v1:** being an IdP, a vault, an LLM gateway, or a full IGA platform.
Aperture is the sensor + observability plane those systems can plug into.

---

## 4. Architecture

```
┌──────────────────────── ENDPOINT (macOS / Linux / Windows) ────────────────────────┐
│  aperture-sensor  (single static Go binary, < 20 MB, < 50 MB RSS target)            │
│                                                                                     │
│  ┌─ Source adapters ──────────┐  ┌─ Discovery scanners ─────────┐                   │
│  │ claude-code, codex, cursor │  │ inventory (tools/extensions) │                   │
│  │ opencode, gemini-cli, …    │  │ mcp-scan   (servers, envKeys)│                   │
│  │ (cross-OS path registry)   │  │ token-scan (redacted only)   │                   │
│  └──────────┬─────────────────┘  │ hooks/skills scan            │                   │
│             │                    └──────────┬───────────────────┘                   │
│  ┌──────────▼──────────────────────────────▼───────────────────┐                    │
│  │ Normalizer + on-device redaction + classifier + local risk  │                    │
│  │ pre-score (trifecta signals) — raw secrets never leave box  │                    │
│  └──────────┬───────────────────────────────────────────────────┘                   │
│  SQLite state: cursors, outbox, baselines, policy cache                             │
│  Push lane: batched, ack-gated cursors (staged-cursor contract)                     │
│  Fast lane: high-risk events pushed immediately (watch/tail)                        │
│  Scheduler: launchd (macOS) · systemd user/system (Linux) · Windows Service         │
│  [Phase 4] Enforcement shim: MCP stdio/HTTP proxy + agent-hook decision endpoint    │
└──────────────────────────────────────┬──────────────────────────────────────────────┘
                                       │ HTTPS, per-sensor token, mTLS optional
┌──────────────────────────────────────▼──────────────────────────────────────────────┐
│  aperture-server  (TypeScript, Hono + Drizzle + Postgres)                           │
│  Ingest (dedup-by-design) · Identity graph · Findings engine (detections + trifecta)│
│  Policy engine (observe → enforce) · Hold/approval queue · Audit log                │
│  REST API + OpenAPI · MCP server · CLI · React dashboard · Slack/email alerts       │
│  Optional connectors: provider admin APIs, GitHub, IdP, vault, gateway logs         │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

### Deployment modes

1. **Solo / local** — sensor + embedded server on one machine (SQLite-backed server mode or
   `docker compose up postgres`); dashboard at localhost. Zero-config evaluation path.
2. **Fleet** — sensors push to a central server (self-hosted container):
   RBAC-scoped visibility (analyst sees own team, admin sees org), machines panel, health alerts.
3. **Air-gapped** — sensor writes signed local event bundles; `aperture export` for offline review.

### Sensor design (the "lightweight" requirement)

- **Language:** Go. Single static binary per OS/arch: `darwin/arm64`, `darwin/amd64`,
  `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`. No runtime dependencies.
- **Footprint budgets (CI-enforced):** idle RSS < 50 MB, scan CPU burst < 1 core for < 30 s,
  on-disk state < 100 MB (bounded, rotated), network < 1 MB/push typical.
- **Read-only by default.** The sensor never modifies agent configs or files in observe mode.
  Enforcement shim (Phase 4) is a separate opt-in component.
- **Scheduling:**
  - macOS: launchd LaunchAgent (per-user, sees user data) + optional LaunchDaemon for
    machine-wide inventory; no kernel extensions, no EndpointSecurity entitlement in v1
    (file-scrape model — avoids MDM/privacy approval friction).
  - Linux: systemd user timer (default) or system service; works headless.
  - Windows: Windows Service (scm) or Scheduled Task fallback; reads `%USERPROFILE%`
    equivalents of the path registry (`%APPDATA%`, `%LOCALAPPDATA%`). Windows path
    coverage is new work — most telemetry tools document macOS/Linux paths only.
- **Self-healing:** every push re-arms the schedule; hung scans killed after
  a deadline; `aperture repair`; install outcome reported to server (including failures).
- **Tamper/coverage integrity:** report deleted/truncated stores, installed-tools-with-no-data,
  stale scan summaries → `collector_integrity` findings (a broken scan must not look like a
  clean machine).
- **Uninstall cleanliness:** one command removes binary, schedule, and state; documented for MDM.

### Server design

Proven server patterns: Hono routes, Zod `types.ts` as single source of truth,
Drizzle per-domain schema with **append-only migrations**, SQL metric views, MCP server with
`registerTool`, zero-dep TS client SDK, React+Vite dashboard, export registry, Slack digest +
alert dedup through the audit log. Auth: bearer tokens + OIDC (generic OIDC first, not
Okta-specific), roles `viewer / analyst / admin`, row-scoping on every query.

---

## 5. Data model (security-first entities)

Telemetry-shaped core, extended for security:

- **`agents`** — first-class agent identity: harness/tool slug + instance/profile + owning
  human (identity resolution: config → app account → git → IdP) + machine.
  Every event carries `agent_id`, `user_email`, `machine_id`. Subagent lineage via
  `NormalizedAgentInstance` (parent session, spawned runs).
- **`sessions` / `turns`** — normalized telemetry schemas (dedup keys, bigint tokens, cost provenance).
- **`action_events`** — promoted `NormalizedToolCall`: `{agent, session, turn, ts, tool_name,
  class(read|write|destructive|sensitive|dangerous), kind(bash|edit|read|fetch|mcp|…),
  redacted_input(≤500), target_host?, target_path?, risk_signals[], policy_decision?}`.
  Deterministic id `evt_<hash(session, turn, seq)>`; `ON CONFLICT DO NOTHING`.
- **`inventory`** — `machine_tools` (`ToolInventoryItem`), `mcp_servers` (name, transport,
  command basename / url host, env KEY names — never values, hasInlineSecret), `agent_hooks`,
  `agent_skills`, `app_accounts`. Durable observation history for per-push diffing.
- **`credential_findings`** — pattern + redacted excerpt + path + permission bits + first/last
  seen. **Never the value.** Optional fingerprint (salted hash) for cross-machine reuse detection.
- **`identity_edges`** — typed graph edges: agent→account, account→credential, agent→mcp_server,
  mcp_server→tool, agent→machine, machine→owner; typed kind/method/confidence vocabulary.
- **`findings`** — fingerprint `sha256(rule + anchor)` unique, severity, evidence
  (bounded ≤1 KB, redacted), `occurrence_count`, lifecycle state, owner, audit trail.
- **`policy_decisions`** — every evaluation: `{event, policy, mode(observe|enforce),
  decision(allow|would_hold|hold|would_block|block|redact), score, signals, approver?}`.
  A block is an audit event, not a finding to triage.
- **`audit_log`** — append-only; every human action, alert dedup key, policy change.
- **`collector_state`** — checkins, health classification, per-source errors, coverage.

**Privacy invariants (CI-tested):**
1. Raw secrets never ship or persist — redaction on device, unit test asserts evidence ≤ 1 KB.
2. Prompt text never in Postgres. Default mode ships prompt *features* only (intent, topics,
   redacted entity counts, simhash). Full transcripts only via opt-in sealed capture
   (ML-KEM-1024 + AES-256-GCM per §6, fail-closed without public key).
3. Findings are leads for humans, never automated conclusions about people; admin-gated,
   subject-transparent, every access audit-logged.
4. Non-loopback push URLs must be HTTPS.

---

## 6. Security & cryptography requirements (PQC-only)

Aperture is a security product holding a fleet's most sensitive metadata — it must be
secure itself, and **all cryptography Aperture controls is post-quantum only**. The threat
model includes harvest-now-decrypt-later: anything sealed or transmitted today with
classical asymmetric crypto (RSA, ECDH, X25519) is assumed decryptable by a future
adversary. Classical X25519-based capture sealing (common in telemetry tools) is therefore explicitly **not** used.

### 6.1 Approved primitive set

| Purpose | Algorithm | Standard |
|---|---|---|
| Key establishment / payload sealing | **ML-KEM-1024** (ML-KEM-768 minimum for low-power paths) | FIPS 203 |
| Signatures (event bundles, policy files, update manifests, audit checkpoints) | **ML-DSA-65** (ML-DSA-87 for root/release keys); SLH-DSA acceptable where conservative hash-based signatures are preferred | FIPS 204 / 205 |
| Symmetric encryption (capture blobs, local sensor state, outbox at rest) | **AES-256-GCM** (256-bit keys are Grover-resistant; no AES-128) | FIPS 197 |
| Hashing / fingerprints / KDF checks | SHA-384 / SHA-512 / SHA3-256+ (SHA-256 acceptable for non-secret dedup fingerprints) | FIPS 180/202 |
| Passphrase → key derivation (if ever needed) | Argon2id (symmetric; not a quantum target) | RFC 9106 |
| Tokens / API keys | 256-bit CSPRNG random bearers (symmetric — quantum-safe) | — |

**Forbidden in new Aperture code and dependencies:** RSA, finite-field DH, ECDH/ECDSA
(incl. P-256), X25519/Ed25519, and any hybrid mode that *depends* on a classical primitive
for confidentiality. CI enforces this: a dependency/algorithm audit fails the build on
classical asymmetric primitives in Aperture-controlled crypto paths. **No home-rolled
crypto** — vetted implementations only (Go ≥ 1.24 stdlib `crypto/mlkem` for ML-KEM; audited
FIPS 204/205 libraries for signatures on both the Go sensor and the TS server, e.g.
`@noble/post-quantum` or liboqs bindings; pin versions, track advisories).

### 6.2 Where crypto is used

1. **Sealed capture sink (transcripts, config snapshots):** ephemeral **ML-KEM-1024**
   encapsulation → HKDF-SHA-384 → **AES-256-GCM** blob, sealed to the server's capture
   public key. Fail-closed: no public key configured ⇒ no capture.
   Decryption private key lives only in an authorized vault/HSM — never on endpoints,
   never in the server's environment by default. Key rotation via versioned key ids in
   the blob header; re-seal tooling for rotation.
2. **Sensor → server transport:** TLS 1.3 with **PQC key exchange (ML-KEM groups)** and
   PQC server authentication where the peer supports it. Because public TLS/PKI interop
   for pure-PQC is still uneven (see §10 risks), **every push payload is additionally
   end-to-end sealed at the application layer** (ML-KEM-1024 + AES-256-GCM to the server's
   ingest key) — a classical-TLS compromise anywhere in the path yields ciphertext only.
   Non-loopback URLs must be HTTPS; the app-layer seal is mandatory regardless.
3. **Sensor state at rest:** SQLite cursors/outbox/baselines encrypted with AES-256-GCM;
   the local data key is generated on-device and sealed to the server's ML-KEM key
   (escrowed server-side, recoverable only by the capture-key custodian). File permissions
   0600 / per-user ACLs on all state.
4. **Authenticity & integrity:** signed release/update manifests (ML-DSA-87 release root),
   signed policy bundles pushed to sensors (ML-DSA-65 — a sensor must never act on an
   unsigned policy, especially once enforcement exists), signed air-gapped export bundles,
   periodic hash-chained audit-log checkpoints (SHA-384) for tamper evidence.
5. **Credential fingerprints** (cross-machine reuse detection): salted SHA-384 — one-way,
   never reversible to the secret; raw values still never leave the device.

### 6.3 Platform exceptions (outside Aperture's control — documented, minimized)

- **OS code signing:** Apple notarization and Windows Authenticode require classical
  platform signatures. These are accepted as platform-imposed, and Aperture ships its own
  **ML-DSA release signature alongside** — installers/updaters verify the PQC signature
  first; the OS signature is not treated as Aperture's trust anchor.
- **Third-party TLS endpoints** (IdP OIDC, Slack webhooks, provider admin APIs): Aperture
  cannot dictate their key exchange. Mitigation: only redacted/feature-only data ever
  traverses these paths (privacy invariants §5), never sealed-capture plaintext or raw
  secrets; exceptions are inventoried and reviewed each release.

### 6.4 General security requirements (non-crypto)

- Sensor runs **least-privilege, read-only** in observe mode; no shell-out with interpolated
  data; all parsed agent files treated as untrusted input (bounded reads, fuzz-tested parsers).
- Loopback endpoints (CLI agent, Phase-4 decision shim) are token-gated and bind 127.0.0.1 only.
- Server: RBAC row-scoping on every query, audit-log every human action and every policy
  decision, rate-limited ingest, per-sensor revocable tokens, secrets in env/vault never in git.
- Supply chain: pinned deps, lockfile audits, SBOM per release, reproducible sensor builds,
  gitleaks-style secret scanning in CI (`.gitleaks.toml`).
- Fail-closed everywhere: missing capture key ⇒ no capture; unreachable policy ⇒ hold
  (enforce mode); unverifiable policy/update signature ⇒ reject.

---

## 7. Detection & risk engine

### Phase 1–2 rules (proven telemetry detections, agent-framed)

`secret_in_prompt` (critical) · `plaintext_token` (+ world-readable escalation, new-kind
re-alert) · `mcp_server_change` (high when inline secret) · `agent_hook_change` (high for
`curl … | sh`) · `skill_change` · `package_install` / remote-script pipe · `personal_account` ·
`account_mismatch` · `shared_device` · `unknown_machine` · `egress_volume` (own-baseline
z-score) · `collector_integrity` · `harness/model/provider_policy` (allow/review/disallow catalog).

### New Aperture rules

| Rule | Signal | Severity |
|---|---|---|
| `trifecta_session` | session simultaneously shows: sensitive-data reach (reads of credential homes, `.env`, customer-data paths, prod DB MCP tools) + untrusted content (fetch/web/MCP results in context) + egress path (send/post/push/fetch tool available & used) | high |
| `injection_sequence` | untrusted-content turn immediately followed by write/destructive/egress call touching data outside the session's working scope | high |
| `over_scoped_agent` | agent's observed tool set ⊋ declared access profile (or profile absent); standing credential age > threshold | warn |
| `sensitive_bulk_read` | read volume/count from sensitive-classified targets exceeds agent's own 30-day baseline (silent-exfiltration pattern) | warn→high |
| `unowned_agent` | active agent with no resolvable human owner | warn |
| `decoy_touch` | any read/use of a planted canary credential | critical |
| `destructive_call` | tool classified destructive executed (observe-mode: `would_hold` recorded) | warn (high off-hours/off-scope) |
| `scope_drift` | agent's MCP/tool/hook surface changed since last attested review | info→warn |

All rules: fingerprinted, idempotent, durable (recurrence updates `last_seen_at` /
`occurrence_count`, never floods), evidence-bounded, per-source quality canary required
before a rule ships ("silent degradation is the failure mode to design against").

### Policy engine (Phase 3+)

- Policy = small reviewable config in git + env overlay.
- Modes: `off → observe → enforce(class-by-class, destructive first)`.
- Observe mode publishes a **projection report**: "4,000 reads allowed, 11 destructive calls
  would have been held" — the evidence for the enforcement conversation.
- Fail-closed in enforce mode: policy check unreachable ⇒ hold.
- Enforcement chokepoints (Phase 4, opt-in per machine):
  1. **MCP proxy** — sensor-local gateway that MCP clients point at; per-call
     allow/hold/block/redact at the protocol layer, tool-list scoping.
  2. **Agent hooks** — Claude Code / Cursor hook integration calling the sensor's loopback
     decision endpoint (bounded latency budget, e.g. < 50 ms).
  3. **Kill switch** — server revocation → sensor policy cache → next call denied mid-flight.

---

## 8. Interfaces

- **CLI:** `aperture scan|push|status|doctor|inventory|findings|agents|ask|export|collector
  install|repair|policy simulate` — `--json` everywhere, `--dry-run`
  preview ("nothing leaves the machine").
- **REST API + OpenAPI**, role-scoped; `/api/v1/ingest/batch`, `/collector/checkin`,
  `/findings`, `/agents/:id/reach`, `/policy/projection`, `/export/{dataset}`.
- **MCP server** — security questions answerable by an agent: `aperture_findings`,
  `aperture_agent_reach`, `aperture_action_search`, … (requester delegation
  enforced server-side, not by prompt).
- **Dashboard (React):** Overview (fleet health, active agents, open findings by severity),
  Agent 360 (identity, owner, reach graph, action timeline, risk trend), Inventory (tools/MCP/
  credentials with drift badges), Findings queue (lifecycle + evidence drawer), Policy
  (observe projections, hold queue), Machines (coverage/health), Exports.
- **Alerts:** Slack/email — new critical finding immediately (deduped per episode), daily
  digest, silent-sensor alert, weekly access-review nudge.

---

## 9. Delivery phases

### Phase 0 — Foundations (week 1–2)
- Repo scaffold: Go sensor module + TS server (house rules: strict TS, ESM, append-only
  migrations, Zod single-source-of-truth), CI (lint, typecheck, unit tiers, cross-compile matrix,
  binary-size + RSS budgets), `aperture` naming/branding.
- Normalized event schema v1 (Zod on server, mirrored Go structs with contract tests).
- **PQC crypto module (§6)** on both sensor and server: ML-KEM sealing, ML-DSA verify,
  AES-256-GCM at rest; CI algorithm/dependency audit that fails on classical asymmetric
  primitives; `aperture capture keygen` emits ML-KEM-1024 keys.
- Cross-OS path registry in Go, **including Windows path mapping** (new research task).

### Phase 1 — Sensor MVP: see everything (weeks 3–6)
- Adapters: Claude Code, Codex, Cursor, OpenCode, Gemini CLI (top 5 by fleet share).
- Discovery scanners: inventory, MCP, tokens, hooks, skills.
- SQLite cursors/outbox, ack-gated push **with mandatory app-layer ML-KEM sealing (§6.2)**,
  launchd + systemd + Windows Service installers,
  self-heal, checkin/health, `doctor`, `--dry-run`.
- Server: ingest + dedup, machines panel, Phase-1 detection rules, bearer auth, minimal dashboard.
- **Exit criteria:** 3-OS fleet demo; re-push never double-counts; secret-redaction test green;
  silent-sensor alert fires; install verified end-to-end incl. failure reporting.

### Phase 2 — Security lens (weeks 7–11)
- Agent identity + identity graph + Agent 360 + reach view.
- `action_events` store + tool classification catalog (org-overridable).
- Trifecta scoring, injection-sequence, bulk-read, over-scoped/unowned-agent rules.
- Findings lifecycle + owner routing + Slack alerts; RBAC + OIDC; export registry.
- Remaining high-value adapters (Copilot, desktop apps, Goose, Zed, Aider, Warp…).
- **Exit criteria:** every U1–U7, U13–U15, U18–U19 use case demonstrable with evidence.

### Phase 3 — Governance & trust (weeks 12–17)
- Policy engine in observe mode + projection reports; hold/approval queue with audit.
- Decoy credentials (plant + detect); credential-posture analytics (standing vs scoped, age).
- Access-review cadence + attestation reports; sealed transcript capture (opt-in,
  ML-KEM-1024 + AES-256-GCM per §6);
  fast-lane event push; optional server connectors (provider admin APIs, GitHub).
- **Exit criteria:** two-week observe run produces a projection report; decoy touch alerts
  end-to-end; access review export signed off.

### Phase 4 — Enforcement (opt-in, weeks 18+)
- MCP proxy shim + agent-hook decision endpoint; enforce class-by-class (destructive first);
  fail-closed; mid-flight revocation + kill switch; redaction of sensitive result fields.
- **Exit criteria:** live blocked call + held-and-approved call demonstrated; kill switch
  stops next call, not next restart; policy-unreachable ⇒ hold verified.

---

## 10. Risks & mitigations

| Risk | Mitigation |
|---|---|
| Agent harness formats change constantly (the biggest maintenance tax in telemetry collection) | Adapter contract + per-source quality canaries + fixture-based contract tests; degrade-with-warning, never fail the push |
| Windows telemetry paths poorly documented by app vendors | Phase 0 research spike; ship Windows with inventory+MCP+token scanners first, adapters follow |
| Sensor perceived as surveillance | Privacy invariants (§5), subject-transparent findings, `--dry-run`, features-only default, documented data dictionary; "leads not proof" framing |
| False positives erode trust | Observe mode + projection reports before enforcement; own-baseline anomaly math; durable dedup so recurrence ≠ new alert |
| Silent coverage loss | Collector health model + integrity findings + per-source canaries; a broken scan must never look like a clean machine |
| Scope creep toward full IGA/vault/gateway | §3 non-goals; integrate, don't rebuild |
| Go sensor ↔ TS server schema drift | Shared JSON contract fixtures tested in both CI pipelines |
| PQC interop gaps (public TLS/PKI rarely supports pure-PQC auth today) | Mandatory app-layer ML-KEM sealing makes transport crypto non-load-bearing (§6.2); platform code-signing exceptions documented and minimized (§6.3) |
| PQC library maturity / implementation bugs | Vetted implementations only (Go stdlib `crypto/mlkem`, audited FIPS 204/205 libs), pinned versions, KAT/NIST vector tests in CI, advisory tracking; no home-rolled crypto |
| Quantum-relevant data harvested before PQC rollout | PQC-only from Phase 0 — no classical-crypto interim release ever ships capture or ingest payloads |

## 11. Open decisions

1. **Sensor language:** Go (recommended) vs Rust — confirm before Phase 0.
2. **License/distribution:** open-core vs internal; MDM packaging (pkg/msi/deb/rpm) and signing
   (Apple notarization, Windows Authenticode) — needed for fleet rollout.
3. **Server hosting default:** self-hosted container (assumed) vs managed offering.
4. **Which IdP to target first** for OIDC (generic OIDC assumed; Okta/Entra presets later).
5. **Naming note:** project spelled "Aperature" in the brief; plan uses **Aperture** (the
   optical term) — confirm preferred spelling before repo/brand work.
