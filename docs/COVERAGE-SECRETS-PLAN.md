# Aperture — Coverage & Secrets-Handling Plan
**December 2026 · with security recommendation**

---

## Part 1 — Adapter coverage — ✅ COMPLETE (21 surfaces)

All priority items shipped (vscode+CRDT, roo-family, cursor-cli,
continue, amp, lmstudio, qwen, kiro, openhands). Remaining long tail
(Pi, Crush, Siri, niche agents) is add-on-demand. App-identity scanner
(signed-in account per desktop app) is the one planned item still open.

Original priority table:

| # | Surface | Store | Why |
|---|---|---|---|
| 1 | **VS Code / Copilot Chat** | `workspaceStorage/*/chatSessions/*.json{l}` | Largest install base; registry bundle already exists |
| 2 | **Roo / Cline / Kilo family** | `globalStorage/<ext>/tasks/*/ui_messages.json` | One adapter covers the family; bundles exist but nothing reads them |
| 3 | **Cursor CLI / background agents** | `~/.cursor/chats/<ws>/<chat>/store.db` | Distinct from the IDE adapter; mixed protobuf/JSON frames |
| 4 | Qwen Code | `~/.qwen/{projects,tmp}/<id>/chats` JSONL | Claude-Code-like format |
| 5 | Continue | `~/.continue/sessions/*.json` + index | |
| 6 | Amp | `~/.local/share/amp/threads/T-*.json` | Per-message usage |
| 7 | Kiro | `globalStorage/kiro.kiroagent/workspace-sessions` | |
| 8 | OpenHands | `~/.openhands/conversations/*/events/` | |
| 9 | **LM Studio** | `~/.lmstudio/conversations/*.json` | Local models — device collection is the ONLY visibility (no billing API exists) |
| 10 | **App-identity scanner** | app state DBs / plists | Which account each desktop app is signed into → `personal_account` findings |

Long tail (Pi, Crush, Siri, grok/hermes/mantis): add on demand.

---

## Part 2 — Secrets sent to agents: the gap

**Detected today:** credentials at rest (`plaintext_token`), inline MCP
secrets, tool-call inputs (redacted + signal), MCP results (redacted).

**NOT detected:** a secret **pasted into a prompt**. It reaches the
model provider in plaintext, and Aperture never looks — adapters skip
user-message content entirely (privacy invariant). This is the single
most common real-world exposure: developers paste `sk-ant-…`, AWS keys,
and connection strings into chat every day.

---

## Part 3 — Design options for prompt secrets

### Option A — Detect + report only (redacted evidence)
Scan prompts in memory on device; emit `{pattern, masked excerpt}`;
server raises a critical `secret_in_prompt` finding.
- ✅ Preserves every privacy invariant; zero new secret custody
- ❌ The secret still reached the provider; response is after-the-fact
  (rotate the credential)

### Option B — Detect + block at the hook (prevention)
The Phase-4 enforcement hook scans the prompt BEFORE submission and
holds/denies when secret-shaped content is present.
- ✅ Prevents the exposure entirely; fail-closed already built
- ❌ Opt-in per machine; false positives need an override path

### Option C — Detect + auto-redact the prompt
Replace the secret in the prompt text with a placeholder before it
reaches the model.
- ⚠️ Modifies user intent silently; can break legitimate tasks
  (e.g. "debug this config"); the reference architecture deliberately
  does NOT do this. **Not recommended as default.**

### Option D — Vault migration of discovered secrets
`aperture secrets vault-push` moves a discovered at-rest secret into
1Password/Bitwarden via the operator's CLI.

**Preferred path: Bitwarden MCP** (when the operator's agent harness has
the Bitwarden MCP server connected). Verified live: create → read-back →
delete round-trip via `create_item` (type 2 secure note), `get
object=item`, `delete object=item`. Advantages over the CLI path:
structured API (no base64-in-argv concern at all), no subprocess, no
session-unlock dance — the MCP server owns custody. The agent performs
the push as a reviewed tool call; the same custody invariants apply
(value never enters Aperture storage; rotation note included).
- ✅ Removes the standing plaintext credential (the root cause)
- ⚠️ Custody question: who touches the value, and where does it go?

---

## Part 4 — RECOMMENDED: the most secure path

**Layered A + B + D, with C rejected. Rationale per layer:**

### Layer 1 (build now): in-memory detection, redacted evidence — Option A
- Scan happens **on device, in memory**, before the adapter discards
  the text. Only `pattern + sk-ant-…a4f2` ships. Prompt text never
  leaves the machine — the existing privacy invariant is untouched.
- Server rule `secret_in_prompt` = **critical**, one durable finding
  per (session, pattern), recurrence not flooding.
- Why most secure: detection adds **zero new secret custody**. The
  finding tells a human "rotate this credential now" — which is the
  correct response to a secret that already reached a provider.

### Layer 2 (next): prevention at the hook — Option B
- The existing fail-closed decision endpoint gains a
  `secret_shaped_prompt` signal; the Claude Code `UserPromptSubmit`
  hook holds the prompt for confirmation before submission.
- Why most secure: **prevention beats detection** — the secret never
  reaches the provider at all. Fail-closed machinery already exists
  and is tested; this is one new signal + one hook event.
- Override path: explicit human approval (the hold queue), never a
  silent allow.

### Layer 3 (opt-in): vault migration — Option D, with strict custody rules
The most secure vault design is the one where **Aperture never holds
the secret**:

1. **CLI-pipe custody**: the sensor reads the value from the discovered
   file locally and pipes it **directly to the vault CLI's stdin**
   (`bw create item`, `op item create`). The value never enters
   Aperture's SQLite, logs, batches, or network path. Verified by test:
   the fake CLI receives the value; Aperture's state does not.
2. **No vault credentials in Aperture**: `bw`/`op` manage their own
   session storage. Aperture never stores, reads, or transmits vault
   tokens. CLI missing / not unlocked ⇒ fail-closed error, nothing sent.
3. **Never auto-modify the source file.** Replacing a working
   credential with a vault reference (`op://…`) can break production;
   replacement is a separate explicit `--replace` step with a backup.
   A duplicate secret in a vault is strictly safer than a broken
   service.
4. **1Password preferred over Bitwarden for the reference path** where
   both exist: `op` supports `op://` secret references natively (the
   replacement step becomes a pointer, not a copy), and its CLI has
   first-class service-account scoping. Bitwarden fully supported as
   the open-source path.
5. **Rotation reminder, not silent trust**: after vault-push, the
   finding stays open until the human confirms the old credential was
   rotated/revoked — vaulting a leaked secret does not un-leak it.

### Why NOT auto-redaction (Option C) as default
Silently rewriting prompts breaks legitimate work and hides the
exposure from the user. The secure behavior is to **stop and tell the
human** (Layer 2 hold), not to paper over it. Redaction remains
available as an explicit per-policy choice later, never the default.

### Net security posture after all three layers
| Exposure | Before | After |
|---|---|---|
| Secret pasted into prompt | invisible | **blocked pre-submission** (hook) or critical finding + rotate guidance |
| Secret at rest in configs | finding only | finding + **one-command vault migration**, value never transits Aperture |
| Secret in tool results | redacted (proxy) | unchanged — already handled |
| Prompt text privacy | never ships | **still never ships** — only masked evidence |

---

## Part 5 — Implementation slices

- [x] **Slice 1 (shipped, v0.8.0)**: `PromptScanner` (in-memory, deduped,
      ≤10 hits, 64KB window) + `promptSecrets` schema field on both
      sides + Claude Code adapter wired; remaining adapters + server
      `secret_in_prompt` rule + fixtures next
- [x] **Slice 2 (shipped; Bitwarden MCP verified as preferred path)**: vault package (bitwarden/1password CLI backends,
      stdin-pipe custody, fail-closed) + `secrets vault-push` CLI +
      fake-CLI tests proving the value never enters Aperture state
- [x] **Slice 3 (shipped, v0.8.0)**: `UserPromptSubmit` hook prevention (Layer 2) —
      `secret_shaped_prompt` signal + hold decision + override via
      the existing approval queue
- [x] **Slice 4 (shipped — all 9 priority adapters)**: adapters 1–3 from Part 1 (vscode, roo-family,
      cursor-cli) + app-identity scanner

## Custody invariants (CI-tested, non-negotiable)

1. Prompt text never ships or persists — masked evidence only.
2. Vault values transit **file → CLI stdin** only; never Aperture
   storage/logs/network (fake-CLI test asserts this).
3. Aperture never stores vault credentials.
4. Source files never auto-modified; `--replace` is explicit + backup.
5. Vault-push does not close the finding — rotation confirmation does.
