# Windows path mappings — Phase 0 research notes

Aperture's Go registry (`sensor/paths/registry.go`) is the single source of
truth for on-device data locations across macOS, Linux, and Windows.
Windows coverage is the newest surface; status of each Windows candidate:

## Verified against published app behavior

| Source | Windows path |
|---|---|
| Claude Code projects/history/settings | `%USERPROFILE%\.claude\{projects,history.jsonl}`, `%USERPROFILE%\.claude.json` |
| Codex sessions/history | `%USERPROFILE%\.codex\{sessions,history.jsonl}` |
| Cursor ai-tracking | `%USERPROFILE%\.cursor\ai-tracking\ai-code-tracking.db` |
| Cursor globalStorage | `%LOCALAPPDATA%\Cursor\User\globalStorage\state.vscdb` (Local is primary; Roaming also probed) |
| Claude Desktop config | `%LOCALAPPDATA%\AnthropicClaude\claude_desktop_config.json` |
| Roo/Cline extension tasks | both `%APPDATA%` and `%LOCALAPPDATA%` `<Editor>\User\globalStorage\<ext>\tasks` |
| OpenCode db/storage | `%USERPROFILE%\.local\share\opencode\…` (XDG-style even on Windows) |

## New candidates (needs on-device verification — Phase 1 spike)

| Source | Candidate | Confidence |
|---|---|---|
| OpenCode config | `%USERPROFILE%\.config\opencode\opencode.json` (XDG-style) + `%APPDATA%\opencode\opencode.json` | medium — probe both |
| Gemini CLI | `%USERPROFILE%\.gemini\{tmp,settings.json}` | high — CLI uses home dotdir cross-platform |
| Copilot CLI | `%USERPROFILE%\.copilot\{session-state,mcp-config.json}` | high — same |
| Codex config.toml | `%USERPROFILE%\.codex\config.toml` | high |
| Credential homes | `%USERPROFILE%\{.aws,.ssh,.npmrc}` | high |

## Verification — no VM required

The `.github/workflows/windows-probe.yml` workflow uses a hosted
`windows-latest` runner as the probe machine:

1. Installs the npm-distributed agent CLIs (Claude Code, Codex, Gemini
   CLI, OpenCode, Copilot CLI) — best-effort, failures reported.
2. Runs them headlessly (`--version`/`--help`) to initialize config dirs
   without auth; snapshots the home/AppData dot-directories.
3. Builds the sensor, runs `paths --json` + `paths --all --json` +
   `doctor`, and diffs discovered bundles against the registry's win32
   candidates.
4. Uploads `probe-report.json` as an artifact; gaps are warnings, never
   build failures (an app may be auth-gated or simply not installed).

Run it on demand: `gh workflow run windows-probe.yml`, then
`gh run download <id> -n windows-path-probe`. It also runs weekly
(Sunday 08:00 UTC). Update the tables above from the report; anything
the probe confirms moves from "new candidates" to "verified".

GUI-only apps (Cursor IDE, Claude Desktop, ChatGPT Desktop, Warp, Zed)
cannot be probed this way — their Windows paths stay marked unverified
until observed on a real install. The registry probes multiple
candidates for exactly this reason.
