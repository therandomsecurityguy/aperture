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

## Verification plan (Phase 1)

1. Spin up a Windows 11 VM; install Claude Code, Codex, Cursor, OpenCode,
   Gemini CLI, Copilot CLI.
2. Run `aperture-sensor paths --json`; diff discovered vs registry.
3. For each miss, locate the real store (Process Monitor / app docs) and
   update the registry + this table.
4. Anything unverifiable stays in the registry but is reported as
   `coverage: unverified` in checkin telemetry — never silently assumed.
