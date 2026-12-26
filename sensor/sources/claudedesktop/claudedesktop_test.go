package claudedesktop

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "claude-desktop:default", ToolSlug: "claude-desktop",
	}
}

func sec(ch byte) string {
	return "ghp_" + strings.Repeat(string(ch), 36)
}

func setupHome(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	code := paths.Find("claude-desktop.sessions")
	cowork := paths.Find("claude-cowork.sessions")
	if code == nil || cowork == nil || len(code.Candidates[paths.CurrentOS()]) == 0 || len(cowork.Candidates[paths.CurrentOS()]) == 0 {
		t.Fatal("Claude desktop path bundles missing")
	}
	codeRoot := paths.ExpandFor(code.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
	coworkRoot := paths.ExpandFor(cowork.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
	if err := os.MkdirAll(codeRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(coworkRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	return codeRoot, coworkRoot
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeRaw(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeZstd(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	compressed := enc.EncodeAll(data, nil)
	enc.Close()
	writeRaw(t, path, compressed)
}

func writeJSONL(t *testing.T, path string, lines []any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, line := range lines {
		data, err := json.Marshal(line)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func diagCount(diag *sources.Diagnostics, kind string) int {
	for _, d := range diag.List() {
		if d.Kind == kind {
			return d.Count
		}
	}
	return 0
}

func validateSessionsV2(t *testing.T, sessions []contract.Session) {
	t.Helper()
	if len(sessions) == 0 {
		t.Fatal("no sessions to validate")
	}
	for _, s := range sessions {
		if err := contract.Validate(&contract.IngestBatch{
			BatchID: "b", SchemaVersion: 2, Attribution: s.Attribution,
			PushedAt: s.StartedAt, Sessions: []contract.Session{s},
		}); err != nil {
			t.Fatalf("schema v2 (%s): %v", s.ExternalSessionID, err)
		}
	}
}

func actionByCall(t *testing.T, sess contract.Session, callID string, result bool) contract.ActionEvent {
	t.Helper()
	for _, a := range sess.Actions {
		if a.ToolCallID != callID {
			continue
		}
		isResult := a.EventType == "tool.result" || a.EventType == "command.result"
		if result == isResult {
			return a
		}
	}
	t.Fatalf("action %s result=%v missing in %s", callID, result, sess.ExternalSessionID)
	return contract.ActionEvent{}
}

func TestCodeTabAndCoworkShells(t *testing.T) {
	codeRoot, coworkRoot := setupHome(t)
	base := int64(1_796_000_000_000)
	codePromptSecret := sec('A')
	codeTitleSecret := sec('B')
	coworkPromptSecret := sec('C')
	coworkSystemSecret := sec('D')
	coworkTitleSecret := sec('E')

	codeManifest := filepath.Join(codeRoot, "acct-1", "org-1", "local-code-1.json")
	writeJSON(t, codeManifest, map[string]any{
		"sessionId": "local-code-1", "cliSessionId": "cli-code-1", "cwd": "/repo",
		"createdAt": base, "lastActivityAt": base + 60000, "model": "claude-sonnet-4-5",
		"branch": "feature/work", "title": "code title " + codeTitleSecret,
		"permissionMode": "default", "originCwd": "/repo",
	})
	coworkManifest := filepath.Join(coworkRoot, "acct-1", "org-1", "local-cowork-1.json")
	writeJSON(t, coworkManifest, map[string]any{
		"sessionId": "local-cowork-1", "processName": "sweet-cool-newton",
		"vmProcessName": "sweet-cool-newton", "cwd": "/sessions/sweet-cool-newton",
		"createdAt": base, "lastActivityAt": base + 60000, "model": "claude-opus-4-6",
		"initialMessage": "human start " + coworkPromptSecret,
		"systemPrompt":   "system " + coworkSystemSecret,
		"title":          "title " + coworkTitleSecret,
	})
	_ = codePromptSecret

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	bySlug := map[string]contract.Session{}
	for _, s := range sessions {
		bySlug[s.Attribution.ToolSlug] = s
	}
	code := bySlug["claude-desktop"]
	if code.ExternalSessionID != "local-code-1" || code.GitBranch != "feature/work" ||
		code.StartedAt != msToTS(base) || code.EndedAt != msToTS(base+60000) {
		t.Fatalf("code shell metadata wrong: %+v", code)
	}
	if len(code.Turns) != 1 || code.Turns[0].TurnID != "session_rollup" ||
		code.Turns[0].ModelProvider != "anthropic" || code.Turns[0].ModelSlug != "claude-sonnet-4-5" ||
		code.Turns[0].InputTokens != 0 || len(code.Actions) != 0 || len(code.PromptSecrets) != 0 {
		t.Fatalf("code shell must be zero-token/no-prompt: %+v", code)
	}
	cowork := bySlug["claude-cowork"]
	if cowork.ExternalSessionID != "local-cowork-1" ||
		len(cowork.Turns) != 1 || cowork.Turns[0].InputTokens != 0 || len(cowork.Actions) != 0 {
		t.Fatalf("cowork shell wrong: %+v", cowork)
	}
	if len(cowork.PromptSecrets) != 1 {
		t.Fatalf("cowork manifest prompt secrets=%+v want 1", cowork.PromptSecrets)
	}
	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{codePromptSecret, codeTitleSecret, coworkPromptSecret, coworkSystemSecret, coworkTitleSecret} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw manifest content leaked: %s", bad[:8])
		}
	}
	validateSessionsV2(t, sessions)
	if !(Adapter{}).Discover() {
		t.Fatal("adapter should discover safe roots")
	}
}

func TestCoworkTranscriptForensicsAndSubagent(t *testing.T) {
	_, coworkRoot := setupHome(t)
	base := int64(1_796_000_100_000)
	sessionID := "local_12345678-abcd-4def-89ab-0123456789ab"
	cliID := "cli-sess-1"
	manifestDir := filepath.Join(coworkRoot, "acct-1", "org-1")
	manifestPath := filepath.Join(manifestDir, sessionID+".json")
	workDir := filepath.Join(manifestDir, sessionID)
	projectDir := filepath.Join(workDir, ".claude", "projects", "-sessions-sweet-cool-newton")
	transcriptPath := filepath.Join(projectDir, cliID+".jsonl")
	subagentPath := filepath.Join(projectDir, cliID, "subagents", "agent-abc.jsonl")

	promptSecret := sec('F')
	reminderSecret := sec('G')
	systemSecret := sec('H')
	titleSecret := sec('I')
	assistantSecret := sec('J')
	reasoningSecret := sec('K')
	writeSecret := sec('L')
	oldSecret := sec('M')
	newSecret := sec('N')
	outputSecret := sec('O')
	fileContentSecret := sec('P')
	searchOutputSecret := sec('Q')
	subagentPromptSecret := sec('R')
	subagentOutputSecret := sec('S')
	mcpBodySecret := sec('T')
	metaSecret := sec('U')
	commandSecret := sec('V')
	sidePromptSecret := sec('W')
	sideOutputSecret := sec('X')
	subOutputSecret := sec('Y')
	auditSecret := sec('Z')

	writeJSON(t, manifestPath, map[string]any{
		"sessionId": sessionID, "cliSessionId": cliID, "processName": "sweet-cool-newton",
		"vmProcessName": "sweet-cool-newton", "cwd": "/sessions/sweet-cool-newton",
		"createdAt": base, "lastActivityAt": base + 5000, "model": "claude-opus-4-6",
		"initialMessage": "please inspect " + promptSecret,
		"systemPrompt":   "system prompt " + systemSecret,
		"title":          "title " + titleSecret,
	})

	calls := []any{
		map[string]any{"type": "tool_use", "id": "call_bash", "name": "Bash", "input": map[string]any{"command": "rm -rf /tmp/cowork"}},
		map[string]any{"type": "tool_use", "id": "call_read", "name": "Read", "input": map[string]any{"file_path": "/repo/a.go"}},
		map[string]any{"type": "tool_use", "id": "call_write", "name": "Write", "input": map[string]any{"file_path": "/repo/out.txt", "content": writeSecret}},
		map[string]any{"type": "tool_use", "id": "call_edit", "name": "Edit", "input": map[string]any{"file_path": "/repo/e.go", "old_string": oldSecret, "new_string": newSecret}},
		map[string]any{"type": "tool_use", "id": "call_grep", "name": "Grep", "input": map[string]any{"pattern": "needle", "path": "/repo"}},
		map[string]any{"type": "tool_use", "id": "call_task", "name": "Task", "input": map[string]any{"description": "audit repo", "subagent_type": "Explore", "prompt": subagentPromptSecret}},
		map[string]any{"type": "tool_use", "id": "call_fetch", "name": "WebFetch", "input": map[string]any{"url": "https://example.com/docs"}},
		map[string]any{"type": "tool_use", "id": "call_mcp", "name": "mcp__github__create_issue", "input": map[string]any{"title": "bug title", "body": mcpBodySecret}},
		map[string]any{"type": "tool_use", "id": "call_bash2", "name": "Bash", "input": map[string]any{"command": "sleep 30", "run_in_background": true}},
		map[string]any{"type": "tool_use", "id": "call_bash3", "name": "Bash", "input": map[string]any{"command": "false"}},
		map[string]any{"type": "tool_use", "id": "call_bash_err", "name": "Bash", "input": map[string]any{"command": "bad"}},
		map[string]any{"type": "tool_use", "id": "call_bash_ok", "name": "Bash", "input": map[string]any{"command": "true"}},
	}
	usage := map[string]any{
		"input_tokens": 100, "output_tokens": 50,
		"cache_creation_input_tokens": 10, "cache_read_input_tokens": 900,
	}
	results := []any{
		map[string]any{"type": "tool_result", "tool_use_id": "call_bash", "content": "out " + outputSecret + "\nExit code: 9"},
		map[string]any{"type": "tool_result", "tool_use_id": "call_read", "content": fileContentSecret},
		map[string]any{"type": "tool_result", "tool_use_id": "call_write", "content": "written"},
		map[string]any{"type": "tool_result", "tool_use_id": "call_edit", "is_error": true, "content": "edit failed"},
		map[string]any{"type": "tool_result", "tool_use_id": "call_grep", "content": "matches " + searchOutputSecret},
		map[string]any{"type": "tool_result", "tool_use_id": "call_task", "content": "agent output " + subagentOutputSecret},
		map[string]any{"type": "tool_result", "tool_use_id": "call_fetch", "content": "page body"},
		map[string]any{"type": "tool_result", "tool_use_id": "call_mcp", "content": "created issue"},
		map[string]any{"type": "tool_result", "tool_use_id": "call_bash2", "content": "Command running in background with ID: bg-1"},
		map[string]any{"type": "tool_result", "tool_use_id": "call_bash3", "content": "Exit code: 3\nout"},
		map[string]any{"type": "tool_result", "tool_use_id": "call_bash_err", "is_error": true, "content": "failed"},
		map[string]any{"type": "tool_result", "tool_use_id": "call_bash_ok", "content": "ok"},
	}
	envelopes := []any{
		map[string]any{"code": 7, "durationMs": 1500, "stdout": outputSecret, "stderr": "err " + outputSecret},
		map[string]any{"durationMs": 200},
		map[string]any{},
		map[string]any{},
		map[string]any{},
		map[string]any{"status": "success", "agentId": "abc", "totalDurationMs": 2500, "totalTokens": 1234, "prompt": subagentPromptSecret},
		map[string]any{},
		map[string]any{},
		map[string]any{},
		map[string]any{},
		map[string]any{},
		map[string]any{"code": 0, "durationMs": 500},
	}
	assistantFull := map[string]any{
		"type": "assistant", "timestamp": msToTS(base + 1000),
		"sessionId": cliID, "requestId": "req_1", "uuid": "u-full",
		"message": map[string]any{
			"id": "msg_1", "role": "assistant", "model": "claude-opus-4-6", "usage": usage,
			"content": append([]any{
				map[string]any{"type": "text", "text": "assistant answer " + assistantSecret},
				map[string]any{"type": "thinking", "thinking": reasoningSecret, "signature": "sig"},
			}, calls...),
		},
	}
	mainLines := []any{
		map[string]any{
			"type": "user", "timestamp": msToTS(base),
			"message": map[string]any{
				"role":    "user",
				"content": "<system-reminder>\nreminder " + reminderSecret + "\n</system-reminder>\nplease inspect " + promptSecret,
			},
		},
		// Earlier streaming chunk with only two calls; same message id/request.
		map[string]any{
			"type": "assistant", "timestamp": msToTS(base + 900),
			"requestId": "req_1", "uuid": "u-chunk",
			"message": map[string]any{
				"id": "msg_1", "role": "assistant", "model": "claude-opus-4-6", "usage": usage,
				"content": calls[:2],
			},
		},
		assistantFull,
		map[string]any{
			"type": "assistant", "timestamp": msToTS(base + 1500),
			"requestId": "req_2", "uuid": "u-2",
			"message": map[string]any{
				"id": "msg_2", "role": "assistant", "model": "claude-opus-4-6",
				"usage": map[string]any{"input_tokens": 40, "output_tokens": 5},
				"content": []any{
					map[string]any{"type": "text", "text": "assistant answer " + assistantSecret},
					map[string]any{"type": "thinking", "thinking": reasoningSecret},
				},
			},
		},
		map[string]any{
			"type": "user", "timestamp": msToTS(base + 2000),
			"message":       map[string]any{"role": "user", "content": results},
			"toolUseResult": envelopes,
		},
		// Sidechain and non-conversation records in the main file are excluded.
		map[string]any{
			"type": "assistant", "timestamp": msToTS(base + 2100), "isSidechain": true, "agentId": "xyz",
			"message": map[string]any{
				"id": "msg_side", "role": "assistant", "model": "claude-haiku-4-5",
				"usage":   map[string]any{"input_tokens": 5, "output_tokens": 5},
				"content": []any{map[string]any{"type": "tool_use", "id": "side_call", "name": "Bash", "input": map[string]any{"command": "echo side " + sideOutputSecret}}},
			},
		},
		map[string]any{
			"type": "user", "timestamp": msToTS(base + 2200), "isMeta": true,
			"message": map[string]any{"role": "user", "content": "meta " + metaSecret},
		},
		map[string]any{
			"type": "user", "timestamp": msToTS(base + 2300),
			"message": map[string]any{"role": "user", "content": "<command-name>/clear</command-name>\n" + commandSecret},
		},
		map[string]any{
			"type": "user", "timestamp": msToTS(base + 2400), "isSidechain": true, "agentId": "xyz",
			"message": map[string]any{"role": "user", "content": "sidechain prompt " + sidePromptSecret},
		},
		map[string]any{
			"type": "progress", "timestamp": msToTS(base + 2450),
			"data": map[string]any{"output": sidePromptSecret},
		},
		map[string]any{
			"type": "file-history-snapshot", "timestamp": msToTS(base + 2460),
			"snapshot": map[string]any{"trackedFileBackups": map[string]any{"/repo/secret.go": writeSecret}},
		},
		map[string]any{
			"type": "system", "timestamp": msToTS(base + 2470),
			"content": "system " + systemSecret,
		},
	}
	writeJSONL(t, transcriptPath, mainLines)

	writeJSONL(t, subagentPath, []any{
		map[string]any{
			"type": "user", "timestamp": msToTS(base + 1500), "isSidechain": true, "agentId": "abc",
			"message": map[string]any{"role": "user", "content": "subagent prompt " + subagentPromptSecret},
		},
		map[string]any{
			"type": "assistant", "timestamp": msToTS(base + 1600), "isSidechain": true, "agentId": "abc",
			"requestId": "req_sub_1", "uuid": "u-sub-1",
			"message": map[string]any{
				"id": "msg_sub_1", "role": "assistant", "model": "claude-haiku-4-5",
				"usage": map[string]any{"input_tokens": 20, "output_tokens": 5, "cache_creation_input_tokens": 2, "cache_read_input_tokens": 3},
				"content": []any{
					map[string]any{"type": "text", "text": "sub answer " + subagentOutputSecret},
					map[string]any{"type": "tool_use", "id": "sub_read", "name": "Read", "input": map[string]any{"file_path": "/repo/sub.go"}},
				},
			},
		},
		map[string]any{
			"type": "user", "timestamp": msToTS(base + 1700), "isSidechain": true, "agentId": "abc",
			"message":       map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "sub_read", "content": "sub file " + subOutputSecret}}},
			"toolUseResult": map[string]any{"durationMs": 100},
		},
	})
	// Coexisting audit log must not double-count usage or leak its text when
	// the transcript already supplied per-message usage turns.
	writeJSONL(t, filepath.Join(workDir, "audit.jsonl"), []any{
		map[string]any{
			"type": "result", "subtype": "success", "_audit_timestamp": msToTS(base + 2600),
			"usage":  map[string]any{"input_tokens": 999, "output_tokens": 111},
			"result": "final " + auditSecret, "total_cost_usd": 1.25,
		},
	})

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	var main, child contract.Session
	for _, s := range sessions {
		if s.ExternalSessionID == sessionID {
			main = s
		} else {
			child = s
		}
	}
	if main.SessionID == "" {
		t.Fatal("main Cowork session missing")
	}
	if main.StartedAt != msToTS(base) || main.EndedAt != msToTS(base+5000) {
		t.Fatalf("main bounds wrong: %+v", main)
	}
	if main.Attribution.ToolSlug != "claude-cowork" {
		t.Fatalf("main slug wrong: %+v", main.Attribution)
	}
	if len(main.PromptSecrets) != 1 {
		t.Fatalf("main prompt secrets=%+v want 1", main.PromptSecrets)
	}
	if len(main.Actions) != 24 {
		t.Fatalf("main actions=%d want 24: %+v", len(main.Actions), main.Actions)
	}
	bashCall := actionByCall(t, main, "call_bash", false)
	if bashCall.ToolName != "Bash" || bashCall.Kind != "bash" || bashCall.ToolClass != "destructive" ||
		bashCall.Input != "rm -rf /tmp/cowork" || bashCall.EventType != "command.exec" ||
		bashCall.SourceRef == nil || bashCall.SourceType != "artifact" || bashCall.Confidence != "high" {
		t.Fatalf("bash call wrong: %+v", bashCall)
	}
	bashResult := actionByCall(t, main, "call_bash", true)
	if bashResult.EventType != "command.result" || bashResult.ExitCode == nil || *bashResult.ExitCode != 7 ||
		bashResult.DurationMS == nil || *bashResult.DurationMS != 1500 {
		t.Fatalf("bash result wrong: %+v", bashResult)
	}
	if call := actionByCall(t, main, "call_read", false); call.Kind != "read" || call.Input != "/repo/a.go" {
		t.Fatalf("read call wrong: %+v", call)
	}
	if result := actionByCall(t, main, "call_read", true); result.ExitCode != nil ||
		result.DurationMS == nil || *result.DurationMS != 200 {
		t.Fatalf("read result wrong: %+v", result)
	}
	if call := actionByCall(t, main, "call_write", false); call.Kind != "write" || call.Input != "/repo/out.txt" {
		t.Fatalf("write call wrong: %+v", call)
	}
	if call := actionByCall(t, main, "call_edit", false); call.Kind != "edit" || call.Input != "/repo/e.go" {
		t.Fatalf("edit call wrong: %+v", call)
	}
	if result := actionByCall(t, main, "call_edit", true); result.ExitCode == nil || *result.ExitCode != 1 {
		t.Fatalf("errored edit result wrong: %+v", result)
	}
	if call := actionByCall(t, main, "call_grep", false); call.Kind != "search" || call.Input != "needle" {
		t.Fatalf("grep call wrong: %+v", call)
	}
	if call := actionByCall(t, main, "call_task", false); call.Kind != "agent" || call.Input != "audit repo" ||
		strings.Contains(call.Input, subagentPromptSecret) {
		t.Fatalf("task call wrong: %+v", call)
	}
	if result := actionByCall(t, main, "call_task", true); result.ExitCode != nil ||
		result.DurationMS == nil || *result.DurationMS != 2500 {
		t.Fatalf("task result wrong: %+v", result)
	}
	if call := actionByCall(t, main, "call_fetch", false); call.Kind != "fetch" ||
		call.Input != "https://example.com/docs" || call.TargetHost != "example.com" ||
		!hasSignal(call.RiskSignals, "egress_path") {
		t.Fatalf("fetch call wrong: %+v", call)
	}
	if call := actionByCall(t, main, "call_mcp", false); call.Kind != "mcp" || call.Input != "bug title" ||
		strings.Contains(call.Input, mcpBodySecret) {
		t.Fatalf("mcp call wrong: %+v", call)
	}
	if result := actionByCall(t, main, "call_bash2", true); result.ExitCode != nil ||
		result.DurationMS == nil || *result.DurationMS != 1000 {
		t.Fatalf("background bash result wrong: %+v", result)
	}
	if result := actionByCall(t, main, "call_bash3", true); result.ExitCode == nil || *result.ExitCode != 3 {
		t.Fatalf("text exit fallback wrong: %+v", result)
	}
	if result := actionByCall(t, main, "call_bash_err", true); result.ExitCode == nil || *result.ExitCode != 1 {
		t.Fatalf("errored bash result wrong: %+v", result)
	}
	if result := actionByCall(t, main, "call_bash_ok", true); result.ExitCode == nil || *result.ExitCode != 0 ||
		result.DurationMS == nil || *result.DurationMS != 500 {
		t.Fatalf("bash success result wrong: %+v", result)
	}
	for _, a := range main.Actions {
		if a.ToolCallID == "side_call" || a.ToolCallID == "msg_side" {
			t.Fatalf("sidechain action must not enter main session: %+v", a)
		}
	}
	if len(main.Turns) != 2 {
		t.Fatalf("main turns=%d want 2: %+v", len(main.Turns), main.Turns)
	}
	turn0 := main.Turns[0]
	if turn0.TurnID != "msg_1" || turn0.TS != msToTS(base+1000) ||
		turn0.ModelProvider != "anthropic" || turn0.ModelSlug != "claude-opus-4-6" ||
		turn0.InputTokens != 100 || turn0.OutputTokens != 50 ||
		turn0.CacheReadTokens != 900 || turn0.CacheWriteTokens != 10 ||
		turn0.ToolCallCount == nil || *turn0.ToolCallCount != 12 {
		t.Fatalf("turn0 wrong: %+v", turn0)
	}
	turn1 := main.Turns[1]
	if turn1.TurnID != "msg_2" || turn1.InputTokens != 40 || turn1.OutputTokens != 5 ||
		turn1.CacheReadTokens != 0 || turn1.CacheWriteTokens != 0 || turn1.ToolCallCount != nil {
		t.Fatalf("turn1 wrong: %+v", turn1)
	}

	if child.ExternalSessionID != sessionID+":subagent:abc" ||
		child.ParentSessionID != main.SessionID || child.SubAgentID != "abc" ||
		len(child.PromptSecrets) != 0 {
		t.Fatalf("child lineage/prompt gating wrong: %+v", child)
	}
	if len(child.Actions) != 2 || child.Actions[0].Kind != "read" ||
		child.Actions[0].Input != "/repo/sub.go" || child.Actions[0].SubAgentID != "abc" ||
		child.Actions[1].EventType != "tool.result" || child.Actions[1].SubAgentID != "abc" {
		t.Fatalf("child actions wrong: %+v", child.Actions)
	}
	if child.Actions[1].DurationMS == nil || *child.Actions[1].DurationMS != 100 {
		t.Fatalf("child result duration wrong: %+v", child.Actions[1])
	}
	if len(child.Turns) != 1 || child.Turns[0].TurnID != "msg_sub_1" ||
		child.Turns[0].InputTokens != 20 || child.Turns[0].OutputTokens != 5 ||
		child.Turns[0].CacheReadTokens != 3 || child.Turns[0].CacheWriteTokens != 2 ||
		child.Turns[0].ModelProvider != "anthropic" || child.Turns[0].ToolCallCount == nil ||
		*child.Turns[0].ToolCallCount != 1 {
		t.Fatalf("child turns wrong: %+v", child.Turns)
	}

	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		promptSecret, reminderSecret, systemSecret, titleSecret, assistantSecret,
		reasoningSecret, writeSecret, oldSecret, newSecret, outputSecret,
		fileContentSecret, searchOutputSecret, subagentPromptSecret, subagentOutputSecret,
		mcpBodySecret, metaSecret, commandSecret, sidePromptSecret, sideOutputSecret,
		subOutputSecret, auditSecret,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{
		"please inspect", "system prompt", "assistant answer", "edit failed",
		"agent output", "page body", "sub file", "final ", "command-name",
	} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateSessionsV2(t, sessions)
}

func TestCoworkAuditFallbackAndUsage(t *testing.T) {
	_, coworkRoot := setupHome(t)
	base := int64(1_796_000_200_000)
	manifestDir := filepath.Join(coworkRoot, "acct-2", "org-2")

	// Session A: audit conversation fallback with per-message usage; result
	// aggregate must not add a second turn.
	sessionA := "local_audit_aaaaaaaa-1111-4111-8111-111111111111"
	workA := filepath.Join(manifestDir, sessionA)
	auditPromptSecret := sec('A')
	reminderSecret := sec('B')
	assistantSecret := sec('C')
	auditOutputSecret := sec('D')
	syntheticSecret := sec('E')
	replaySecret := sec('F')
	resultTextSecret := sec('G')
	writeJSON(t, filepath.Join(manifestDir, sessionA+".json"), map[string]any{
		"sessionId": sessionA, "cliSessionId": "cli-audit-a", "processName": "proc-a",
		"vmProcessName": "proc-a", "cwd": "/sessions/proc-a",
		"createdAt": base, "lastActivityAt": base + 2000, "model": "claude-sonnet-4-6",
	})
	writeJSONL(t, filepath.Join(workA, "audit.jsonl"), []any{
		map[string]any{"type": "system", "subtype": "init", "_audit_timestamp": msToTS(base), "cwd": "/sessions/proc-a", "tools": []any{"Bash"}},
		map[string]any{
			"type": "user", "_audit_timestamp": msToTS(base + 100),
			"message": map[string]any{"role": "user", "content": "<system-reminder>reminder " + reminderSecret + "</system-reminder>\nask " + auditPromptSecret},
		},
		map[string]any{
			"type": "assistant", "_audit_timestamp": msToTS(base + 1000),
			"message": map[string]any{
				"id": "audit_msg_1", "role": "assistant", "model": "claude-sonnet-4-6",
				"usage": map[string]any{"input_tokens": 30, "output_tokens": 10, "cache_read_input_tokens": 5, "cache_creation_input_tokens": 1},
				"content": []any{
					map[string]any{"type": "text", "text": "assistant " + assistantSecret},
					map[string]any{"type": "tool_use", "id": "audit_call", "name": "Bash", "input": map[string]any{"command": "ls -la"}},
				},
			},
		},
		map[string]any{
			"type": "user", "_audit_timestamp": msToTS(base + 1200),
			"message":       map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "audit_call", "content": "out " + auditOutputSecret}}},
			"toolUseResult": map[string]any{"code": 0, "durationMs": 300, "stdout": auditOutputSecret},
		},
		map[string]any{
			"type": "user", "_audit_timestamp": msToTS(base + 1300), "is_synthetic": true,
			"message": map[string]any{"role": "user", "content": "synthetic " + syntheticSecret},
		},
		map[string]any{
			"type": "user", "_audit_timestamp": msToTS(base + 1400), "is_replay": true,
			"message": map[string]any{"role": "user", "content": "replay " + replaySecret},
		},
		map[string]any{
			"type": "result", "subtype": "success", "_audit_timestamp": msToTS(base + 2000),
			"usage":  map[string]any{"input_tokens": 500, "output_tokens": 100, "cache_read_input_tokens": 50, "cache_creation_input_tokens": 10},
			"result": "final " + resultTextSecret, "total_cost_usd": 1.5,
		},
	})

	// Session B: audit-only prompt + result aggregate usage (no per-message
	// assistant turns), with working directory named by the UUID first eight.
	sessionB := "local_1234abcd-5678-4abc-9def-001122334455"
	workB := filepath.Join(manifestDir, "1234abcd")
	secondPromptSecret := sec('H')
	secondResultSecret := sec('I')
	writeJSON(t, filepath.Join(manifestDir, sessionB+".json"), map[string]any{
		"sessionId": sessionB, "cliSessionId": "cli-audit-b", "processName": "proc-b",
		"vmProcessName": "proc-b", "cwd": "/sessions/proc-b",
		"createdAt": base + 10000, "lastActivityAt": base + 10500, "model": "claude-opus-4-6",
	})
	writeJSONL(t, filepath.Join(workB, "audit.jsonl"), []any{
		map[string]any{
			"type": "user", "_audit_timestamp": msToTS(base + 10100),
			"message": map[string]any{"role": "user", "content": "prompt only " + secondPromptSecret},
		},
		map[string]any{
			"type": "result", "subtype": "success", "_audit_timestamp": msToTS(base + 10500),
			"usage":      map[string]any{"input_tokens": 110, "output_tokens": 20, "cache_read_input_tokens": 15, "cache_creation_input_tokens": 5},
			"modelUsage": map[string]any{"claude-opus-4-6": map[string]any{"inputTokens": 110}},
			"result":     "second final " + secondResultSecret,
		},
	})

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	var a, b contract.Session
	for _, s := range sessions {
		switch s.ExternalSessionID {
		case sessionA:
			a = s
		case sessionB:
			b = s
		}
	}
	if a.Attribution.ToolSlug != "claude-cowork" || len(a.PromptSecrets) != 1 {
		t.Fatalf("audit session A wrong: %+v", a)
	}
	if len(a.Actions) != 2 || a.Actions[0].ToolName != "Bash" || a.Actions[0].Input != "ls -la" {
		t.Fatalf("audit session A actions wrong: %+v", a.Actions)
	}
	if result := actionByCall(t, a, "audit_call", true); result.ExitCode == nil || *result.ExitCode != 0 ||
		result.DurationMS == nil || *result.DurationMS != 300 {
		t.Fatalf("audit session A result wrong: %+v", result)
	}
	if len(a.Turns) != 1 || a.Turns[0].TurnID != "audit_msg_1" ||
		a.Turns[0].InputTokens != 30 || a.Turns[0].OutputTokens != 10 ||
		a.Turns[0].CacheReadTokens != 5 || a.Turns[0].CacheWriteTokens != 1 ||
		a.Turns[0].ModelProvider != "anthropic" || a.Turns[0].ToolCallCount == nil ||
		*a.Turns[0].ToolCallCount != 1 {
		t.Fatalf("audit session A turns wrong: %+v", a.Turns)
	}
	if len(b.PromptSecrets) != 1 {
		t.Fatalf("audit session B prompt secrets=%+v want 1", b.PromptSecrets)
	}
	if len(b.Actions) != 0 || len(b.Turns) != 1 || b.Turns[0].TurnID != "session_rollup" ||
		b.Turns[0].InputTokens != 110 || b.Turns[0].OutputTokens != 20 ||
		b.Turns[0].CacheReadTokens != 15 || b.Turns[0].CacheWriteTokens != 5 ||
		b.Turns[0].ModelProvider != "anthropic" || b.Turns[0].ModelSlug != "claude-opus-4-6" ||
		b.Turns[0].ToolCallCount != nil {
		t.Fatalf("audit session B rollup wrong: %+v", b)
	}
	blob, _ := json.Marshal(sessions)
	for _, bad := range []string{
		auditPromptSecret, reminderSecret, assistantSecret, auditOutputSecret,
		syntheticSecret, replaySecret, resultTextSecret, secondPromptSecret,
		secondResultSecret,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("audit raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{"final ", "second final", "synthetic ", "replay "} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("audit raw content leaked: %q", content)
		}
	}
	validateSessionsV2(t, sessions)
}

func TestCoworkDiagnosticsSymlinksAndCompression(t *testing.T) {
	codeRoot, coworkRoot := setupHome(t)
	base := int64(1_796_000_300_000)

	// Compressed nested Code-tab manifest (.json.zstd).
	writeZstd(t, filepath.Join(codeRoot, "acct-3", "org-3", "local-zstd.json.zstd"), map[string]any{
		"sessionId": "local-zstd", "cliSessionId": "cli-zstd", "cwd": "/repo",
		"createdAt": base, "lastActivityAt": base + 1000, "model": "claude-sonnet-4-5",
		"branch": "branch-z",
	})

	// Malformed and identity-less manifests.
	writeRaw(t, filepath.Join(coworkRoot, "acct-3", "org-3", "bad.json"), []byte("{bad"))
	writeJSON(t, filepath.Join(coworkRoot, "acct-3", "org-3", "no-id.json"), map[string]any{"title": "no id"})
	// Corrupt compressed manifest.
	writeRaw(t, filepath.Join(codeRoot, "acct-3", "org-3", "corrupt.json.zst"), []byte("not zstd"))
	// Symlinked manifest is refused.
	realManifest := filepath.Join(t.TempDir(), "real.json")
	writeJSON(t, realManifest, map[string]any{
		"sessionId": "local-linked", "cliSessionId": "cli-linked", "cwd": "/repo",
		"createdAt": base, "lastActivityAt": base + 1000, "model": "claude-sonnet-4-5",
	})
	linkOK := true
	if err := os.Symlink(realManifest, filepath.Join(codeRoot, "acct-3", "org-3", "link.json")); err != nil {
		t.Logf("symlink unavailable: %v", err)
		linkOK = false
	}

	symPromptSecret := sec('J')
	symSession := "local_sym_aaaaaaaa-2222-4222-8222-222222222222"
	symWork := filepath.Join(coworkRoot, "acct-3", "org-3", symSession)
	writeJSON(t, filepath.Join(coworkRoot, "acct-3", "org-3", symSession+".json"), map[string]any{
		"sessionId": symSession, "cliSessionId": "cli-sym", "processName": "proc-sym",
		"vmProcessName": "proc-sym", "cwd": "/sessions/proc-sym",
		"createdAt": base, "lastActivityAt": base + 1000, "model": "claude-opus-4-6",
		"initialMessage": "symlink prompt " + symPromptSecret,
	})
	symProjects := filepath.Join(symWork, ".claude", "projects", "proj")
	if err := os.MkdirAll(symProjects, 0o755); err != nil {
		t.Fatal(err)
	}
	realTranscript := filepath.Join(t.TempDir(), "real-transcript.jsonl")
	writeJSONL(t, realTranscript, []any{
		map[string]any{"type": "user", "timestamp": msToTS(base), "message": map[string]any{"role": "user", "content": "linked transcript secret " + sec('K')}},
	})
	if linkOK {
		if err := os.Symlink(realTranscript, filepath.Join(symProjects, "cli-sym.jsonl")); err != nil {
			t.Logf("transcript symlink unavailable: %v", err)
		}
	}

	// Malformed transcript line + tool_use without a name.
	badLinesSession := "local_badlines_aaaaaaaa-3333-4333-8333-333333333333"
	badLinesWork := filepath.Join(coworkRoot, "acct-3", "org-3", badLinesSession)
	badLinesProject := filepath.Join(badLinesWork, ".claude", "projects", "proj")
	writeJSON(t, filepath.Join(coworkRoot, "acct-3", "org-3", badLinesSession+".json"), map[string]any{
		"sessionId": badLinesSession, "cliSessionId": "cli-badlines", "processName": "proc-badlines",
		"vmProcessName": "proc-badlines", "cwd": "/sessions/proc-badlines",
		"createdAt": base, "lastActivityAt": base + 1000, "model": "claude-opus-4-6",
	})
	if err := os.MkdirAll(badLinesProject, 0o755); err != nil {
		t.Fatal(err)
	}
	badTranscript := strings.Join([]string{
		`{"type":"user","timestamp":"` + msToTS(base) + `","message":{"role":"user","content":"badlines prompt"}}`,
		`{not-json`,
		`{"type":"assistant","timestamp":"` + msToTS(base+100) + `","message":{"id":"m1","role":"assistant","model":"claude-sonnet-4-5","usage":{"input_tokens":5,"output_tokens":2},"content":[{"type":"tool_use","name":"","id":"badname"}]}}`,
	}, "\n") + "\n"
	writeRaw(t, filepath.Join(badLinesProject, "cli-badlines.jsonl"), []byte(badTranscript))

	// Malformed audit line fallback.
	badAuditSession := "local_badaudit_aaaaaaaa-4444-4444-8444-444444444444"
	badAuditWork := filepath.Join(coworkRoot, "acct-3", "org-3", badAuditSession)
	writeJSON(t, filepath.Join(coworkRoot, "acct-3", "org-3", badAuditSession+".json"), map[string]any{
		"sessionId": badAuditSession, "cliSessionId": "cli-badaudit", "processName": "proc-badaudit",
		"vmProcessName": "proc-badaudit", "cwd": "/sessions/proc-badaudit",
		"createdAt": base, "lastActivityAt": base + 1000, "model": "claude-opus-4-6",
	})
	writeRaw(t, filepath.Join(badAuditWork, "audit.jsonl"), []byte("{bad-audit\n"))

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	// Expected sessions: compressed code shell + symlink Cowork manifest
	// shell + badlines transcript session + badaudit fallback shell.
	if len(sessions) != 4 {
		t.Fatalf("sessions=%d want 4: %+v", len(sessions), sessions)
	}
	if diagCount(diag, "malformed-session-json") != 2 ||
		diagCount(diag, "zstd-decode-failed") != 1 ||
		diagCount(diag, "malformed-jsonl-line") != 2 ||
		diagCount(diag, "malformed-cowork-record") != 1 {
		t.Fatalf("diagnostics wrong: %+v", diag.List())
	}
	if linkOK && diagCount(diag, "unsafe-desktop-artifact") < 2 {
		t.Fatalf("expected manifest + transcript symlink refusals: %+v", diag.List())
	}
	diagBlob, _ := json.Marshal(diag.List())
	for _, bad := range []string{symPromptSecret, sec('K'), "badlines prompt", "bad.json", "link.json"} {
		if strings.Contains(string(diagBlob), bad) {
			t.Fatalf("diagnostics leaked content/path: %s", diagBlob)
		}
	}
	var zstdSession contract.Session
	for _, s := range sessions {
		if s.ExternalSessionID == "local-zstd" {
			zstdSession = s
		}
	}
	if zstdSession.Attribution.ToolSlug != "claude-desktop" || zstdSession.GitBranch != "branch-z" ||
		len(zstdSession.Turns) != 1 || zstdSession.Turns[0].InputTokens != 0 {
		t.Fatalf("compressed code manifest parse wrong: %+v", zstdSession)
	}
	validateSessionsV2(t, sessions)
	if filtered, err := (Adapter{}).Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: base + 1_000_000,
	}); err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}

	// Symlinked roots are refused and not discovered.
	home2 := t.TempDir()
	t.Setenv("HOME", home2)
	t.Setenv("USERPROFILE", home2)
	coworkBundle := paths.Find("claude-cowork.sessions")
	if coworkBundle == nil || len(coworkBundle.Candidates[paths.CurrentOS()]) == 0 {
		t.Fatal("claude-cowork.sessions bundle missing")
	}
	linkedRoot := paths.ExpandFor(coworkBundle.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
	if err := os.MkdirAll(filepath.Dir(linkedRoot), 0o755); err != nil {
		t.Fatal(err)
	}
	realRoot := filepath.Join(t.TempDir(), "real-cowork")
	if err := os.MkdirAll(realRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realRoot, linkedRoot); err != nil {
		t.Logf("symlinked root unavailable: %v", err)
	} else {
		if (Adapter{}).Discover() {
			t.Fatal("symlinked root must not report discovered")
		}
		diag = sources.NewDiagnostics()
		sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-desktop-artifact") < 1 {
			t.Fatalf("symlinked root: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	}
}

func TestCoworkTerminalExitAcknowledgements(t *testing.T) {
	_, coworkRoot := setupHome(t)
	base := int64(1_796_000_400_000)
	sessionID := "local_exits_aaaa-5555-4555-8555-555555555555"
	manifestDir := filepath.Join(coworkRoot, "acct-4", "org-4")
	workDir := filepath.Join(manifestDir, sessionID)
	projectDir := filepath.Join(workDir, ".claude", "projects", "proj")
	writeJSON(t, filepath.Join(manifestDir, sessionID+".json"), map[string]any{
		"sessionId": sessionID, "cliSessionId": "cli-exits", "processName": "proc-exits",
		"vmProcessName": "proc-exits", "cwd": "/sessions/proc-exits",
		"createdAt": base, "lastActivityAt": base + 2000, "model": "claude-opus-4-6",
	})
	type exitCase struct {
		id      string
		name    string
		args    map[string]any
		content string
		isError bool
		env     map[string]any
		want    *int
	}
	cases := []exitCase{
		{id: "c_timeout", name: "Bash", args: map[string]any{"command": "sleep 60"}, content: "Command timed out after 30s"},
		{id: "c_interrupted", name: "Bash", args: map[string]any{"command": "tail -f x"}, content: "interrupted by user", env: map[string]any{"interrupted": true}},
		{id: "c_signal", name: "Bash", args: map[string]any{"command": "true"}, content: "Process terminated by signal SIGTERM"},
		{id: "c_undefined", name: "Bash", args: map[string]any{"command": "false"}, content: "Exit code: <undefined, notify user>"},
		{id: "c_status_err", name: "Bash", args: map[string]any{"command": "bad"}, content: "failed", env: map[string]any{"status": "error"}, want: intPtr(1)},
		{id: "c_status_timeout", name: "Bash", args: map[string]any{"command": "slow"}, content: "long running", env: map[string]any{"status": "timeout"}},
		{id: "c_fallback", name: "Bash", args: map[string]any{"command": "echo"}, content: "Exit code: 4\noutput", want: intPtr(4)},
		{id: "c_read_err", name: "Read", args: map[string]any{"file_path": "/repo/x"}, content: "read failed", isError: true, env: map[string]any{}, want: intPtr(1)},
		{id: "c_fetch_err", name: "WebFetch", args: map[string]any{"url": "https://example.com"}, content: "fetch failed", env: map[string]any{"status": "failed"}, want: intPtr(1)},
	}
	calls := make([]any, 0, len(cases))
	blocks := make([]any, 0, len(cases))
	envelopes := make([]any, 0, len(cases))
	for _, tc := range cases {
		calls = append(calls, map[string]any{"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.args})
		block := map[string]any{"type": "tool_result", "tool_use_id": tc.id, "content": tc.content}
		if tc.isError {
			block["is_error"] = true
		}
		blocks = append(blocks, block)
		env := tc.env
		if env == nil {
			env = map[string]any{}
		}
		envelopes = append(envelopes, env)
	}
	writeJSONL(t, filepath.Join(projectDir, "cli-exits.jsonl"), []any{
		map[string]any{"type": "user", "timestamp": msToTS(base), "message": map[string]any{"role": "user", "content": "run checks"}},
		map[string]any{
			"type": "assistant", "timestamp": msToTS(base + 1000), "requestId": "req-exits",
			"message": map[string]any{
				"id": "msg_exits", "role": "assistant", "model": "claude-opus-4-6",
				"usage":   map[string]any{"input_tokens": 10, "output_tokens": 5},
				"content": calls,
			},
		},
		map[string]any{
			"type": "user", "timestamp": msToTS(base + 2000),
			"message":       map[string]any{"role": "user", "content": blocks},
			"toolUseResult": envelopes,
		},
	})
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	for _, tc := range cases {
		result := actionByCall(t, s, tc.id, true)
		if tc.want == nil {
			if result.ExitCode != nil {
				t.Fatalf("%s: expected no exit code, got %d", tc.id, *result.ExitCode)
			}
		} else if result.ExitCode == nil || *result.ExitCode != *tc.want {
			t.Fatalf("%s: exit=%v want %d", tc.id, result.ExitCode, *tc.want)
		}
		if result.DurationMS == nil || *result.DurationMS != 1000 {
			t.Fatalf("%s: derived duration=%v want 1000", tc.id, result.DurationMS)
		}
	}
	validateSessionsV2(t, sessions)
}

func intPtr(v int) *int { return &v }

func hasSignal(signals []string, want string) bool {
	for _, s := range signals {
		if s == want {
			return true
		}
	}
	return false
}
