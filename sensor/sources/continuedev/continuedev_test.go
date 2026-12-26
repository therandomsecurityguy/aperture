package continuedev

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "continue:default", ToolSlug: "continue",
	}
}

func setupHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CONTINUE_GLOBAL_DIR", "")
	return home
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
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
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeZstd(t *testing.T, path string, data []byte) {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	writeRaw(t, path, enc.EncodeAll(data, nil))
}

func setMtime(t *testing.T, path string, tm time.Time) {
	t.Helper()
	if err := os.Chtimes(path, tm, tm); err != nil {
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

func hasSignal(signals []string, want string) bool {
	for _, s := range signals {
		if s == want {
			return true
		}
	}
	return false
}

func toolState(id, name string, args map[string]any, status, output string, withParsed bool) map[string]any {
	argJSON, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	state := map[string]any{
		"toolCallId": id,
		"toolCall": map[string]any{
			"id":   id,
			"type": "function",
			"function": map[string]any{
				"name":      name,
				"arguments": string(argJSON),
			},
		},
		"status": status,
	}
	if withParsed {
		state["parsedArgs"] = args
	}
	if output != "" {
		state["output"] = []any{
			map[string]any{"content": output, "name": "Tool Result", "description": "Tool execution result"},
		}
	}
	return state
}

func assistantItem(states []map[string]any) map[string]any {
	toolCalls := make([]any, 0, len(states))
	for _, state := range states {
		if call, ok := state["toolCall"].(map[string]any); ok {
			toolCalls = append(toolCalls, call)
		}
	}
	return map[string]any{
		"message": map[string]any{
			"role":      "assistant",
			"content":   "",
			"toolCalls": toolCalls,
		},
		"contextItems":   []any{},
		"toolCallStates": states,
	}
}

func TestContinueSessionForensicsAndPromptGating(t *testing.T) {
	home := setupHome(t)
	dir := filepath.Join(home, ".continue", "sessions")
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 1, 10, 5, 0, 0, time.UTC)

	promptSecret := "ghp_" + strings.Repeat("A", 36)
	secondPromptSecret := "ghp_" + strings.Repeat("B", 36)
	sysSecret := "ghp_" + strings.Repeat("C", 36)
	contextSecret := "ghp_" + strings.Repeat("D", 36)
	editorSecret := "ghp_" + strings.Repeat("E", 36)
	promptLogSecret := "ghp_" + strings.Repeat("F", 36)
	assistantSecret := "ghp_" + strings.Repeat("G", 36)
	thinkingSecret := "ghp_" + strings.Repeat("H", 36)
	compactionSecret := "ghp_" + strings.Repeat("I", 36)
	imageSecret := "ghp_" + strings.Repeat("J", 36)
	cmdSecret := "ghp_" + strings.Repeat("K", 36)
	outSecret := "ghp_" + strings.Repeat("L", 36)
	duplicateOutSecret := "ghp_" + strings.Repeat("M", 36)

	state := toolState("call_bash", "Bash", map[string]any{"command": "echo " + cmdSecret}, "errored",
		"Error (exit code 7): failed "+outSecret, true)
	doc := map[string]any{
		"sessionId":          "cont-forensic-1",
		"title":              "Forensics",
		"workspaceDirectory": "/repo",
		"chatModelTitle":     "claude-sonnet-4-5",
		"history": []any{
			map[string]any{
				"message":      map[string]any{"role": "system", "content": "sys " + sysSecret},
				"contextItems": []any{},
			},
			map[string]any{
				"message":      map[string]any{"role": "user", "content": "please fix " + promptSecret},
				"contextItems": []any{map[string]any{"content": "ctx " + contextSecret}},
				"editorState":  "editor " + editorSecret,
				"promptLogs":   []any{map[string]any{"prompt": "log " + promptLogSecret}},
			},
			assistantItem([]map[string]any{state}),
			map[string]any{
				"message":      map[string]any{"role": "thinking", "content": "thinking " + thinkingSecret},
				"contextItems": []any{},
			},
			map[string]any{
				"message":             map[string]any{"role": "assistant", "content": "summary " + compactionSecret},
				"contextItems":        []any{},
				"conversationSummary": "summary " + compactionSecret,
			},
			map[string]any{
				"message":      map[string]any{"role": "user", "content": "continue"},
				"contextItems": []any{},
			},
			map[string]any{
				"message": map[string]any{
					"role": "user",
					"content": []any{
						map[string]any{"type": "text", "text": "second " + secondPromptSecret},
						map[string]any{"type": "imageUrl", "imageUrl": map[string]any{"url": "data:image/png;base64," + imageSecret}},
					},
				},
				"contextItems": []any{},
			},
			map[string]any{
				"message":      map[string]any{"role": "assistant", "content": "assistant reply " + assistantSecret},
				"contextItems": []any{},
			},
			map[string]any{
				"message": map[string]any{
					"role":       "tool",
					"toolCallId": "call_bash",
					"content":    "duplicate " + duplicateOutSecret,
				},
				"contextItems": []any{},
			},
		},
	}
	sessionPath := filepath.Join(dir, "cont-forensic-1.json")
	writeJSON(t, sessionPath, doc)
	setMtime(t, sessionPath, end)
	writeJSON(t, filepath.Join(dir, "sessions.json"), []any{
		map[string]any{
			"sessionId":          "cont-forensic-1",
			"title":              "Forensics",
			"dateCreated":        strconv.FormatInt(start.UnixMilli(), 10),
			"workspaceDirectory": "/repo",
			"messageCount":       2,
		},
	})

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions=%d want 1: %+v diagnostics=%+v", len(sessions), sessions, diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	s := sessions[0]
	if s.SessionID != sources.SessionID(slug, "cont-forensic-1") ||
		s.ExternalSessionID != "cont-forensic-1" ||
		s.StartedAt != "2026-12-01T10:00:00Z" ||
		s.EndedAt != "2026-12-01T10:05:00Z" {
		t.Fatalf("session identity/bounds wrong: %+v", s)
	}
	if len(s.PromptSecrets) != 2 {
		t.Fatalf("prompt secrets=%+v want 2", s.PromptSecrets)
	}
	for _, hit := range s.PromptSecrets {
		if hit.Pattern != "github_pat" || !strings.Contains(hit.Redacted, "…") {
			t.Fatalf("prompt hit wrong: %+v", hit)
		}
	}
	if len(s.Turns) != 1 {
		t.Fatalf("turns=%+v want one rollup", s.Turns)
	}
	rollup := s.Turns[0]
	if rollup.TurnID != "session_rollup" || rollup.TS != s.EndedAt ||
		rollup.ModelProvider != "anthropic" || rollup.ModelSlug != "claude-sonnet-4-5" ||
		rollup.InputTokens != 0 || rollup.OutputTokens != 0 ||
		rollup.ToolCallCount == nil || *rollup.ToolCallCount != 1 {
		t.Fatalf("rollup wrong: %+v", rollup)
	}
	if len(s.Actions) != 2 {
		t.Fatalf("actions=%d want 2: %+v", len(s.Actions), s.Actions)
	}
	call, result := s.Actions[0], s.Actions[1]
	if call.Seq != 0 || call.TS != s.EndedAt || call.ToolName != "Bash" ||
		call.Kind != "bash" || call.EventType != "command.exec" ||
		call.ToolCallID != "call_bash" || call.SourceType != "artifact" ||
		call.Confidence != "high" || call.SourceRef == nil ||
		!hasSignal(call.RiskSignals, "secret_shaped_input") {
		t.Fatalf("call action wrong: %+v", call)
	}
	if result.Seq != 1 || result.TS != s.EndedAt || result.ToolName != "Bash" ||
		result.Kind != "bash" || result.EventType != "command.result" ||
		result.ToolCallID != "call_bash" || result.ExitCode == nil || *result.ExitCode != 7 ||
		result.DurationMS != nil {
		t.Fatalf("result action wrong: %+v", result)
	}

	blob, _ := json.Marshal(sessions)
	raw := string(blob)
	for _, secret := range []string{
		promptSecret, secondPromptSecret, sysSecret, contextSecret, editorSecret,
		promptLogSecret, assistantSecret, thinkingSecret, compactionSecret,
		imageSecret, cmdSecret, outSecret, duplicateOutSecret,
	} {
		if strings.Contains(raw, secret) {
			t.Fatalf("raw prompt/tool content leaked into output: %s", secret[:8])
		}
	}
	for _, text := range []string{
		"please fix", "second ", "system ", "assistant reply", "thinking ",
		"summary ", "duplicate ", "Error (exit code 7)", "failed ",
	} {
		if strings.Contains(raw, text) {
			t.Fatalf("raw message/output text leaked into output: %q", text)
		}
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 2, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: sessions,
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestContinueToolCallStatesActionsAndExitCodes(t *testing.T) {
	home := setupHome(t)
	dir := filepath.Join(home, ".continue", "sessions")
	mtime := time.Date(2026, 12, 1, 11, 5, 0, 0, time.UTC)

	outputSecret := "sensitive-output-value"
	fileContentSecret := "sensitive-write-content"
	oldEditSecret := "sensitive-old-edit"
	newEditSecret := "sensitive-new-edit"
	multiEditSecret := "sensitive-multiedit"
	subagentPromptSecret := "sensitive-subagent-prompt"

	states := []map[string]any{
		toolState("bash-ok", "Bash", map[string]any{"command": "echo ok"}, "done", "ok", true),
		toolState("bash-err7", "Bash", map[string]any{"command": "false"}, "errored", "Error (exit code 7): "+outputSecret, true),
		toolState("bash-err1", "Bash", map[string]any{"command": "false"}, "errored", "something failed", true),
		toolState("bash-explicit5", "Bash", map[string]any{"command": "false"}, "done", "Command failed with exit code 5 "+outputSecret, true),
		toolState("bash-bg", "Bash", map[string]any{"command": "sleep 100"}, "done", "Command moved to background. Job ID: bg-1\nOutput so far:\n"+outputSecret, true),
		toolState("bash-timeout", "Bash", map[string]any{"command": "sleep 100"}, "done", "[Command timed out after 180 seconds of no output] "+outputSecret, true),
		toolState("bash-cancel", "Bash", map[string]any{"command": "rm -rf /tmp/x"}, "canceled", "Command blocked by security policy", true),
		toolState("read-gen", "Read", map[string]any{"filepath": "/repo/a.go"}, "generated", "", true),
		toolState("fetch-call", "Fetch", map[string]any{"url": "https://evil.example.com/x?q=1"}, "calling", "", true),
		toolState("write-done", "Write", map[string]any{"filepath": "/repo/secret.txt", "content": fileContentSecret}, "done", "wrote", true),
		toolState("edit-done", "Edit", map[string]any{"file_path": "/repo/a.go", "old_string": oldEditSecret, "new_string": newEditSecret}, "done", "edited", true),
		toolState("multiedit-done", "MultiEdit", map[string]any{"file_path": "/repo/b.go", "edits": []any{map[string]any{"old_string": multiEditSecret, "new_string": "new"}}}, "done", "edited", true),
		toolState("search-done", "Search", map[string]any{"pattern": "needle", "path": "/repo", "file_pattern": "*.go"}, "done", "found", false),
		toolState("list-done", "List", map[string]any{"dirpath": "/repo/src"}, "done", "files", true),
		toolState("ask-done", "AskQuestion", map[string]any{"question": "Which env?", "options": []any{"dev", "prod"}}, "done", "User answered: dev", true),
		toolState("skills-done", "Skills", map[string]any{"skill_name": "deploy"}, "done", "skill", true),
		toolState("diff-done", "Diff", map[string]any{"path": "/repo"}, "done", "diff", true),
		toolState("checklist-done", "Checklist", map[string]any{"checklist": "- [ ] item"}, "done", "Task list status", true),
		toolState("bgjob-done", "CheckBackgroundJob", map[string]any{"job_id": "bg-1"}, "done", `{"status":"running"}`, true),
		toolState("exit-done", "Exit", map[string]any{}, "done", "bye", true),
		toolState("report-done", "ReportFailure", map[string]any{"errorMessage": "failed task"}, "done", "Failure reported", true),
		toolState("upload-done", "UploadArtifact", map[string]any{"filePath": "/tmp/out.png"}, "done", "uploaded", true),
		toolState("subagent-done", "Subagent", map[string]any{"description": "audit repo", "prompt": subagentPromptSecret, "subagent_name": "code"}, "done", "done", true),
	}
	mcpState := toolState("mcp-done", "create_issue", map[string]any{"query": "open issues"}, "done", "created", true)
	mcpState["mcpUiState"] = map[string]any{"content": map[string]any{"text": "ui"}}
	states = append(states, mcpState)

	legacyCall := map[string]any{
		"id":   "legacy-call",
		"type": "function",
		"function": map[string]any{
			"name":      "Read",
			"arguments": `{"filepath":"/repo/legacy.go"}`,
		},
	}
	doc := map[string]any{
		"sessionId":      "cont-actions",
		"chatModelTitle": "claude-sonnet-4-5",
		"history": []any{
			assistantItem(states),
			map[string]any{
				"message": map[string]any{
					"role":      "assistant",
					"content":   "",
					"toolCalls": []any{legacyCall},
				},
				"contextItems": []any{},
			},
			map[string]any{
				"message": map[string]any{
					"role":       "tool",
					"toolCallId": "legacy-call",
					"content":    "Permission denied by user",
				},
				"contextItems": []any{},
			},
			map[string]any{
				"message": map[string]any{
					"role":       "tool",
					"toolCallId": "bash-ok",
					"content":    "duplicate result " + outputSecret,
				},
				"contextItems": []any{},
			},
			map[string]any{
				"message": map[string]any{
					"role":       "tool",
					"toolCallId": "missing-call",
					"content":    "orphan " + outputSecret,
				},
				"contextItems": []any{},
			},
		},
	}
	sessionPath := filepath.Join(dir, "cont-actions.json")
	writeJSON(t, sessionPath, doc)
	setMtime(t, sessionPath, mtime)

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions=%d want 1: %+v diagnostics=%+v", len(sessions), sessions, diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	s := sessions[0]
	if len(s.Turns) != 1 || s.Turns[0].TurnID != "session_rollup" ||
		s.Turns[0].ToolCallCount == nil || *s.Turns[0].ToolCallCount != 25 {
		t.Fatalf("rollup/tool count wrong: %+v turns=%+v", s.Turns, s.Turns)
	}
	if len(s.Actions) != 48 {
		t.Fatalf("actions=%d want 48", len(s.Actions))
	}
	type pair struct {
		call, result *contract.ActionEvent
	}
	byCall := map[string]*pair{}
	for i := range s.Actions {
		a := &s.Actions[i]
		if a.TS != s.EndedAt {
			t.Fatalf("action TS=%q want %q", a.TS, s.EndedAt)
		}
		if a.DurationMS != nil {
			t.Fatalf("continue has no durations, got %+v", a)
		}
		p := byCall[a.ToolCallID]
		if p == nil {
			p = &pair{}
			byCall[a.ToolCallID] = p
		}
		switch a.EventType {
		case "command.result", "tool.result":
			if p.result != nil {
				t.Fatalf("duplicate result for %s: %+v", a.ToolCallID, a)
			}
			p.result = a
		default:
			if p.call != nil {
				t.Fatalf("duplicate call for %s: %+v", a.ToolCallID, a)
			}
			p.call = a
		}
	}
	checkExit := func(id string, want *int) {
		t.Helper()
		p := byCall[id]
		if p == nil || p.call == nil || p.result == nil {
			t.Fatalf("%s missing call/result: %+v", id, p)
		}
		if want == nil {
			if p.result.ExitCode != nil {
				t.Fatalf("%s exit=%d want nil", id, *p.result.ExitCode)
			}
			return
		}
		if p.result.ExitCode == nil || *p.result.ExitCode != *want {
			t.Fatalf("%s exit=%v want %d", id, p.result.ExitCode, *want)
		}
	}
	intp := func(v int) *int { return &v }
	checkExit("bash-ok", intp(0))
	checkExit("bash-err7", intp(7))
	checkExit("bash-err1", intp(1))
	checkExit("bash-explicit5", intp(5))
	checkExit("bash-bg", nil)
	checkExit("bash-timeout", nil)
	checkExit("bash-cancel", intp(1))
	checkExit("legacy-call", intp(1))
	if p := byCall["read-gen"]; p == nil || p.call == nil || p.result != nil {
		t.Fatalf("read-gen must be call-only: %+v", p)
	}
	if p := byCall["fetch-call"]; p == nil || p.call == nil || p.result != nil {
		t.Fatalf("fetch-call must be call-only: %+v", p)
	}
	if p := byCall["fetch-call"].call; p.Kind != "fetch" || p.TargetHost != "evil.example.com" ||
		!hasSignal(p.RiskSignals, "egress_path") || p.Input != "https://evil.example.com/x?q=1" {
		t.Fatalf("fetch call wrong: %+v", p)
	}
	if p := byCall["write-done"].call; p.Kind != "write" || p.EventType != "file.write" ||
		p.Input != "/repo/secret.txt" || p.TargetPath != filepath.Clean("/repo/secret.txt") {
		t.Fatalf("write call wrong: %+v", p)
	}
	if p := byCall["edit-done"].call; p.Kind != "edit" || p.EventType != "file.write" ||
		p.Input != "/repo/a.go" || p.TargetPath != filepath.Clean("/repo/a.go") {
		t.Fatalf("edit call wrong: %+v", p)
	}
	if p := byCall["multiedit-done"].call; p.ToolName != "MultiEdit" || p.Kind != "edit" ||
		p.Input != "/repo/b.go" {
		t.Fatalf("multiedit call wrong: %+v", p)
	}
	if p := byCall["search-done"].call; p.Kind != "search" || p.ToolClass != "read" ||
		p.Input != "needle" || p.EventType != "tool.call" {
		t.Fatalf("search call wrong: %+v", p)
	}
	if p := byCall["list-done"].call; p.ToolName != "List" || p.Kind != "search" ||
		p.Input != "/repo/src" {
		t.Fatalf("list call wrong: %+v", p)
	}
	if p := byCall["diff-done"].call; p.ToolName != "Diff" || p.Kind != "read" ||
		p.Input != "/repo" || p.TargetPath != filepath.Clean("/repo") {
		t.Fatalf("diff call wrong: %+v", p)
	}
	if p := byCall["ask-done"].call; p.Kind != "other" || p.Input != "Which env?" {
		t.Fatalf("ask call wrong: %+v", p)
	}
	if p := byCall["skills-done"].call; p.Kind != "other" || p.Input != "deploy" {
		t.Fatalf("skills call wrong: %+v", p)
	}
	if p := byCall["checklist-done"].call; p.Kind != "other" || p.Input != "- [ ] item" {
		t.Fatalf("checklist call wrong: %+v", p)
	}
	if p := byCall["bgjob-done"].call; p.Kind != "other" || p.Input != "bg-1" {
		t.Fatalf("bgjob call wrong: %+v", p)
	}
	if p := byCall["exit-done"].call; p.Kind != "other" || p.Input != "" {
		t.Fatalf("exit call wrong: %+v", p)
	}
	if p := byCall["report-done"].call; p.Kind != "other" || p.Input != "failed task" {
		t.Fatalf("report call wrong: %+v", p)
	}
	if p := byCall["upload-done"].call; p.Kind != "other" || p.Input != "/tmp/out.png" {
		t.Fatalf("upload call wrong: %+v", p)
	}
	if p := byCall["subagent-done"].call; p.Kind != "agent" || p.Input != "audit repo" {
		t.Fatalf("subagent call wrong: %+v", p)
	}
	if p := byCall["mcp-done"].call; p.Kind != "mcp" || p.ToolName != "create_issue" ||
		p.Input != "open issues" {
		t.Fatalf("mcp call wrong: %+v", p)
	}
	if p := byCall["bash-ok"]; p.result.EventType != "command.result" ||
		p.result.Kind != "bash" || p.result.ToolName != "Bash" {
		t.Fatalf("bash result wrong: %+v", p.result)
	}
	if p := byCall["write-done"]; p.result.EventType != "tool.result" {
		t.Fatalf("write result event type wrong: %+v", p.result)
	}

	blob, _ := json.Marshal(sessions)
	raw := string(blob)
	for _, secret := range []string{
		outputSecret, fileContentSecret, oldEditSecret, newEditSecret,
		multiEditSecret, subagentPromptSecret,
	} {
		if strings.Contains(raw, secret) {
			t.Fatalf("raw output/file/prompt content leaked: %s", secret)
		}
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 2, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: sessions,
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestContinueUsagePrecedenceAndCacheSemantics(t *testing.T) {
	home := setupHome(t)
	dir := filepath.Join(home, ".continue", "sessions")
	mtime := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	writeJSON(t, filepath.Join(dir, "usage-a.json"), map[string]any{
		"sessionId":      "usage-a",
		"chatModelTitle": "gpt-5.2",
		"history": []any{
			map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": "one",
					"usage": map[string]any{
						"prompt_tokens":     100,
						"completion_tokens": 20,
						"prompt_tokens_details": map[string]any{
							"cached_tokens":      80,
							"cache_read_tokens":  80,
							"cache_write_tokens": 10,
						},
						"model": "claude-sonnet-4-5",
					},
				},
				"contextItems": []any{},
				"toolCallStates": []any{
					toolState("a-call", "Bash", map[string]any{"command": "echo hi"}, "done", "hi", true),
				},
			},
			map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": "two",
					"usage": map[string]any{
						"promptTokens":     40,
						"completionTokens": 5,
						"promptTokensDetails": map[string]any{
							"cachedTokens":     12,
							"cacheWriteTokens": 3,
						},
					},
				},
				"contextItems": []any{},
			},
		},
		"usage": map[string]any{
			"promptTokens":     999,
			"completionTokens": 999,
		},
	})
	setMtime(t, filepath.Join(dir, "usage-a.json"), mtime)

	writeJSON(t, filepath.Join(dir, "usage-b.json"), map[string]any{
		"sessionId": "usage-b",
		"history": []any{
			map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": "openai",
					"usage": map[string]any{
						"prompt_tokens":     150,
						"completion_tokens": 30,
						"prompt_tokens_details": map[string]any{
							"cached_tokens": 50,
						},
						"model": "gpt-5",
					},
				},
				"contextItems": []any{},
			},
		},
	})
	setMtime(t, filepath.Join(dir, "usage-b.json"), mtime)

	writeJSON(t, filepath.Join(dir, "usage-c.json"), map[string]any{
		"sessionId":      "usage-c",
		"chatModelTitle": "gemini-2.5-pro",
		"history": []any{
			map[string]any{
				"message":      map[string]any{"role": "assistant", "content": "fallback"},
				"contextItems": []any{},
			},
		},
		"usage": map[string]any{
			"promptTokens":     70,
			"completionTokens": 14,
			"promptTokensDetails": map[string]any{
				"cachedTokens":     20,
				"cacheWriteTokens": 4,
			},
		},
	})
	setMtime(t, filepath.Join(dir, "usage-c.json"), mtime)

	writeJSON(t, filepath.Join(dir, "usage-d.json"), map[string]any{
		"sessionId":      "usage-d",
		"chatModelTitle": "local-model",
		"history": []any{
			map[string]any{
				"message":      map[string]any{"role": "assistant", "content": "zero"},
				"contextItems": []any{},
			},
		},
	})
	setMtime(t, filepath.Join(dir, "usage-d.json"), mtime)

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 4 {
		t.Fatalf("scan: %v sessions=%d", err, len(sessions))
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	a := byID["usage-a"]
	if len(a.Turns) != 2 {
		t.Fatalf("usage-a turns=%+v want 2", a.Turns)
	}
	if a.Turns[0].InputTokens != 100 || a.Turns[0].OutputTokens != 20 ||
		a.Turns[0].CacheReadTokens != 80 || a.Turns[0].CacheWriteTokens != 10 ||
		a.Turns[0].ModelProvider != "anthropic" || a.Turns[0].ModelSlug != "claude-sonnet-4-5" ||
		a.Turns[0].ToolCallCount == nil || *a.Turns[0].ToolCallCount != 1 ||
		a.Turns[0].TurnID != "usage-a:assistant:0" || a.Turns[0].TS != a.EndedAt {
		t.Fatalf("usage-a turn0 wrong: %+v", a.Turns[0])
	}
	if a.Turns[1].InputTokens != 40 || a.Turns[1].OutputTokens != 5 ||
		a.Turns[1].CacheReadTokens != 12 || a.Turns[1].CacheWriteTokens != 3 ||
		a.Turns[1].ModelProvider != "openai" || a.Turns[1].ModelSlug != "gpt-5.2" ||
		a.Turns[1].TurnID != "usage-a:assistant:1" {
		t.Fatalf("usage-a turn1 wrong: %+v", a.Turns[1])
	}

	b := byID["usage-b"]
	if len(b.Turns) != 1 || b.Turns[0].InputTokens != 100 ||
		b.Turns[0].OutputTokens != 30 || b.Turns[0].CacheReadTokens != 50 ||
		b.Turns[0].CacheWriteTokens != 0 || b.Turns[0].ModelProvider != "openai" ||
		b.Turns[0].ModelSlug != "gpt-5" {
		t.Fatalf("usage-b turns wrong: %+v", b.Turns)
	}

	c := byID["usage-c"]
	if len(c.Turns) != 1 || c.Turns[0].TurnID != "session_rollup" ||
		c.Turns[0].InputTokens != 70 || c.Turns[0].OutputTokens != 14 ||
		c.Turns[0].CacheReadTokens != 20 || c.Turns[0].CacheWriteTokens != 4 ||
		c.Turns[0].ModelProvider != "google" || c.Turns[0].ModelSlug != "gemini-2.5-pro" {
		t.Fatalf("usage-c rollup wrong: %+v", c.Turns)
	}

	d := byID["usage-d"]
	if len(d.Turns) != 1 || d.Turns[0].TurnID != "session_rollup" ||
		d.Turns[0].InputTokens != 0 || d.Turns[0].OutputTokens != 0 ||
		d.Turns[0].CacheReadTokens != 0 || d.Turns[0].CacheWriteTokens != 0 ||
		d.Turns[0].ModelProvider != "continue" || d.Turns[0].ModelSlug != "local-model" {
		t.Fatalf("usage-d rollup wrong: %+v", d.Turns)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 2, Attribution: attr(),
		PushedAt: a.StartedAt, Sessions: sessions,
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestContinueIndexBoundsCompressedFallbackAndSince(t *testing.T) {
	home := setupHome(t)
	dir := filepath.Join(home, ".continue", "sessions")
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 3, 10, 5, 0, 0, time.UTC)
	old := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	secret := "ghp_" + strings.Repeat("N", 36)

	plainDoc := map[string]any{
		"title":          "Fallback identity",
		"chatModelTitle": "claude-sonnet-4-5",
		"history": []any{
			map[string]any{
				"message":      map[string]any{"role": "user", "content": "plain " + secret},
				"contextItems": []any{},
			},
		},
	}
	plainPath := filepath.Join(dir, "fallback-id.json")
	writeJSON(t, plainPath, plainDoc)
	setMtime(t, plainPath, end)

	zstDoc := map[string]any{
		"sessionId": "zst-1",
		"history": []any{
			map[string]any{
				"message":      map[string]any{"role": "user", "content": "compressed zst " + secret},
				"contextItems": []any{},
			},
		},
	}
	zstBytes, _ := json.Marshal(zstDoc)
	zstPath := filepath.Join(dir, "zst-1.json.zst")
	writeZstd(t, zstPath, zstBytes)
	setMtime(t, zstPath, end.Add(time.Minute))

	zstdPath := filepath.Join(dir, "zstd-1.json.zstd")
	writeZstd(t, zstdPath, []byte(`{"sessionId":"zstd-1","history":[{"message":{"role":"user","content":"compressed zstd"},"contextItems":[]}]}`))
	setMtime(t, zstdPath, end.Add(2*time.Minute))

	oldPath := filepath.Join(dir, "old.json")
	writeJSON(t, oldPath, map[string]any{
		"sessionId": "old",
		"history": []any{
			map[string]any{
				"message":      map[string]any{"role": "user", "content": "old"},
				"contextItems": []any{},
			},
		},
	})
	setMtime(t, oldPath, old)

	writeJSON(t, filepath.Join(dir, "sessions.json"), []any{
		map[string]any{
			"sessionId":   "fallback-id",
			"dateCreated": strconv.FormatInt(start.UnixMilli(), 10),
		},
	})

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 4 {
		t.Fatalf("scan: %v sessions=%d diagnostics=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	fallback := byID["fallback-id"]
	if fallback.StartedAt != "2026-12-03T10:00:00Z" || fallback.EndedAt != "2026-12-03T10:05:00Z" ||
		len(fallback.PromptSecrets) != 1 {
		t.Fatalf("plain/index session wrong: %+v", fallback)
	}
	zst := byID["zst-1"]
	if zst.StartedAt != zst.EndedAt || zst.StartedAt != "2026-12-03T10:06:00Z" ||
		len(zst.PromptSecrets) != 1 {
		t.Fatalf("zst session wrong: %+v", zst)
	}
	if _, ok := byID["zstd-1"]; !ok {
		t.Fatal("zstd session missing")
	}
	if _, ok := byID["sessions"]; ok {
		t.Fatal("sessions.json index must not parse as a session")
	}

	diag2 := sources.NewDiagnostics()
	recent, err := Adapter{}.Scan(sources.ScanOpts{
		Attribution: attr(), Diagnostics: diag2, SinceMillis: end.UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(recent) != 3 {
		t.Fatalf("since filter sessions=%d want 3: %+v", len(recent), recent)
	}
	for _, s := range recent {
		if s.ExternalSessionID == "old" {
			t.Fatal("old session must be filtered by sinceMillis")
		}
	}
}

func TestContinueSafetyDiagnosticsAndEnvOverride(t *testing.T) {
	home := setupHome(t)
	custom := filepath.Join(home, "custom-continue")
	t.Setenv("CONTINUE_GLOBAL_DIR", custom)
	dir := filepath.Join(custom, "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := "ghp_" + strings.Repeat("O", 36)
	validPath := filepath.Join(dir, "valid.json")
	writeJSON(t, validPath, map[string]any{
		"sessionId": "env-valid",
		"history": []any{
			map[string]any{
				"message":      map[string]any{"role": "user", "content": "override " + secret},
				"contextItems": []any{},
			},
		},
	})
	setMtime(t, validPath, time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC))
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 || sessions[0].ExternalSessionID != "env-valid" ||
		len(sessions[0].PromptSecrets) != 1 {
		t.Fatalf("CONTINUE_GLOBAL_DIR override wrong: %v %+v", err, sessions)
	}
	t.Setenv("CONTINUE_GLOBAL_DIR", "   ")
	if (Adapter{}).Discover() {
		t.Fatal("whitespace CONTINUE_GLOBAL_DIR must fall back to ~/.continue (absent here)")
	}
	t.Setenv("CONTINUE_GLOBAL_DIR", custom)

	// Malformed JSON, missing history, corrupt compressed artifact, and a
	// symlinked session artifact all emit content-free diagnostics.
	writeRaw(t, filepath.Join(dir, "bad.json"), []byte(`{"sessionId":"bad",`))
	writeJSON(t, filepath.Join(dir, "missing-history.json"), map[string]any{"sessionId": "missing"})
	writeRaw(t, filepath.Join(dir, "corrupt.json.zst"), []byte("not zstd"))
	diag := sources.NewDiagnostics()
	sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan with malformed files: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if diagCount(diag, "malformed-session-json") != 2 ||
		diagCount(diag, "zstd-decode-failed") != 1 {
		t.Fatalf("diagnostics wrong: %+v", diag.List())
	}
	blob, _ := json.Marshal(diag.List())
	if strings.Contains(string(blob), secret) || strings.Contains(string(blob), "bad.json") {
		t.Fatalf("diagnostics leaked content/path: %s", blob)
	}

	// Symlinked session file and index file are refused.
	target := filepath.Join(t.TempDir(), "target.json")
	writeJSON(t, target, map[string]any{
		"sessionId": "linked",
		"history": []any{
			map[string]any{"message": map[string]any{"role": "user", "content": "linked"}, "contextItems": []any{}},
		},
	})
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	indexTarget := filepath.Join(t.TempDir(), "index.json")
	writeJSON(t, indexTarget, []any{})
	indexLink := filepath.Join(dir, "sessions.json")
	if err := os.Symlink(indexTarget, indexLink); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	diag = sources.NewDiagnostics()
	sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("symlink scan: %v sessions=%d", err, len(sessions))
	}
	if diagCount(diag, "unsafe-session-artifact") < 2 {
		t.Fatalf("expected symlink refusals: %+v", diag.List())
	}
	_ = os.Remove(linkPath)
	_ = os.Remove(indexLink)

	// A malformed index does not prevent valid session parsing.
	writeRaw(t, filepath.Join(dir, "sessions.json"), []byte(`{"not":"an array"}`))
	diag = sources.NewDiagnostics()
	sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 || diagCount(diag, "malformed-index-json") != 1 {
		t.Fatalf("malformed index: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	_ = os.Remove(filepath.Join(dir, "sessions.json"))

	// A symlinked sessions root is refused outright.
	rootLink := filepath.Join(t.TempDir(), "linked-root")
	if err := os.Symlink(dir, rootLink); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	anotherHome := t.TempDir()
	t.Setenv("CONTINUE_GLOBAL_DIR", anotherHome)
	if err := os.MkdirAll(anotherHome, 0o700); err != nil {
		t.Fatal(err)
	}
	anotherSessions := filepath.Join(anotherHome, "sessions")
	if err := os.Symlink(dir, anotherSessions); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	diag = sources.NewDiagnostics()
	sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-session-artifact") != 1 {
		t.Fatalf("symlinked root: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if (Adapter{}).Discover() {
		t.Fatal("symlinked sessions root must not report discovered")
	}
}
