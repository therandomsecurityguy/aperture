package roofamily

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
		AgentID: "sensor", ToolSlug: "sensor",
	}
}

func secret(ch byte) string {
	return "ghp_" + strings.Repeat(string(ch), 36)
}

func setupHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func taskRoot(t *testing.T, bundle string) string {
	t.Helper()
	b := paths.Find(bundle)
	if b == nil || len(b.Candidates[paths.CurrentOS()]) == 0 {
		t.Fatalf("%s bundle missing", bundle)
	}
	return paths.ExpandFor(b.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
}

func makeTaskDir(t *testing.T, tasksDir, taskID string) string {
	t.Helper()
	dir := filepath.Join(tasksDir, taskID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeTaskFile(t *testing.T, taskDir, name string, v any) string {
	t.Helper()
	path := filepath.Join(taskDir, name)
	var data []byte
	switch x := v.(type) {
	case []byte:
		data = x
	case string:
		data = []byte(x)
	default:
		var err error
		data, err = json.MarshalIndent(x, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeZstdTaskFile(t *testing.T, taskDir, name string, v any) {
	t.Helper()
	var raw []byte
	switch x := v.(type) {
	case []byte:
		raw = x
	case string:
		raw = []byte(x)
	default:
		var err error
		raw, err = json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
	}
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	compressed := enc.EncodeAll(raw, nil)
	enc.Close()
	writeTaskFile(t, taskDir, name, compressed)
}

func diagCount(diag *sources.Diagnostics, kind string) int {
	for _, d := range diag.List() {
		if d.Kind == kind {
			return d.Count
		}
	}
	return 0
}

func toolUse(id, name string, input any) map[string]any {
	return map[string]any{"type": "tool_use", "id": id, "name": name, "input": input}
}

func toolResult(id string, isError bool, content any) map[string]any {
	m := map[string]any{"type": "tool_result", "tool_use_id": id, "content": content}
	if isError {
		m["is_error"] = true
	}
	return m
}

func validateV2(t *testing.T, sessions []contract.Session) {
	t.Helper()
	a := attr()
	a.ToolSlug = "roo"
	a.AgentID = "roo:default"
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 2, Attribution: a,
		PushedAt: sessions[0].StartedAt, Sessions: sessions,
	}); err != nil {
		t.Fatal("schema v2:", err)
	}
}

func sessionByID(t *testing.T, sessions []contract.Session, extID string) contract.Session {
	t.Helper()
	for _, s := range sessions {
		if s.ExternalSessionID == extID {
			return s
		}
	}
	t.Fatalf("session %s missing", extID)
	return contract.Session{}
}

func actionByCallAndType(t *testing.T, sess contract.Session, callID, eventType string) contract.ActionEvent {
	t.Helper()
	for _, a := range sess.Actions {
		if a.ToolCallID != callID {
			continue
		}
		isResult := a.EventType == "tool.result" || a.EventType == "command.result"
		if eventType == "" && !isResult {
			return a
		}
		if eventType != "" && a.EventType == eventType {
			return a
		}
	}
	t.Fatalf("action %s/%s missing in %s", callID, eventType, sess.ExternalSessionID)
	return contract.ActionEvent{}
}

func resultActionByCall(t *testing.T, sess contract.Session, callID string) contract.ActionEvent {
	t.Helper()
	for _, a := range sess.Actions {
		if a.ToolCallID == callID && (a.EventType == "tool.result" || a.EventType == "command.result") {
			return a
		}
	}
	t.Fatalf("result action %s missing in %s", callID, sess.ExternalSessionID)
	return contract.ActionEvent{}
}

func TestClineStandaloneTasks(t *testing.T) {
	home := setupHome(t)
	tasksDir := taskRoot(t, "cline-standalone.tasks")
	taskDir := makeTaskDir(t, tasksDir, "1796000000000")
	secretValue := secret('C')
	followupSecret := secret('D')
	msgs := []any{
		map[string]any{"ts": 1796000000000, "type": "say", "say": "text", "text": "starting use this key " + secretValue},
		map[string]any{"ts": 1796000000500, "type": "ask", "ask": "followup", "text": "model question " + followupSecret},
		map[string]any{"ts": 1796000002000, "type": "ask", "ask": "command", "text": "rm -rf /tmp/build"},
		map[string]any{"ts": 1796000003000, "type": "say", "say": "api_req_started", "tokensIn": 100, "tokensOut": 50, "cacheReads": 900},
	}
	writeTaskFile(t, taskDir, "ui_messages.json", msgs)
	_ = home

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.Attribution.ToolSlug != "cline-standalone" {
		t.Fatalf("slug: %s", s.Attribution.ToolSlug)
	}
	if len(s.Turns) != 1 || s.Turns[0].CacheReadTokens != 900 ||
		s.Turns[0].InputTokens != 0 || s.Turns[0].OutputTokens != 50 {
		t.Fatalf("token turn wrong: %+v", s.Turns)
	}
	if len(s.Actions) != 1 || s.Actions[0].ToolClass != "destructive" {
		t.Fatalf("command action wrong: %+v", s.Actions)
	}
	if len(s.PromptSecrets) != 1 {
		t.Fatalf("prompt secret must come from human UI text and ignore followup questions: %+v", s.PromptSecrets)
	}
	raw, _ := json.Marshal(s)
	for _, bad := range []string{secretValue, followupSecret} {
		if strings.Contains(string(raw), bad) {
			t.Fatal("raw secret in evidence")
		}
	}
	validateV2(t, sessions)
}

func TestKiloCompressedTaskStore(t *testing.T) {
	setupHome(t)
	tasksDir := taskRoot(t, "kilo-ext.tasks")
	taskDir := makeTaskDir(t, tasksDir, "1796000000000")
	msgs := `[
		{"ts":1796000000000,"type":"ask","ask":"followup","text":"review this repo"},
		{"ts":1796000001000,"type":"ask","ask":"command","text":"ls -la"},
		{"ts":1796000002000,"type":"say","say":"api_req_started","tokensIn":12,"tokensOut":4}
	]`
	writeZstdTaskFile(t, taskDir, "ui_messages.json.zst", msgs)
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("kilo scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.Attribution.ToolSlug != "kilo" || len(s.Actions) != 1 || len(s.Turns) != 1 {
		t.Fatalf("kilo session wrong: %+v", s)
	}
	if s.Actions[0].ToolClass != "write" || s.Turns[0].InputTokens != 12 {
		t.Fatalf("kilo actions/turns wrong: %+v", s)
	}
	validateV2(t, sessions)
}

func TestRooAPIForensicsAndPromptGating(t *testing.T) {
	setupHome(t)
	tasksDir := taskRoot(t, "roo-ext.tasks")
	rootDir := makeTaskDir(t, tasksDir, "task-root")
	childDir := makeTaskDir(t, tasksDir, "task-child")
	rootOnlyChildDir := makeTaskDir(t, tasksDir, "task-child-rootonly")

	base := int64(1_796_000_000_000)
	promptSecret := secret('A')
	envSecret := secret('B')
	imageSecret := secret('C')
	summarySecret := secret('D')
	truncSecret := secret('E')
	reasoningSecret := secret('F')
	assistantSecret := secret('G')
	writeSecret := secret('H')
	diffSecret := secret('I')
	patchSecret := secret('J')
	mcpArgSecret := secret('K')
	nativeContentSecret := secret('L')
	askQuestionSecret := secret('M')
	newTaskPromptSecret := secret('N')
	todoSecret := secret('O')
	imagePromptSecret := secret('P')
	resultOutputSecret := secret('Q')
	orphanUserMessageSecret := secret('R')
	approvalFeedbackSecret := secret('S')
	deniedFeedbackSecret := secret('T')
	answerSecret := secret('U')
	execFeedbackSecret := secret('V')
	uiFirstTextSecret := secret('W')
	uiFeedbackSecret := secret('X')
	followupQuestionSecret := secret('Y')
	historyTaskSecret := secret('Z')
	childHistorySecret := secret('a')
	childPromptSecret := secret('b')
	childUISecret := secret('c')
	childRootOnlyHistorySecret := secret('d')
	childRootOnlyUISecret := secret('e')

	writeTaskFile(t, rootDir, "history_item.json", map[string]any{
		"id": "task-root", "task": "root task " + historyTaskSecret, "ts": base + 2800,
		"workspace": "/repo", "mode": "code",
	})
	apiMessages := []any{
		map[string]any{
			"role": "user", "ts": base,
			"content": []any{
				map[string]any{"type": "text", "text": "<environment_details>\n" + envSecret + "\n</environment_details>"},
				map[string]any{"type": "text", "text": "<user_message>\nplease inspect " + promptSecret + "\n</user_message>"},
				map[string]any{"type": "image", "source": map[string]any{"type": "base64", "data": imageSecret}},
			},
		},
		map[string]any{
			"role": "assistant", "ts": base + 1000,
			"content": []any{
				map[string]any{"type": "thinking", "thinking": reasoningSecret},
				map[string]any{"type": "text", "text": "assistant response " + assistantSecret},
				toolUse("call_exec", "execute_command", map[string]any{"command": "rm -rf /tmp/build", "cwd": "/repo"}),
				toolUse("call_read", "read_file", map[string]any{
					"files": []any{
						map[string]any{"path": "/repo/a.go", "lineRanges": []any{map[string]any{"start": 1, "end": 2}}},
						map[string]any{"path": "/repo/b.go"},
					},
				}),
				toolUse("call_write", "write_to_file", map[string]any{"path": "/repo/out.txt", "content": writeSecret}),
				toolUse("call_diff", "apply_diff", map[string]any{"path": "/repo/edit.go", "diff": diffSecret}),
				toolUse("call_patch", "apply_patch", map[string]any{
					"patch": "*** Begin Patch\n*** Update File: /repo/patch.go\n@@\n-old " + patchSecret + "\n+new\n*** End Patch",
				}),
				toolUse("call_search", "search_files", map[string]any{"regex": "needle", "path": "/repo"}),
				toolUse("call_list", "list_files", map[string]any{"path": "/repo"}),
				toolUse("call_mcp", "use_mcp_tool", map[string]any{
					"server_name": "github", "tool_name": "create_issue",
					"arguments": map[string]any{"body": mcpArgSecret},
				}),
				toolUse("call_native", "mcp_server_tool", map[string]any{"command": "echo hi", "content": nativeContentSecret}),
				toolUse("call_ask", "ask_followup_question", map[string]any{
					"question": "which " + askQuestionSecret + "?", "follow_up": []any{},
				}),
				toolUse("call_new", "new_task", map[string]any{
					"mode": "code", "message": newTaskPromptSecret, "todos": todoSecret,
				}),
				toolUse("call_switch", "switch_mode", map[string]any{"mode_slug": "architect", "reason": "design"}),
				toolUse("call_readcmd", "read_command_output", map[string]any{"artifact_id": "artifact-1", "search": "needle"}),
				toolUse("call_slash", "run_slash_command", map[string]any{"command": "deploy", "args": "prod"}),
				toolUse("call_skill", "skill", map[string]any{"skill": "security-review", "args": "x"}),
				toolUse("call_image", "generate_image", map[string]any{"prompt": imagePromptSecret, "path": "/repo/image.png"}),
				toolUse("call_todo", "update_todo_list", map[string]any{"todos": "- [ ] " + todoSecret}),
				toolUse("call_done", "attempt_completion", map[string]any{"result": "done"}),
				toolUse("call_exec2", "execute_command", map[string]any{"command": "sleep 30"}),
			},
		},
		map[string]any{
			"role": "user", "ts": base + 2500,
			"content": []any{
				toolResult("call_exec", false, "Command executed in terminal within working directory '/repo'. Exit code: 7\nOutput:\n"+resultOutputSecret),
				toolResult("call_read", false, "File contents "+resultOutputSecret),
				toolResult("call_write", false, `{"status":"approved","feedback":"`+approvalFeedbackSecret+`"}`+"\n\nwritten"),
				toolResult("call_diff", false, `{"status":"denied","feedback":"`+deniedFeedbackSecret+`"}`),
				toolResult("call_patch", true, "patch failed"),
				toolResult("call_ask", false, "<user_message>\n"+answerSecret+"\n</user_message>"),
				toolResult("call_exec2", false, "Command is still running in terminal from '/repo'.\n\n<user_message>\n"+execFeedbackSecret+"\n</user_message>"),
				toolResult("orphan-call", false, "<user_message>\n"+orphanUserMessageSecret+"\n</user_message>"),
			},
		},
		map[string]any{
			"role": "user", "ts": base + 2600, "isSummary": true,
			"content": []any{map[string]any{"type": "text", "text": "summary " + summarySecret}},
		},
		map[string]any{
			"role": "user", "ts": base + 2700, "isTruncationMarker": true,
			"content": []any{map[string]any{"type": "text", "text": truncSecret}},
		},
		map[string]any{
			"role": "assistant", "ts": base + 2800, "type": "reasoning",
			"content": []any{map[string]any{"type": "text", "text": reasoningSecret}},
		},
	}
	writeTaskFile(t, rootDir, "api_conversation_history.json", apiMessages)
	uiMessages := []any{
		map[string]any{"ts": base, "type": "say", "say": "text", "text": "ui first " + uiFirstTextSecret},
		map[string]any{"ts": base + 50, "type": "ask", "ask": "followup", "text": "followup " + followupQuestionSecret},
		map[string]any{"ts": base + 100, "type": "say", "say": "user_feedback", "text": "ui feedback " + uiFeedbackSecret},
		map[string]any{"ts": base + 1200, "type": "say", "say": "api_req_started", "text": `{"apiProtocol":"anthropic","tokensIn":1000,"tokensOut":200,"cacheWrites":100,"cacheReads":700,"cost":0.01}`},
		map[string]any{"ts": base + 1300, "type": "say", "say": "api_req_started", "text": `{"apiProtocol":"openai","tokensIn":50}`},
		map[string]any{"ts": base + 1350, "type": "say", "say": "api_req_finished", "text": `{"tokensIn":80,"tokensOut":10,"cacheReads":20}`},
		map[string]any{"ts": base + 1400, "type": "ask", "ask": "command", "text": "rm -rf /tmp/ui-should-not-emit"},
		map[string]any{"ts": base + 1500, "type": "ask", "ask": "tool", "text": `{"tool":"readFile","path":"/repo/ui-only.go","content":"ui-only-content"}`},
	}
	writeTaskFile(t, rootDir, "ui_messages.json", uiMessages)

	writeTaskFile(t, childDir, "history_item.json", map[string]any{
		"id": "task-child", "parentTaskId": "task-root", "rootTaskId": "task-root",
		"task": "child prompt " + childHistorySecret, "ts": base + 4000,
	})
	writeTaskFile(t, childDir, "api_conversation_history.json", []any{
		map[string]any{
			"role": "user", "ts": base + 3000,
			"content": []any{map[string]any{"type": "text", "text": "<user_message>\nchild " + childPromptSecret + "\n</user_message>"}},
		},
		map[string]any{
			"role": "assistant", "ts": base + 3100,
			"content": []any{toolUse("child-call", "read_file", map[string]any{"path": "/repo/child.go"})},
		},
		map[string]any{
			"role": "user", "ts": base + 3200,
			"content": []any{toolResult("child-call", false, "Exit code: 0\nchild content")},
		},
	})
	writeTaskFile(t, childDir, "ui_messages.json", []any{
		map[string]any{"ts": base + 3000, "type": "say", "say": "text", "text": "child ui " + childUISecret},
	})

	writeTaskFile(t, rootOnlyChildDir, "history_item.json", map[string]any{
		"id": "task-child-rootonly", "rootTaskId": "task-root",
		"task": "rootonly child " + childRootOnlyHistorySecret, "ts": base + 5000,
	})
	writeTaskFile(t, rootOnlyChildDir, "ui_messages.json", []any{
		map[string]any{"ts": base + 5000, "type": "say", "say": "user_feedback", "text": "rootonly ui " + childRootOnlyUISecret},
	})

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 3 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	root := sessionByID(t, sessions, "task-root")
	if root.StartedAt != msToTS(base) || root.EndedAt != msToTS(base+2800) {
		t.Fatalf("root bounds wrong: %+v", root)
	}
	if len(root.PromptSecrets) != 7 {
		t.Fatalf("root prompt secrets=%+v want 7", root.PromptSecrets)
	}
	if len(root.Actions) != 26 {
		t.Fatalf("root actions=%d want 26: %+v", len(root.Actions), root.Actions)
	}
	execCall := actionByCallAndType(t, root, "call_exec", "command.exec")
	if execCall.ToolName != "execute_command" || execCall.Kind != "bash" ||
		execCall.ToolClass != "destructive" || execCall.Input != "rm -rf /tmp/build" ||
		execCall.SourceRef == nil || execCall.SourceType != "artifact" || execCall.Confidence != "high" ||
		execCall.EventType != "command.exec" {
		t.Fatalf("exec call wrong: %+v", execCall)
	}
	execResult := actionByCallAndType(t, root, "call_exec", "command.result")
	if execResult.ExitCode == nil || *execResult.ExitCode != 7 ||
		execResult.DurationMS == nil || *execResult.DurationMS != 1500 ||
		execResult.TS != msToTS(base+2500) {
		t.Fatalf("exec result wrong: %+v", execResult)
	}
	readCall := actionByCallAndType(t, root, "call_read", "")
	if readCall.Kind != "read" || readCall.Input != "/repo/a.go, /repo/b.go" {
		t.Fatalf("read call wrong: %+v", readCall)
	}
	readResult := actionByCallAndType(t, root, "call_read", "tool.result")
	if readResult.ExitCode != nil || readResult.DurationMS == nil || *readResult.DurationMS != 1500 {
		t.Fatalf("read result wrong: %+v", readResult)
	}
	writeCall := actionByCallAndType(t, root, "call_write", "")
	if writeCall.Kind != "write" || writeCall.Input != "/repo/out.txt" {
		t.Fatalf("write call wrong: %+v", writeCall)
	}
	writeResult := actionByCallAndType(t, root, "call_write", "tool.result")
	if writeResult.ExitCode != nil {
		t.Fatalf("approved write must not invent exit: %+v", writeResult)
	}
	diffCall := actionByCallAndType(t, root, "call_diff", "")
	if diffCall.Kind != "edit" || diffCall.Input != "/repo/edit.go" {
		t.Fatalf("diff call wrong: %+v", diffCall)
	}
	diffResult := actionByCallAndType(t, root, "call_diff", "tool.result")
	if diffResult.ExitCode == nil || *diffResult.ExitCode != 1 {
		t.Fatalf("denied diff result must exit 1: %+v", diffResult)
	}
	patchCall := actionByCallAndType(t, root, "call_patch", "")
	if patchCall.Kind != "edit" || patchCall.Input != "/repo/patch.go" {
		t.Fatalf("patch call wrong: %+v", patchCall)
	}
	patchResult := actionByCallAndType(t, root, "call_patch", "tool.result")
	if patchResult.ExitCode == nil || *patchResult.ExitCode != 1 {
		t.Fatalf("errored patch result must exit 1: %+v", patchResult)
	}
	if call := actionByCallAndType(t, root, "call_search", ""); call.Kind != "search" || call.Input != "needle" {
		t.Fatalf("search call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_list", ""); call.Kind != "search" || call.Input != "/repo" {
		t.Fatalf("list call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_mcp", ""); call.Kind != "mcp" || call.Input != "github/create_issue" {
		t.Fatalf("mcp call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_native", ""); call.Kind != "mcp" || call.ToolName != "mcp_server_tool" || call.Input != "echo hi" {
		t.Fatalf("native mcp call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_ask", ""); !strings.Contains(call.Input, "which ") || strings.Contains(call.Input, askQuestionSecret) {
		t.Fatalf("ask call input wrong: %+v", call)
	}
	askResult := actionByCallAndType(t, root, "call_ask", "tool.result")
	if askResult.ExitCode != nil {
		t.Fatalf("ask result must not invent exit: %+v", askResult)
	}
	if call := actionByCallAndType(t, root, "call_new", ""); call.Kind != "agent" || call.Input != "code" ||
		strings.Contains(call.Input, newTaskPromptSecret) || strings.Contains(call.Input, todoSecret) {
		t.Fatalf("new task call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_switch", ""); call.Input != "architect" {
		t.Fatalf("switch call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_readcmd", ""); call.Kind != "read" || call.Input != "artifact-1" {
		t.Fatalf("read command output call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_slash", ""); call.Input != "deploy" {
		t.Fatalf("slash command call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_skill", ""); call.Input != "security-review" {
		t.Fatalf("skill call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_image", ""); call.Input != "/repo/image.png" || strings.Contains(call.Input, imagePromptSecret) {
		t.Fatalf("image call wrong: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_todo", ""); strings.Contains(call.Input, todoSecret) {
		t.Fatalf("todo call leaked raw content: %+v", call)
	}
	if call := actionByCallAndType(t, root, "call_done", ""); call.Input != "done" {
		t.Fatalf("completion call wrong: %+v", call)
	}
	exec2Result := actionByCallAndType(t, root, "call_exec2", "command.result")
	if exec2Result.ExitCode != nil || exec2Result.DurationMS == nil || *exec2Result.DurationMS != 1500 {
		t.Fatalf("running exec result wrong: %+v", exec2Result)
	}
	for _, a := range root.Actions {
		if a.ToolCallID == "orphan-call" {
			t.Fatalf("orphan tool_result must not emit action: %+v", a)
		}
		if strings.Contains(a.Input, "ui-should-not-emit") || strings.Contains(a.Input, "ui-only.go") {
			t.Fatalf("UI fallback action should be suppressed when API tool calls exist: %+v", a)
		}
	}
	if len(root.Turns) != 2 {
		t.Fatalf("root turns=%d want 2: %+v", len(root.Turns), root.Turns)
	}
	turn0 := root.Turns[0]
	if turn0.ModelProvider != "anthropic" || turn0.InputTokens != 200 || turn0.OutputTokens != 200 ||
		turn0.CacheReadTokens != 700 || turn0.CacheWriteTokens != 100 ||
		turn0.TurnID != "task-root:req:3" || turn0.TS != msToTS(base+1200) {
		t.Fatalf("turn0 wrong: %+v", turn0)
	}
	turn1 := root.Turns[1]
	if turn1.ModelProvider != "openai" || turn1.InputTokens != 60 || turn1.OutputTokens != 10 ||
		turn1.CacheReadTokens != 20 || turn1.CacheWriteTokens != 0 ||
		turn1.TurnID != "task-root:req:4" || turn1.TS != msToTS(base+1300) {
		t.Fatalf("turn1 wrong: %+v", turn1)
	}

	child := sessionByID(t, sessions, "task-child")
	if child.ParentSessionID != sources.SessionID("roo", "task-root") ||
		child.SubAgentID != "task-child" || len(child.PromptSecrets) != 0 {
		t.Fatalf("child lineage/prompt gating wrong: %+v", child)
	}
	if len(child.Actions) != 2 || child.Actions[0].Kind != "read" ||
		child.Actions[0].SubAgentID != "task-child" || child.Actions[1].EventType != "tool.result" {
		t.Fatalf("child actions wrong: %+v", child.Actions)
	}
	if len(child.Turns) != 1 || child.Turns[0].TurnID != "session_rollup" ||
		child.Turns[0].ToolCallCount == nil || *child.Turns[0].ToolCallCount != 1 ||
		child.Turns[0].InputTokens != 0 {
		t.Fatalf("child rollup wrong: %+v", child.Turns)
	}
	childOnlyRoot := sessionByID(t, sessions, "task-child-rootonly")
	if childOnlyRoot.ParentSessionID != sources.SessionID("roo", "task-root") ||
		childOnlyRoot.SubAgentID != "task-child-rootonly" || len(childOnlyRoot.PromptSecrets) != 0 {
		t.Fatalf("rootTaskId-only child lineage/prompt gating wrong: %+v", childOnlyRoot)
	}
	if len(childOnlyRoot.Turns) != 1 || childOnlyRoot.Turns[0].TurnID != "session_rollup" ||
		childOnlyRoot.Turns[0].ToolCallCount != nil {
		t.Fatalf("rootTaskId-only child rollup wrong: %+v", childOnlyRoot.Turns)
	}

	blob, _ := json.Marshal(sessions)
	raw := string(blob)
	for _, bad := range []string{
		promptSecret, envSecret, imageSecret, summarySecret, truncSecret, reasoningSecret,
		assistantSecret, writeSecret, diffSecret, patchSecret, mcpArgSecret,
		nativeContentSecret, askQuestionSecret, newTaskPromptSecret, todoSecret,
		imagePromptSecret, resultOutputSecret, orphanUserMessageSecret,
		approvalFeedbackSecret, deniedFeedbackSecret, answerSecret, execFeedbackSecret,
		uiFirstTextSecret, uiFeedbackSecret, followupQuestionSecret, historyTaskSecret,
		childHistorySecret, childPromptSecret, childUISecret, childRootOnlyHistorySecret,
		childRootOnlyUISecret,
	} {
		if strings.Contains(raw, bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{
		"please inspect", "File contents", "patch failed", "child content",
		"ui-only-content", "ui-should-not-emit", "summary ",
	} {
		if strings.Contains(raw, content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateV2(t, sessions)
}

func TestRooUIFallbackActionsAndRollup(t *testing.T) {
	setupHome(t)
	tasksDir := taskRoot(t, "cline-standalone.tasks")
	taskDir := makeTaskDir(t, tasksDir, "ui-fallback")
	base := int64(1_796_000_100_000)
	apiPromptSecret := secret('B')
	assistantSecret := secret('C')
	uiFirstSecret := secret('D')
	uiFeedbackSecret := secret('E')
	uiFileContentSecret := secret('F')
	uiDiffSecret := secret('G')
	uiSubagentSecret := secret('H')
	uiSearchContentSecret := secret('I')
	uiListContentSecret := secret('J')
	uiMcpArgSecret := secret('K')

	writeTaskFile(t, taskDir, "api_conversation_history.json", []any{
		map[string]any{
			"role": "user", "ts": base,
			"content": []any{map[string]any{"type": "text", "text": "<user_message>\napi prompt " + apiPromptSecret + "\n</user_message>"}},
		},
		map[string]any{
			"role": "assistant", "ts": base + 100,
			"content": []any{map[string]any{"type": "text", "text": "assistant only " + assistantSecret}},
		},
	})
	uiMessages := []any{
		map[string]any{"ts": base, "type": "say", "say": "text", "text": "ui first " + uiFirstSecret},
		map[string]any{"ts": base + 50, "type": "say", "say": "user_feedback", "text": "ui feedback " + uiFeedbackSecret},
		map[string]any{"ts": base + 100, "type": "ask", "ask": "tool", "text": `{"tool":"readFile","path":"/repo/a.go","content":"` + uiFileContentSecret + `"}`},
		map[string]any{"ts": base + 200, "type": "say", "say": "command", "text": "ls -la"},
		map[string]any{"ts": base + 300, "type": "ask", "ask": "command", "text": "rm -rf /tmp/ui"},
		map[string]any{"ts": base + 400, "type": "ask", "ask": "tool", "text": `{"tool":"appliedDiff","path":"/repo/e.go","diff":"` + uiDiffSecret + `"}`},
		map[string]any{"ts": base + 500, "type": "ask", "ask": "tool", "text": `{"tool":"newTask","mode":"code","content":"` + uiSubagentSecret + `"}`},
		map[string]any{"ts": base + 600, "type": "ask", "ask": "tool", "text": `{"tool":"searchFiles","regex":"uiNeedle","content":"` + uiSearchContentSecret + `"}`},
		map[string]any{"ts": base + 700, "type": "ask", "ask": "tool", "text": `{"tool":"listFilesRecursive","path":"/repo","content":"` + uiListContentSecret + `"}`},
		map[string]any{"ts": base + 800, "type": "ask", "ask": "use_mcp_server", "text": `{"type":"use_mcp_tool","serverName":"srv","toolName":"tool","arguments":"{\"body\":\"` + uiMcpArgSecret + `\"}"}`},
		map[string]any{"ts": base + 850, "type": "ask", "ask": "use_mcp_server", "text": `{"type":"access_mcp_resource","serverName":"srv","uri":"file:///repo/x"}`},
		map[string]any{"ts": base + 860, "type": "ask", "ask": "tool", "partial": true, "text": `{"tool":"readFile","path":"/repo/partial.go"}`},
		map[string]any{"ts": base + 900, "type": "say", "say": "api_req_started", "text": `{"apiProtocol":"anthropic"}`},
	}
	writeTaskFile(t, taskDir, "ui_messages.json", uiMessages)

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	s := sessions[0]
	if len(s.Actions) != 9 {
		t.Fatalf("UI fallback actions=%d want 9: %+v", len(s.Actions), s.Actions)
	}
	byTool := map[string][]contract.ActionEvent{}
	for _, a := range s.Actions {
		byTool[a.ToolName] = append(byTool[a.ToolName], a)
		if a.ExitCode != nil || a.DurationMS != nil || a.EventType != contract.DefaultEventType(a.Kind) ||
			a.SourceType != "artifact" || a.Confidence != "high" || a.SourceRef == nil {
			t.Fatalf("UI call metadata wrong: %+v", a)
		}
	}
	if len(byTool["read_file"]) != 1 || byTool["read_file"][0].Input != "/repo/a.go" || byTool["read_file"][0].Kind != "read" {
		t.Fatalf("readFile UI action wrong: %+v", byTool["read_file"])
	}
	cmds := byTool["execute_command"]
	if len(cmds) != 2 || cmds[0].Input != "ls -la" || cmds[0].Kind != "bash" ||
		cmds[1].Input != "rm -rf /tmp/ui" || cmds[1].ToolClass != "destructive" {
		t.Fatalf("command UI actions wrong: %+v", cmds)
	}
	if actions := byTool["apply_diff"]; len(actions) != 1 || actions[0].Input != "/repo/e.go" || actions[0].Kind != "edit" {
		t.Fatalf("diff UI action wrong: %+v", actions)
	}
	if actions := byTool["new_task"]; len(actions) != 1 || actions[0].Input != "code" || actions[0].Kind != "agent" {
		t.Fatalf("new task UI action wrong: %+v", actions)
	}
	if actions := byTool["search_files"]; len(actions) != 1 || actions[0].Input != "uiNeedle" || actions[0].Kind != "search" {
		t.Fatalf("search UI action wrong: %+v", actions)
	}
	if actions := byTool["list_files"]; len(actions) != 1 || actions[0].Input != "/repo" || actions[0].Kind != "search" {
		t.Fatalf("list UI action wrong: %+v", actions)
	}
	if actions := byTool["use_mcp_tool"]; len(actions) != 1 || actions[0].Input != "srv/tool" || actions[0].Kind != "mcp" {
		t.Fatalf("mcp UI action wrong: %+v", actions)
	}
	if actions := byTool["access_mcp_resource"]; len(actions) != 1 || actions[0].Input != "srv/file:///repo/x" || actions[0].Kind != "mcp" {
		t.Fatalf("mcp resource UI action wrong: %+v", actions)
	}
	if len(s.PromptSecrets) != 2 {
		t.Fatalf("prompt secrets=%+v want 2", s.PromptSecrets)
	}
	if len(s.Turns) != 1 || s.Turns[0].TurnID != "session_rollup" ||
		s.Turns[0].ModelProvider != "anthropic" ||
		s.Turns[0].InputTokens != 0 || s.Turns[0].OutputTokens != 0 ||
		s.Turns[0].ToolCallCount == nil || *s.Turns[0].ToolCallCount != 9 {
		t.Fatalf("rollup turn wrong: %+v", s.Turns)
	}
	blob, _ := json.Marshal(s)
	for _, bad := range []string{
		apiPromptSecret, assistantSecret, uiFirstSecret, uiFeedbackSecret,
		uiFileContentSecret, uiDiffSecret, uiSubagentSecret,
		uiSearchContentSecret, uiListContentSecret, uiMcpArgSecret,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("UI fallback leaked raw secret: %s", bad[:8])
		}
	}
	for _, content := range []string{"ui-subagent", "partial.go", "assistant only", "ui first"} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("UI fallback leaked content: %q", content)
		}
	}
	validateV2(t, sessions)
}

func TestRooTerminalExitHandling(t *testing.T) {
	setupHome(t)
	tasksDir := taskRoot(t, "roo-ext.tasks")
	taskDir := makeTaskDir(t, tasksDir, "exit-cases")
	base := int64(1_796_000_200_000)
	cases := []struct {
		id      string
		name    string
		args    map[string]any
		content string
		isError bool
		code    *int
		hasTS   bool
	}{
		{id: "c0", name: "execute_command", args: map[string]any{"command": "true"}, content: "Command executed in terminal within working directory '/repo'. Exit code: 0\nOutput:\nok", code: intPtr(0), hasTS: true},
		{id: "c1", name: "execute_command", args: map[string]any{"command": "false"}, content: "Command execution was not successful, inspect the cause and adjust as needed.\nExit code: 2", code: intPtr(2), hasTS: true},
		{id: "c2", name: "execute_command", args: map[string]any{"command": "echo ok"}, content: "Command executed in terminal within working directory '/repo'.\nOutput:\nok", code: intPtr(0), hasTS: true},
		{id: "c3", name: "execute_command", args: map[string]any{"command": "bad"}, content: "boom", isError: true, code: intPtr(1), hasTS: true},
		{id: "c4", name: "execute_command", args: map[string]any{"command": "running"}, content: "Command is still running in terminal from '/repo'.\nYou will be updated on the terminal status and new output in the future.", hasTS: true},
		{id: "c5", name: "execute_command", args: map[string]any{"command": "timeout"}, content: "The command was terminated after exceeding a user-configured 30s timeout. Do not try to re-run the command.", hasTS: true},
		{id: "c6", name: "execute_command", args: map[string]any{"command": "signal"}, content: "Command executed in terminal. Process terminated by signal SIGTERM", hasTS: true},
		{id: "c7", name: "execute_command", args: map[string]any{"command": "undefined"}, content: "Command executed in terminal. Exit code: <undefined, notify user>\nOutput", hasTS: true},
		{id: "c8", name: "execute_command", args: map[string]any{"command": "toolerr"}, content: `{"status":"error","message":"The tool execution failed","error":"boom"}`, code: intPtr(1), hasTS: true},
		{id: "c9", name: "execute_command", args: map[string]any{"command": "denied"}, content: `{"status":"denied","message":"The user denied this operation."}`, code: intPtr(1), hasTS: true},
		{id: "c10", name: "execute_command", args: map[string]any{"command": "persisted"}, content: "Output persisted. Exit code: <undefined, notify user>", hasTS: true},
		{id: "c11", name: "execute_command", args: map[string]any{"command": "failed"}, content: "Command execution was not successful, inspect the cause and adjust as needed.\nExit code: 3", code: intPtr(3), hasTS: true},
		{id: "c12", name: "read_file", args: map[string]any{"path": "/repo/x"}, content: "read failed", isError: true, code: intPtr(1), hasTS: true},
		{id: "c13", name: "read_file", args: map[string]any{"path": "/repo/y"}, content: "ok", hasTS: true},
		{id: "c14", name: "execute_command", args: map[string]any{"command": "nots"}, content: "Exit code: 0", code: intPtr(0), hasTS: false},
	}
	calls := make([]any, 0, len(cases))
	resultsWithTS := make([]any, 0, len(cases))
	resultsNoTS := make([]any, 0)
	for _, tc := range cases {
		calls = append(calls, toolUse(tc.id, tc.name, tc.args))
		block := toolResult(tc.id, tc.isError, tc.content)
		if tc.hasTS {
			resultsWithTS = append(resultsWithTS, block)
		} else {
			resultsNoTS = append(resultsNoTS, block)
		}
	}
	writeTaskFile(t, taskDir, "api_conversation_history.json", []any{
		map[string]any{
			"role": "user", "ts": base,
			"content": []any{map[string]any{"type": "text", "text": "run tests"}},
		},
		map[string]any{"role": "assistant", "ts": base + 1000, "content": calls},
		map[string]any{"role": "user", "ts": base + 1500, "content": resultsWithTS},
		map[string]any{"role": "user", "content": resultsNoTS},
	})
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	for _, tc := range cases {
		result := resultActionByCall(t, s, tc.id)
		if tc.code == nil {
			if result.ExitCode != nil {
				t.Fatalf("%s: expected no exit code, got %d", tc.id, *result.ExitCode)
			}
		} else if result.ExitCode == nil || *result.ExitCode != *tc.code {
			t.Fatalf("%s: exit code=%v want %d", tc.id, result.ExitCode, *tc.code)
		}
		if tc.hasTS {
			if result.DurationMS == nil || *result.DurationMS != 500 {
				t.Fatalf("%s: duration=%v want 500", tc.id, result.DurationMS)
			}
		} else if result.DurationMS != nil {
			t.Fatalf("%s: result without timestamp must not invent duration: %+v", tc.id, result)
		}
	}
	validateV2(t, sessions)
}

func intPtr(v int) *int { return &v }

func TestRooLegacyCompressedVariants(t *testing.T) {
	setupHome(t)
	tasksDir := taskRoot(t, "roo-ext.tasks")
	taskDir := makeTaskDir(t, tasksDir, "legacy-zstd")
	base := int64(1_796_000_300_000)
	promptSecret := secret('L')
	approvalSecret := secret('M')
	historySecret := secret('N')
	uiFirstSecret := secret('O')
	oldStringSecret := secret('P')

	writeZstdTaskFile(t, taskDir, "claude_messages.json.zstd", []any{
		map[string]any{
			"role": "user", "ts": base,
			"content": []any{map[string]any{"type": "text", "text": "<user_message>\nlegacy prompt " + promptSecret + "\n</user_message>"}},
		},
		map[string]any{
			"role": "assistant", "ts": base + 10,
			"content": []any{toolUse("legacy-call", "edit_file", map[string]any{
				"file_path": "/repo/legacy.go", "old_string": oldStringSecret, "new_string": "new",
			})},
		},
		map[string]any{
			"role": "user", "ts": base + 20,
			"content": []any{toolResult("legacy-call", false, `{"status":"approved","feedback":"`+approvalSecret+`"}`+"\n\nedited")},
		},
	})
	writeZstdTaskFile(t, taskDir, "ui_messages.json.zst", []any{
		map[string]any{"ts": base, "type": "say", "say": "text", "text": "ui first " + uiFirstSecret},
		map[string]any{"ts": base + 30, "type": "say", "say": "api_req_started", "text": `{"apiProtocol":"openai","tokensIn":100,"tokensOut":20,"cacheWrites":10,"cacheReads":30}`},
	})
	writeZstdTaskFile(t, taskDir, "history_item.json.zstd", map[string]any{
		"id": "legacy-zstd", "task": "history task " + historySecret, "ts": base + 30,
	})

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	s := sessions[0]
	if s.Attribution.ToolSlug != "roo" || len(s.PromptSecrets) != 3 {
		t.Fatalf("legacy prompt secrets wrong: %+v", s.PromptSecrets)
	}
	if len(s.Actions) != 2 || s.Actions[0].Kind != "edit" || s.Actions[0].Input != "/repo/legacy.go" ||
		s.Actions[1].EventType != "tool.result" {
		t.Fatalf("legacy actions wrong: %+v", s.Actions)
	}
	if len(s.Turns) != 1 || s.Turns[0].ModelProvider != "openai" ||
		s.Turns[0].InputTokens != 60 || s.Turns[0].OutputTokens != 20 ||
		s.Turns[0].CacheReadTokens != 30 || s.Turns[0].CacheWriteTokens != 10 {
		t.Fatalf("legacy usage turn wrong: %+v", s.Turns)
	}
	blob, _ := json.Marshal(s)
	for _, bad := range []string{promptSecret, approvalSecret, historySecret, uiFirstSecret, oldStringSecret} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("legacy raw secret leaked: %s", bad[:8])
		}
	}
	validateV2(t, sessions)
	if filtered, err := (Adapter{}).Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: base + 1_000_000,
	}); err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}
}

func TestRooDiagnosticsSymlinksAndLimits(t *testing.T) {
	setupHome(t)
	tasksDir := taskRoot(t, "roo-ext.tasks")
	base := int64(1_796_000_400_000)
	uiSecret := secret('Q')

	badJSON := makeTaskDir(t, tasksDir, "bad-json")
	writeTaskFile(t, badJSON, "ui_messages.json", "{not-an-array")

	badHistory := makeTaskDir(t, tasksDir, "bad-history")
	writeTaskFile(t, badHistory, "history_item.json", "{\"parentTaskId\":")
	writeTaskFile(t, badHistory, "ui_messages.json", []any{
		map[string]any{"ts": base, "type": "say", "say": "text", "text": "history fallback " + uiSecret},
	})

	corruptZst := makeTaskDir(t, tasksDir, "corrupt-zst")
	writeTaskFile(t, corruptZst, "ui_messages.json.zst", []byte("not zstd"))

	badAPI := makeTaskDir(t, tasksDir, "bad-api-entries")
	writeTaskFile(t, badAPI, "api_conversation_history.json", []any{
		"not-an-object",
		map[string]any{
			"role": "assistant", "ts": base + 10,
			"content": []any{
				map[string]any{"type": "tool_use", "input": map[string]any{"command": "x"}},
				map[string]any{"type": "tool_use", "name": "read_file", "id": "bad-input", "input": "not-json"},
			},
		},
		map[string]any{
			"role": "user", "ts": base + 20,
			"content": []any{
				map[string]any{"type": "text", "text": 123},
				map[string]any{"type": "tool_result", "content": "orphan"},
			},
		},
	})
	writeTaskFile(t, badAPI, "ui_messages.json", []any{
		map[string]any{"ts": base, "type": "say", "say": "text", "text": "api fallback " + uiSecret},
	})

	badUI := makeTaskDir(t, tasksDir, "bad-ui-entries")
	writeTaskFile(t, badUI, "ui_messages.json", []any{
		"not-an-object",
		map[string]any{"ts": "bad", "type": "say", "say": "text", "text": 123},
		map[string]any{"type": "ask", "ask": "tool", "text": "{not-json"},
		map[string]any{"type": "say", "say": "api_req_started", "text": "{not-json"},
		map[string]any{"type": "ask", "ask": "use_mcp_server", "text": "{not-json"},
	})

	symlinkTask := makeTaskDir(t, tasksDir, "symlink-api")
	if err := os.WriteFile(filepath.Join(symlinkTask, "ui_messages.json"), []byte(
		`[{"ts":`+msNumber(base)+`,"type":"say","say":"text","text":"symlink fallback"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	targetAPI := filepath.Join(t.TempDir(), "target-api.json")
	if err := os.WriteFile(targetAPI, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetAPI, filepath.Join(symlinkTask, "api_conversation_history.json")); err != nil {
		t.Logf("symlink unavailable: %v", err)
	}

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(sessions) != 4 {
		t.Fatalf("sessions=%d want 4: %+v", len(sessions), sessions)
	}
	if diagCount(diag, "malformed-task-json") != 1 ||
		diagCount(diag, "malformed-history-item") != 1 ||
		diagCount(diag, "zstd-decode-failed") != 1 ||
		diagCount(diag, "malformed-api-message") != 5 ||
		diagCount(diag, "malformed-ui-message") < 5 ||
		diagCount(diag, "malformed-task-usage") != 1 {
		t.Fatalf("diagnostics wrong: %+v", diag.List())
	}
	if diagCount(diag, "unsafe-task-artifact") < 1 {
		t.Logf("symlink refusal diagnostic absent (symlink may be unsupported): %+v", diag.List())
	}
	diagBlob, _ := json.Marshal(diag.List())
	for _, bad := range []string{uiSecret, "bad-json", "symlink]", "bad-history", "api_conversation_history"} {
		if strings.Contains(string(diagBlob), bad) {
			t.Fatalf("diagnostics leaked content/path: %s", diagBlob)
		}
	}

	// A symlinked tasks root is refused without scanning its target.
	linkedHome := t.TempDir()
	t.Setenv("HOME", linkedHome)
	t.Setenv("USERPROFILE", linkedHome)
	linkedRoot := taskRoot(t, "roo-ext.tasks")
	if err := os.MkdirAll(filepath.Dir(linkedRoot), 0o755); err != nil {
		t.Fatal(err)
	}
	realTasks := filepath.Join(t.TempDir(), "real-tasks")
	if err := os.MkdirAll(filepath.Join(realTasks, "hidden"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realTasks, "hidden", "ui_messages.json"), []byte(
		`[{"ts":`+msNumber(base)+`,"type":"say","say":"text","text":"hidden"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTasks, linkedRoot); err != nil {
		t.Logf("symlinked tasks root unavailable: %v", err)
	} else {
		if (Adapter{}).Discover() {
			t.Fatal("symlinked tasks root must not report discovered")
		}
		diag = sources.NewDiagnostics()
		sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-task-artifact") < 1 {
			t.Fatalf("symlinked root: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	}

	// Session cap: at most 500 sessions and a content-free limit diagnostic.
	limitHome := t.TempDir()
	t.Setenv("HOME", limitHome)
	t.Setenv("USERPROFILE", limitHome)
	limitTasks := taskRoot(t, "roo-ext.tasks")
	if err := os.MkdirAll(limitTasks, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxSessions+1; i++ {
		dir := filepath.Join(limitTasks, "task-"+strconvItoa(i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		msg := `[{"ts":` + msNumber(base+int64(i)) + `,"type":"say","say":"text","text":"task"}]`
		if err := os.WriteFile(filepath.Join(dir, "ui_messages.json"), []byte(msg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	diag = sources.NewDiagnostics()
	sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != maxSessions || diagCount(diag, "parse-limit-reached") == 0 {
		t.Fatalf("session limit: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
}

func msNumber(ms int64) string {
	b, _ := json.Marshal(ms)
	return string(b)
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
