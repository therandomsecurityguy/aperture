package lmstudio

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "lmstudio:default", ToolSlug: "lmstudio",
	}
}

func sec(ch byte) string {
	return "ghp_" + strings.Repeat(string(ch), 36)
}

func setupHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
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

func diagCount(diag *sources.Diagnostics, kind string) int {
	for _, d := range diag.List() {
		if d.Kind == kind {
			return d.Count
		}
	}
	return 0
}

func validateV2(t *testing.T, sessions []contract.Session) {
	t.Helper()
	for _, s := range sessions {
		if err := contract.Validate(&contract.IngestBatch{
			BatchID: "b", SchemaVersion: 2, Attribution: s.Attribution,
			PushedAt: s.StartedAt, Sessions: []contract.Session{s},
		}); err != nil {
			t.Fatalf("schema v2 (%s): %v", s.ExternalSessionID, err)
		}
	}
}

func actionByCall(t *testing.T, s contract.Session, callID string, result bool) contract.ActionEvent {
	t.Helper()
	for _, a := range s.Actions {
		if a.ToolCallID != callID {
			continue
		}
		isResult := a.EventType == "tool.result" || a.EventType == "command.result"
		if result == isResult {
			return a
		}
	}
	t.Fatalf("action %s result=%v missing", callID, result)
	return contract.ActionEvent{}
}

func TestLMStudioLegacyAndCachePaths(t *testing.T) {
	home := setupHome(t)
	writeJSON(t, filepath.Join(home, ".lmstudio", "conversations", "lm-1.json"), map[string]any{
		"id": "lm-1",
		"messages": []any{
			map[string]any{"role": "user", "content": "local question"},
		},
	})
	writeJSON(t, filepath.Join(home, ".cache", "lm-studio", "conversations", "old.conversation.json"), map[string]any{
		"createdAt": int64(1_796_000_000_000),
		"messages": []any{
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "old cache question"}}},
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
	byID := map[string]contract.Session{}
	for _, s := range sessions {
		byID[s.ExternalSessionID] = s
	}
	legacy := byID["lm-1"]
	if legacy.Attribution.ToolSlug != "lmstudio" || len(legacy.Tags) == 0 || legacy.Tags[0] != "local-model" {
		t.Fatalf("legacy local tag/slug wrong: %+v", legacy)
	}
	if len(legacy.Turns) != 1 || legacy.Turns[0].TurnID != "session_rollup" ||
		legacy.Turns[0].InputTokens != 0 || legacy.Turns[0].OutputTokens != 0 {
		t.Fatalf("legacy fallback rollup wrong: %+v", legacy.Turns)
	}
	old := byID["old"]
	if old.Attribution.ToolSlug != "lmstudio" || old.StartedAt != msToTS(1_796_000_000_000) {
		t.Fatalf("old cache conversation wrong: %+v", old)
	}
	validateV2(t, sessions)
	if !(Adapter{}).Discover() {
		t.Fatal("adapter should discover safe roots")
	}
}

func TestLMStudioCurrentFormatForensics(t *testing.T) {
	home := setupHome(t)
	root := filepath.Join(home, ".lmstudio", "conversations")
	base := int64(1_796_000_100_000)
	promptSecret := sec('A')
	titleSecret := sec('B')
	systemSecret := sec('C')
	variantSecret := sec('D')
	preprocessedSecret := sec('E')
	fileSecret := sec('F')
	thinkingSecret := sec('G')
	assistantSecret := sec('H')
	debugSecret := sec('I')
	secondAssistantSecret := sec('J')
	doc := map[string]any{
		"name":                    "title " + titleSecret,
		"createdAt":               base,
		"userLastMessagedAt":      base + 10000,
		"assistantLastMessagedAt": base + 20000,
		"systemPrompt":            "system " + systemSecret,
		"tokenCount":              4242,
		"lastUsedModel": map[string]any{
			"identifier": "openai/gpt-oss-20b", "indexedModelIdentifier": "openai/gpt-oss-20b",
		},
		"messages": []any{
			map[string]any{
				"currentlySelected": 1,
				"versions": []any{
					map[string]any{
						"type": "singleStep", "role": "user",
						"content": []any{map[string]any{"type": "text", "text": "unselected " + variantSecret}},
					},
					map[string]any{
						"type": "singleStep", "role": "user",
						"content": []any{
							map[string]any{"type": "text", "text": "please inspect " + promptSecret},
							map[string]any{"type": "file", "fileIdentifier": "dir/" + fileSecret + ".png", "fileType": "image", "sizeBytes": 10},
						},
						"preprocessed": map[string]any{
							"role": "user",
							"content": []any{
								map[string]any{"type": "text", "text": "preprocessed " + preprocessedSecret},
							},
						},
					},
				},
			},
			map[string]any{
				"currentlySelected": 0,
				"versions": []any{
					map[string]any{
						"type": "multiStep", "role": "assistant",
						"senderInfo": map[string]any{"senderName": "openai/gpt-oss-20b"},
						"steps": []any{
							map[string]any{
								"type":  "contentBlock",
								"style": map[string]any{"type": "thinking"},
								"content": []any{
									map[string]any{"type": "text", "text": "thinking " + thinkingSecret},
								},
							},
							map[string]any{
								"type": "contentBlock",
								"content": []any{
									map[string]any{"type": "text", "text": "assistant " + assistantSecret},
								},
								"genInfo": map[string]any{
									"identifier": "openai/gpt-oss-20b", "indexedModelIdentifier": "openai/gpt-oss-20b",
									"stats": map[string]any{
										"promptTokensCount": 82, "predictedTokensCount": 950,
										"totalTokensCount": 1032, "stopReason": "eosFound",
									},
								},
							},
							map[string]any{"type": "debugInfoBlock", "debugInfo": "debug " + debugSecret},
						},
					},
				},
			},
			map[string]any{
				"currentlySelected": 0,
				"versions": []any{
					map[string]any{"type": "singleStep", "role": "user", "content": "second prompt"},
				},
			},
			map[string]any{
				"currentlySelected": 0,
				"versions": []any{
					map[string]any{
						"type": "multiStep", "role": "assistant",
						"steps": []any{
							map[string]any{
								"type": "contentBlock",
								"content": []any{
									map[string]any{"type": "text", "text": "second answer " + secondAssistantSecret},
								},
								"genInfo": map[string]any{
									"identifier": "qwen/qwen3-32b",
									"stats": map[string]any{
										"promptTokensCount": 100, "predictedTokensCount": 20, "totalTokensCount": 120,
									},
								},
							},
						},
					},
				},
			},
		},
	}
	writeJSON(t, filepath.Join(root, "work", "1754463534996.conversation.json"), doc)

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	s := sessions[0]
	if s.ExternalSessionID != "1754463534996" || s.Attribution.ToolSlug != "lmstudio" ||
		s.StartedAt != msToTS(base) || s.EndedAt != msToTS(base+20000) {
		t.Fatalf("session metadata wrong: %+v", s)
	}
	if len(s.PromptSecrets) != 1 {
		t.Fatalf("prompt secrets=%+v want 1", s.PromptSecrets)
	}
	if len(s.Actions) != 0 {
		t.Fatalf("expected no actions: %+v", s.Actions)
	}
	if len(s.Turns) != 2 {
		t.Fatalf("turns=%d want 2: %+v", len(s.Turns), s.Turns)
	}
	turn0 := s.Turns[0]
	if turn0.TurnID != "1754463534996:assistant:1" || turn0.TS != msToTS(base+20000) ||
		turn0.ModelProvider != "lmstudio" || turn0.ModelSlug != "openai/gpt-oss-20b" ||
		turn0.InputTokens != 82 || turn0.OutputTokens != 950 ||
		turn0.CacheReadTokens != 0 || turn0.CacheWriteTokens != 0 || turn0.ToolCallCount != nil {
		t.Fatalf("turn0 wrong: %+v", turn0)
	}
	turn1 := s.Turns[1]
	if turn1.TurnID != "1754463534996:assistant:3" || turn1.ModelSlug != "qwen/qwen3-32b" ||
		turn1.InputTokens != 100 || turn1.OutputTokens != 20 || turn1.ToolCallCount != nil {
		t.Fatalf("turn1 wrong: %+v", turn1)
	}
	blob, _ := json.Marshal(s)
	for _, bad := range []string{
		promptSecret, titleSecret, systemSecret, variantSecret, preprocessedSecret,
		fileSecret, thinkingSecret, assistantSecret, debugSecret, secondAssistantSecret,
	} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{"please inspect", "assistant ", "thinking ", "second prompt", "title "} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateV2(t, sessions)
}

func TestLMStudioToolBlocksAndLegacyUsage(t *testing.T) {
	home := setupHome(t)
	root := filepath.Join(home, ".lmstudio", "conversations")
	base := int64(1_796_000_200_000)
	promptSecret := sec('K')
	toolContentSecret := sec('L')
	toolOutputSecret := sec('M')
	outputSecret := sec('N')
	writeSecret := sec('O')
	assistantSecret := sec('P')

	doc := map[string]any{
		"createdAt": base,
		"lastUsedModel": map[string]any{
			"identifier": "local/model",
		},
		"messages": []any{
			map[string]any{
				"currentlySelected": 0,
				"versions": []any{
					map[string]any{
						"type": "singleStep", "role": "user",
						"content": []any{map[string]any{"type": "text", "text": "run tools " + promptSecret}},
					},
				},
			},
			map[string]any{
				"currentlySelected": 0,
				"versions": []any{
					map[string]any{
						"type": "multiStep", "role": "assistant",
						"steps": []any{
							map[string]any{
								"type": "contentBlock",
								"content": []any{
									map[string]any{"type": "text", "text": "assistant " + assistantSecret},
									map[string]any{"type": "toolCall", "callId": "call-1", "toolName": "read_file", "params": map[string]any{"path": "/repo/a.go", "content": toolContentSecret}},
									map[string]any{"type": "tool_call", "callId": "call-2", "toolName": "execute_command", "params": map[string]any{"command": "rm -rf /tmp/x", "cwd": "/repo"}},
									map[string]any{"type": "toolCall", "callId": "call-3", "toolName": "shell", "params": map[string]any{"command": "echo ok"}},
									map[string]any{"type": "toolCall", "callId": "call-4", "toolName": "write_file", "params": map[string]any{"path": "/repo/out.txt", "content": writeSecret}},
								},
								"genInfo": map[string]any{
									"identifier": "local/model",
									"stats": map[string]any{
										"promptTokensCount": 50, "predictedTokensCount": 10, "totalTokensCount": 60,
									},
								},
							},
						},
					},
				},
			},
			map[string]any{
				"currentlySelected": 0,
				"versions": []any{
					map[string]any{
						"type": "singleStep", "role": "user",
						"content": []any{
							map[string]any{"type": "toolResult", "callId": "call-1", "result": "file content " + toolOutputSecret},
							map[string]any{"type": "toolResult", "callId": "call-2", "statusState": map[string]any{"status": map[string]any{"type": "canceled", "timeMs": 120}}},
							map[string]any{"type": "toolResult", "callId": "call-3", "result": map[string]any{"stdout": outputSecret, "stderr": "err " + outputSecret, "code": 7, "durationMs": 500}},
							map[string]any{"type": "toolResult", "callId": "call-4", "result": "failed " + outputSecret, "status": "error"},
						},
					},
				},
			},
			map[string]any{
				"role":    "assistant",
				"model":   "legacy/model",
				"content": "legacy answer " + assistantSecret,
				"usage":   map[string]any{"inputTokens": 12, "outputTokens": 3},
			},
		},
	}
	writeJSON(t, filepath.Join(root, "tool-conv.conversation.json"), doc)

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
	}
	if len(diag.List()) != 0 {
		t.Fatalf("unexpected diagnostics: %+v", diag.List())
	}
	s := sessions[0]
	if s.ExternalSessionID != "tool-conv" || len(s.PromptSecrets) != 1 {
		t.Fatalf("session/prompt wrong: %+v", s)
	}
	if len(s.Actions) != 8 {
		t.Fatalf("actions=%d want 8: %+v", len(s.Actions), s.Actions)
	}
	if call := actionByCall(t, s, "call-1", false); call.Kind != "read" || call.Input != "/repo/a.go" || call.EventType != "file.read" {
		t.Fatalf("call-1 wrong: %+v", call)
	}
	if call := actionByCall(t, s, "call-2", false); call.Kind != "bash" || call.ToolClass != "destructive" ||
		call.Input != "rm -rf /tmp/x" || call.EventType != "command.exec" {
		t.Fatalf("call-2 wrong: %+v", call)
	}
	canceled := actionByCall(t, s, "call-2", true)
	if canceled.EventType != "command.result" || canceled.ExitCode != nil {
		t.Fatalf("canceled bash result wrong: %+v", canceled)
	}
	if call := actionByCall(t, s, "call-3", false); call.Kind != "bash" || call.Input != "echo ok" {
		t.Fatalf("call-3 wrong: %+v", call)
	}
	okResult := actionByCall(t, s, "call-3", true)
	if okResult.ExitCode == nil || *okResult.ExitCode != 7 || okResult.DurationMS == nil || *okResult.DurationMS != 500 {
		t.Fatalf("call-3 result wrong: %+v", okResult)
	}
	if call := actionByCall(t, s, "call-4", false); call.Kind != "write" || call.Input != "/repo/out.txt" {
		t.Fatalf("call-4 wrong: %+v", call)
	}
	if errResult := actionByCall(t, s, "call-4", true); errResult.ExitCode == nil || *errResult.ExitCode != 1 {
		t.Fatalf("call-4 result wrong: %+v", errResult)
	}
	if len(s.Turns) != 2 {
		t.Fatalf("turns=%d want 2: %+v", len(s.Turns), s.Turns)
	}
	turn0 := s.Turns[0]
	if turn0.TurnID != "tool-conv:assistant:1" || turn0.ModelSlug != "local/model" ||
		turn0.InputTokens != 50 || turn0.OutputTokens != 10 ||
		turn0.ToolCallCount == nil || *turn0.ToolCallCount != 4 {
		t.Fatalf("turn0 wrong: %+v", turn0)
	}
	turn1 := s.Turns[1]
	if turn1.TurnID != "tool-conv:assistant:3" || turn1.ModelSlug != "legacy/model" ||
		turn1.InputTokens != 12 || turn1.OutputTokens != 3 || turn1.ToolCallCount != nil {
		t.Fatalf("turn1 wrong: %+v", turn1)
	}
	blob, _ := json.Marshal(s)
	for _, bad := range []string{promptSecret, toolContentSecret, toolOutputSecret, outputSecret, writeSecret, assistantSecret} {
		if strings.Contains(string(blob), bad) {
			t.Fatalf("raw tool/prompt secret leaked: %s", bad[:8])
		}
	}
	for _, content := range []string{"run tools", "file content", "failed ", "legacy answer", "assistant "} {
		if strings.Contains(string(blob), content) {
			t.Fatalf("raw content leaked: %q", content)
		}
	}
	validateV2(t, sessions)
}

func TestLMStudioDiagnosticsSymlinksAndCompression(t *testing.T) {
	home := setupHome(t)
	root := filepath.Join(home, ".lmstudio", "conversations")
	secret := sec('Q')

	writeRaw(t, filepath.Join(root, "bad.json"), []byte("{bad"))
	writeRaw(t, filepath.Join(root, "array.json"), []byte("[]"))
	writeJSON(t, filepath.Join(root, "weird.json"), map[string]any{"messages": "no"})
	writeJSON(t, filepath.Join(root, "badmsg.json"), map[string]any{
		"messages": []any{
			"not-an-object",
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "ok " + secret}}},
		},
	})
	writeJSON(t, filepath.Join(root, "badusage.json"), map[string]any{
		"createdAt": int64(1_796_000_300_000),
		"messages": []any{
			map[string]any{"role": "user", "content": "usage prompt"},
			map[string]any{
				"role": "assistant",
				"versions": []any{
					map[string]any{
						"type": "multiStep", "role": "assistant",
						"steps": []any{
							map[string]any{
								"type":    "contentBlock",
								"content": []any{map[string]any{"type": "text", "text": "answer"}},
								"genInfo": map[string]any{
									"identifier": "m",
									"stats": map[string]any{
										"promptTokensCount": -5, "predictedTokensCount": 10,
									},
								},
							},
						},
					},
				},
			},
		},
	})
	writeZstd(t, filepath.Join(root, "zstd-1.conversation.json.zst"), map[string]any{
		"id": "zstd-1", "messages": []any{map[string]any{"role": "user", "content": "compressed 1"}},
	})
	writeZstd(t, filepath.Join(root, "zstd-2.conversation.json.zstd"), map[string]any{
		"id": "zstd-2", "messages": []any{map[string]any{"role": "user", "content": "compressed 2"}},
	})
	writeRaw(t, filepath.Join(root, "corrupt.json.zst"), []byte("not zstd"))

	realTarget := filepath.Join(t.TempDir(), "target.json")
	writeJSON(t, realTarget, map[string]any{"id": "linked", "messages": []any{map[string]any{"role": "user", "content": "linked"}}})
	linkOK := true
	if err := os.Symlink(realTarget, filepath.Join(root, "link.json")); err != nil {
		t.Logf("symlink unavailable: %v", err)
		linkOK = false
	}
	realDir := filepath.Join(t.TempDir(), "real-dir")
	writeJSON(t, filepath.Join(realDir, "nested.json"), map[string]any{"id": "nested", "messages": []any{map[string]any{"role": "user", "content": "nested"}}})
	if linkOK {
		_ = os.Symlink(realDir, filepath.Join(root, "linked-dir"))
	}

	diag := sources.NewDiagnostics()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	// Valid sessions: badmsg, badusage, zstd-1, zstd-2.
	if len(sessions) != 4 {
		t.Fatalf("sessions=%d want 4: %+v", len(sessions), sessions)
	}
	if diagCount(diag, "malformed-conversation-json") != 3 ||
		diagCount(diag, "malformed-lmstudio-message") != 1 ||
		diagCount(diag, "malformed-lmstudio-usage") != 1 ||
		diagCount(diag, "zstd-decode-failed") != 1 {
		t.Fatalf("diagnostics wrong: %+v", diag.List())
	}
	if linkOK && diagCount(diag, "unsafe-lmstudio-artifact") < 2 {
		t.Fatalf("expected symlink refusals: %+v", diag.List())
	}
	diagBlob, _ := json.Marshal(diag.List())
	for _, bad := range []string{secret, "bad.json", "link.json", "badmsg"} {
		if strings.Contains(string(diagBlob), bad) {
			t.Fatalf("diagnostics leaked content/path: %s", diagBlob)
		}
	}
	validateV2(t, sessions)
	if filtered, err := (Adapter{}).Scan(sources.ScanOpts{
		Attribution: attr(), SinceMillis: 4_000_000_000_000,
	}); err != nil || len(filtered) != 0 {
		t.Fatalf("since filter wrong: %v %d", err, len(filtered))
	}

	home2 := t.TempDir()
	t.Setenv("HOME", home2)
	t.Setenv("USERPROFILE", home2)
	linkedRoot := filepath.Join(home2, ".lmstudio", "conversations")
	if err := os.MkdirAll(filepath.Dir(linkedRoot), 0o755); err != nil {
		t.Fatal(err)
	}
	realRoot := filepath.Join(t.TempDir(), "real-root")
	writeJSON(t, filepath.Join(realRoot, "hidden.json"), map[string]any{"id": "hidden", "messages": []any{map[string]any{"role": "user", "content": "hidden"}}})
	if err := os.Symlink(realRoot, linkedRoot); err != nil {
		t.Logf("symlinked root unavailable: %v", err)
	} else {
		if (Adapter{}).Discover() {
			t.Fatal("symlinked root must not report discovered")
		}
		diag = sources.NewDiagnostics()
		sessions, err = Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), Diagnostics: diag})
		if err != nil || len(sessions) != 0 || diagCount(diag, "unsafe-lmstudio-artifact") < 1 {
			t.Fatalf("symlinked root: %v sessions=%d diags=%+v", err, len(sessions), diag.List())
		}
	}
}
