package vscode

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "vscode:default", ToolSlug: "vscode",
	}
}

func wsRoot(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root := paths.ExpandFor("{appsup}/Code/User/workspaceStorage", paths.CurrentOS())
	if paths.CurrentOS() == paths.Win32 {
		root = paths.ExpandFor("{localappdata}/Code/User/workspaceStorage", paths.CurrentOS())
	}
	dir := filepath.Join(root, "wshash1", "chatSessions")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLegacyJSONSnapshot(t *testing.T) {
	dir := wsRoot(t)
	secret := "ghp_" + strings.Repeat("V", 36)
	doc := `{"sessionId":"chat-1","creationDate":1796000000000,"requests":[
		{"message":{"text":"help with ` + secret + `"},"timestamp":1796000000000,"modelId":"copilot/gpt-5"},
		{"message":{"text":"thanks"},"timestamp":1796000600000,"modelId":"copilot/gpt-5"}
	]}`
	os.WriteFile(filepath.Join(dir, "chat-1.json"), []byte(doc), 0o600)

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if len(s.Turns) != 2 || s.Turns[0].ModelSlug != "copilot/gpt-5" {
		t.Fatalf("turns wrong: %+v", s.Turns)
	}
	if len(s.PromptSecrets) == 0 {
		t.Fatal("prompt secret must be detected")
	}
	for _, h := range s.PromptSecrets {
		if strings.Contains(h.Redacted, secret) {
			t.Fatal("raw secret in evidence")
		}
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestCRDTLogReplayAndPrecedence(t *testing.T) {
	dir := wsRoot(t)
	// Legacy snapshot (should LOSE to the .jsonl).
	os.WriteFile(filepath.Join(dir, "chat-2.json"), []byte(`{"sessionId":"chat-2","requests":[{"message":"old"}]}`), 0o600)
	// CRDT op log: root, then push a request.
	ops := strings.Join([]string{
		`{"kind":0,"v":{"sessionId":"chat-2","creationDate":1796000000000,"requests":[]}}`,
		`{"kind":2,"k":["requests"],"v":[{"message":{"text":"new question"},"timestamp":1796000001000,"modelId":"copilot/claude"}]}`,
		`{"kind":1,"k":["lastMessageDate"],"v":1796000002000}`,
	}, "\n")
	os.WriteFile(filepath.Join(dir, "chat-2.jsonl"), []byte(ops), 0o600)

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil {
		t.Fatal(err)
	}
	var found *contract.Session
	for i := range sessions {
		if sessions[i].ExternalSessionID == "chat-2" {
			found = &sessions[i]
		}
	}
	if found == nil {
		t.Fatal("chat-2 missing")
	}
	if len(found.Turns) != 1 || found.Turns[0].ModelSlug != "copilot/claude" {
		t.Fatalf("jsonl must win and replay correctly: %+v", found.Turns)
	}
}

func TestCRDTDeleteOp(t *testing.T) {
	dir := wsRoot(t)
	ops := strings.Join([]string{
		`{"kind":0,"v":{"sessionId":"chat-3","requests":[{"message":"a"},{"message":"b"}]}}`,
		`{"kind":3,"k":["requests",0]}`,
	}, "\n")
	os.WriteFile(filepath.Join(dir, "chat-3.jsonl"), []byte(ops), 0o600)
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(sessions))
	}
	// Deleted request becomes nil → zero-text turn still counted (2 requests).
	if len(sessions[0].Turns) != 2 {
		t.Fatalf("delete op should nil the slot, not shift: %d turns", len(sessions[0].Turns))
	}
}
