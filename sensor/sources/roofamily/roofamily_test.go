package roofamily

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "sensor", ToolSlug: "sensor",
	}
}

func TestClineStandaloneTasks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	taskDir := filepath.Join(home, ".cline", "data", "tasks", "1796000000000")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := "ghp_" + strings.Repeat("C", 36)
	msgs := `[
		{"ts":1796000000000,"type":"say","say":"text","text":"starting"},
		{"ts":1796000001000,"type":"ask","ask":"followup","text":"use this key ` + secret + `"},
		{"ts":1796000002000,"type":"ask","ask":"command","text":"rm -rf /tmp/build"},
		{"ts":1796000003000,"type":"say","say":"api_req_started","tokensIn":100,"tokensOut":50,"cacheReads":900}
	]`
	if err := os.WriteFile(filepath.Join(taskDir, "ui_messages.json"), []byte(msgs), 0o600); err != nil {
		t.Fatal(err)
	}

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.Attribution.ToolSlug != "cline-standalone" {
		t.Fatalf("slug: %s", s.Attribution.ToolSlug)
	}
	if len(s.Turns) != 1 || s.Turns[0].CacheReadTokens != 900 {
		t.Fatalf("token turn wrong: %+v", s.Turns)
	}
	if len(s.Actions) != 1 || s.Actions[0].ToolClass != "destructive" {
		t.Fatalf("command action wrong: %+v", s.Actions)
	}
	if len(s.PromptSecrets) == 0 {
		t.Fatal("prompt secret must be detected from the user ask")
	}
	for _, h := range s.PromptSecrets {
		if strings.Contains(h.Redacted, secret) {
			t.Fatal("raw secret in evidence")
		}
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: s.Attribution,
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}
