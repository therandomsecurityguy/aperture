package aider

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
		AgentID: "aider:default", ToolSlug: "aider",
	}
}

func TestHourlyBucketsPerModel(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.MkdirAll(filepath.Join(home, ".aider"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := strings.Join([]string{
		`{"event":"message_send","time":1796000000,"properties":{"main_model":"anthropic/claude-sonnet-4-5","prompt_tokens":100,"completion_tokens":50}}`,
		`{"event":"message_send","time":1796000100,"properties":{"main_model":"anthropic/claude-sonnet-4-5","prompt_tokens":200,"completion_tokens":60}}`,
		`{"event":"message_send","time":1796000200,"properties":{"main_model":"gemini/gemini-3-pro","prompt_tokens":300,"completion_tokens":70}}`,
		`{"event":"other_event","time":1796000300,"properties":{}}`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(home, ".aider", "analytics.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected 2 buckets (2 models, same hour), got %d", len(sessions))
	}
	var claude *contract.Session
	for i := range sessions {
		if strings.Contains(sessions[i].ExternalSessionID, "claude") {
			claude = &sessions[i]
		}
	}
	if claude == nil || len(claude.Turns) != 2 {
		t.Fatalf("claude bucket wrong: %+v", sessions)
	}
	if claude.Turns[0].ModelProvider != "anthropic" || claude.Turns[0].InputTokens != 100 {
		t.Fatalf("model split/tokens wrong: %+v", claude.Turns[0])
	}
	for _, s := range sessions {
		if err := contract.Validate(&contract.IngestBatch{
			BatchID: "b", SchemaVersion: 1, Attribution: attr(),
			PushedAt: s.StartedAt, Sessions: []contract.Session{s},
		}); err != nil {
			t.Fatal("schema:", err)
		}
	}
}

func TestSinceFiltersOldEvents(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	os.MkdirAll(filepath.Join(home, ".aider"), 0o755)
	body := `{"event":"message_send","time":1796000000,"properties":{"main_model":"gpt-5","prompt_tokens":1,"completion_tokens":1}}`
	os.WriteFile(filepath.Join(home, ".aider", "analytics.jsonl"), []byte(body), 0o600)
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr(), SinceMillis: 1796000001 * 1000})
	if len(sessions) != 0 {
		t.Fatal("events before the watermark must be skipped")
	}
}
