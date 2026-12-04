package goose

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
		AgentID: "goose:default", ToolSlug: "goose",
	}
}

func TestLegacyJSONLRollupAndToolCalls(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Use the registry's own expansion — goose's Windows layout differs
	// from the XDG-style unix path.
	dir := paths.ExpandFor("{appsup}/Block/goose/data/sessions", paths.CurrentOS())
	if paths.CurrentOS() != paths.Win32 {
		dir = filepath.Join(home, ".local", "share", "goose", "sessions")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := strings.Join([]string{
		`{"working_dir":"/tmp/proj","provider_name":"anthropic","model":"claude-sonnet-4-5","created":"2026-12-01T10:00:00Z"}`,
		`{"role":"user","created":"2026-12-01T10:00:01Z","content":[{"type":"text","text":"hi"}]}`,
		`{"role":"assistant","created":"2026-12-01T10:00:02Z","content":[{"type":"toolCall","toolCall":{"name":"developer__shell","arguments":{"command":"rm -rf /tmp/x"}}}],"usage":{"input_tokens":100,"output_tokens":50}}`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "20261201_1.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.Turns[0].InputTokens != 100 || s.Turns[0].ModelProvider != "anthropic" {
		t.Fatalf("rollup wrong: %+v", s.Turns)
	}
	if len(s.Actions) != 1 || s.Actions[0].ToolClass != "destructive" {
		t.Fatalf("toolCall extraction/classification: %+v", s.Actions)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}
