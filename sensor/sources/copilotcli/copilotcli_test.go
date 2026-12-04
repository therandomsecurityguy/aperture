package copilotcli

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
		AgentID: "copilot-cli:default", ToolSlug: "copilot-cli",
	}
}

func TestShutdownRollupAndToolRequests(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".copilot", "session-state", "sess-uuid-1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := strings.Join([]string{
		`{"type":"session.start","timestamp":"2026-12-01T10:00:00Z","data":{"context":{"cwd":"/tmp","repository":"github.com/org/repo","branch":"main"}}}`,
		`{"type":"user.message","timestamp":"2026-12-01T10:00:01Z","data":{"content":"hi"}}`,
		`{"type":"assistant.message","timestamp":"2026-12-01T10:00:02Z","data":{"toolRequests":[{"name":"bash","arguments":{"command":"ls"}},{"name":"web_fetch","arguments":{"url":"https://x.example.com/a"}}]}}`,
		`{"type":"session.shutdown","timestamp":"2026-12-01T10:05:00Z","data":{"modelMetrics":{"claude-sonnet-4-5":{"usage":{"inputTokens":100,"outputTokens":50,"cacheReadTokens":900}}}}}`,
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.GitBranch != "main" || s.RepoRemote != "github.com/org/repo" {
		t.Fatalf("context not read: %+v", s)
	}
	if len(s.Turns) != 1 || s.Turns[0].ModelProvider != "anthropic" || s.Turns[0].CacheReadTokens != 900 {
		t.Fatalf("shutdown rollup wrong: %+v", s.Turns)
	}
	if len(s.Actions) != 2 {
		t.Fatalf("toolRequests not extracted: %d", len(s.Actions))
	}
	if s.Actions[1].TargetHost != "x.example.com" {
		t.Fatalf("fetch host: %+v", s.Actions[1])
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestRunningSessionWithoutShutdown(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".copilot", "session-state", "sess-uuid-2")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"type":"user.message","timestamp":"2026-12-01T10:00:01Z","data":{"content":"hi"}}`
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if len(sessions) != 1 || len(sessions[0].Turns) != 1 {
		t.Fatalf("running session must yield a metadata turn: %+v", sessions)
	}
}
