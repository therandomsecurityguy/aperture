package geminicli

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
		AgentID: "gemini-cli:default", ToolSlug: "gemini-cli",
	}
}

func writeChat(t *testing.T, name, body string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".gemini", "tmp", "projhash", "chats")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTokenBackfillAndCacheSplit(t *testing.T) {
	writeChat(t, "session-1.jsonl", strings.Join([]string{
		`{"type":"session_metadata","sessionId":"g-1","startTime":"2026-12-01T10:00:00Z"}`,
		`{"type":"user","id":"m1","timestamp":"2026-12-01T10:00:01Z","content":[{"text":"hi"}]}`,
		`{"type":"gemini","id":"m2","timestamp":"2026-12-01T10:00:02Z","model":"gemini-3-pro","content":[{"functionCall":{"name":"read_file","args":{"path":"/tmp/x"}}}],"tokens":{"input":100,"output":10}}`,
		// Backfill: cached content arrives after the fact.
		`{"type":"message_update","id":"m2","tokens":{"input":500,"cached":400,"output":20,"thoughts":5}}`,
	}, "\n"))
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if len(s.Turns) != 1 {
		t.Fatalf("turns: %d", len(s.Turns))
	}
	tu := s.Turns[0]
	// Backfill wins: input 500-400=100, cached 400, output 20+5 thoughts.
	if tu.InputTokens != 100 || tu.CacheReadTokens != 400 || tu.OutputTokens != 25 {
		t.Fatalf("backfill/cache semantics wrong: %+v", tu)
	}
	if len(s.Actions) != 1 || s.Actions[0].ToolName != "read_file" {
		t.Fatalf("functionCall not extracted: %+v", s.Actions)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestLegacyMonolithicJSON(t *testing.T) {
	writeChat(t, "session-2.json", `{
		"sessionId":"g-2","startTime":"2026-12-01T10:00:00Z",
		"messages":[
			{"type":"user","id":"m1","timestamp":"2026-12-01T10:00:01Z","content":"hi"},
			{"type":"gemini","id":"m2","timestamp":"2026-12-01T10:00:02Z","model":"gemini-3","content":[{"text":"hello"}],"tokens":{"input":5,"output":7}}
		]}`)
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if len(sessions) != 1 || sessions[0].Turns[0].OutputTokens != 7 {
		t.Fatalf("legacy json failed: %+v", sessions)
	}
}
