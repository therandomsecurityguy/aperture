package warp

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "warp:default", ToolSlug: "warp",
	}
}

func TestAgentConversations(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Use the registry's own expansion so the fixture lands where the
	// adapter probes on every OS (Warp win32 candidate is localappdata).
	dbPath := paths.ExpandFor("{localappdata}/warp/warp.sqlite", paths.CurrentOS())
	if paths.CurrentOS() == paths.Darwin {
		dbPath = paths.ExpandFor("{appsup}/dev.warp.Warp-Stable/warp.sqlite", paths.CurrentOS())
	}
	if paths.CurrentOS() == paths.Linux {
		dbPath = filepath.Join(home, ".config", "warp", "warp.sqlite")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE agent_conversations (
		id TEXT, conversation_id TEXT, active_task_id TEXT,
		conversation_data TEXT, last_modified_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	blob := `{"messages":[
		{"role":"user","ts":"2026-12-01T10:00:00Z","content":"hi"},
		{"role":"assistant","ts":"2026-12-01T10:00:05Z","model":"claude-sonnet-4-5","content":"hello"},
		{"role":"assistant","ts":"2026-12-01T10:01:00Z","model":"claude-sonnet-4-5","content":"done"}
	]}`
	if _, err := db.Exec(`INSERT INTO agent_conversations VALUES ('1','convo-1','task-1',?,'2026-12-01T10:01:00Z')`, blob); err != nil {
		t.Fatal(err)
	}
	db.Close()

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "convo-1" || len(s.Turns) != 2 {
		t.Fatalf("assistant turns wrong: %+v", s)
	}
	if s.Turns[0].ModelProvider != "warp" || s.StartedAt != "2026-12-01T10:00:00Z" {
		t.Fatalf("metadata wrong: %+v", s)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}
