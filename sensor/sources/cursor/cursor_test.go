package cursor

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "cursor:default", ToolSlug: "cursor",
	}
}

func TestScanComposerMetadata(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Match the host OS layout (macOS: Application Support; Linux: .config).
	dir := filepath.Join(home, ".config", "Cursor", "User", "globalStorage")
	if runtime.GOOS == "darwin" {
		dir = filepath.Join(home, "Library", "Application Support", "Cursor", "User", "globalStorage")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "state.vscdb")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB)`); err != nil {
		t.Fatal(err)
	}
	composer := `{"composerId":"c-1","createdAt":1796000000000,"lastUpdatedAt":1796000600000,"modelConfig":{"modelName":"claude-sonnet-4-5"},"fullConversationHeadersOnly":[{"type":1,"createdAt":"2026-12-01T10:00:00Z","bubbleId":"b1"},{"type":2,"createdAt":"2026-12-01T10:00:05Z","bubbleId":"b2"}]}`
	if _, err := db.Exec(`INSERT INTO cursorDiskKV VALUES (?, ?)`, "composerData:c-1", composer); err != nil {
		t.Fatal(err)
	}
	// A pathological giant value must be skipped by the length filter.
	if _, err := db.Exec(`INSERT INTO cursorDiskKV VALUES (?, ?)`, "composerData:giant", make([]byte, 13*1024*1024)); err != nil {
		t.Fatal(err)
	}
	db.Close()

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected 1 composer (giant skipped), got %d", len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "c-1" || len(s.Turns) != 1 || s.Turns[0].TurnID != "b2" {
		t.Fatalf("composer parse wrong: %+v", s)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}
