package zed

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "zed:default", ToolSlug: "zed",
	}
}

func setupDB(t *testing.T) *sql.DB {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Registry probes {localappdata} on win32, {appsup} on darwin,
	// XDG on linux — use the same expansion per OS.
	dbPath := paths.ExpandFor("{localappdata}/Zed/threads/threads.db", paths.CurrentOS())
	if paths.CurrentOS() == paths.Darwin {
		dbPath = paths.ExpandFor("{appsup}/Zed/threads/threads.db", paths.CurrentOS())
	}
	if paths.CurrentOS() == paths.Linux {
		dbPath = filepath.Join(home, ".local", "share", "zed", "threads", "threads.db")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE threads (
		id TEXT, summary TEXT, updated_at TEXT, created_at TEXT,
		data_type TEXT, data BLOB, folder_paths TEXT)`); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestZstdThreadWithRemainder(t *testing.T) {
	db := setupDB(t)
	doc := `{
		"model":{"provider":"anthropic","model":"claude-sonnet-4-5"},
		"request_token_usage":{"m1":{"input_tokens":100,"output_tokens":50,"cache_read_input_tokens":900}},
		"cumulative_token_usage":{"input_tokens":150,"output_tokens":80,"cache_read_input_tokens":900}
	}`
	enc, _ := zstd.NewWriter(nil)
	compressed := enc.EncodeAll([]byte(doc), nil)
	enc.Close()
	if _, err := db.Exec(`INSERT INTO threads VALUES ('t1','s','2026-12-01T10:05:00Z','2026-12-01T10:00:00Z','zstd',?,'[]')`, compressed); err != nil {
		t.Fatal(err)
	}
	db.Close()

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if len(s.Turns) != 2 {
		t.Fatalf("expected request turn + remainder, got %d", len(s.Turns))
	}
	var totalIn, totalOut int64
	for _, tu := range s.Turns {
		totalIn += tu.InputTokens
		totalOut += tu.OutputTokens
	}
	// Exact cumulative total, never double-counted.
	if totalIn != 150 || totalOut != 80 {
		t.Fatalf("remainder math wrong: in=%d out=%d", totalIn, totalOut)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestPlainJSONLegacyRow(t *testing.T) {
	db := setupDB(t)
	doc := `{"model":{"provider":"openai","model":"gpt-5"},"cumulative_token_usage":{"input_tokens":10,"output_tokens":20}}`
	if _, err := db.Exec(`INSERT INTO threads VALUES ('t2','s','2026-12-01T10:05:00Z','2026-12-01T10:00:00Z','json',?,'[]')`, []byte(doc)); err != nil {
		t.Fatal(err)
	}
	db.Close()
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if len(sessions) != 1 || sessions[0].Turns[0].OutputTokens != 20 {
		t.Fatalf("legacy json row failed: %+v", sessions)
	}
}

func TestCorruptBlobSkipped(t *testing.T) {
	db := setupDB(t)
	if _, err := db.Exec(`INSERT INTO threads VALUES ('t3','s','2026-12-01T10:05:00Z','2026-12-01T10:00:00Z','zstd',?,'[]')`, []byte("not zstd at all")); err != nil {
		t.Fatal(err)
	}
	db.Close()
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 0 {
		t.Fatalf("corrupt blob must be skipped: %v %d", err, len(sessions))
	}
}
