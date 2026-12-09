package cursorcli

import (
	"database/sql"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "cursor-cli:default", ToolSlug: "cursor-cli",
	}
}

func TestChatStoreMetaAndBlobs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".cursor", "chats", "wsmd5", "chat-uuid-1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(`CREATE TABLE meta (key TEXT, value TEXT)`)
	db.Exec(`CREATE TABLE blobs (data BLOB)`)
	meta := hex.EncodeToString([]byte(`{"createdAt":1796000000000,"lastUsedModel":"composer-1","mode":"agent"}`))
	db.Exec(`INSERT INTO meta VALUES ('0', ?)`, meta)
	secret := "ghp_" + strings.Repeat("X", 36)
	db.Exec(`INSERT INTO blobs VALUES (?)`, []byte(`{"role":"user","content":"use `+secret+`"}`))
	db.Exec(`INSERT INTO blobs VALUES (?)`, []byte(`{"role":"assistant","content":"ok"}`))
	db.Exec(`INSERT INTO blobs VALUES (?)`, []byte{0x0a, 0x05, 0xff, 0xfe}) // protobuf frame: skipped
	db.Close()

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "chat-uuid-1" || s.Turns[0].ModelSlug != "composer-1" {
		t.Fatalf("meta wrong: %+v", s)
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
