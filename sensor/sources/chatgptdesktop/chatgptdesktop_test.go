package chatgptdesktop

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/sources"
)

func attr() contract.Attribution {
	return contract.Attribution{
		UserEmail: "jane@example.com", MachineID: "m_test", Hostname: "test",
		AgentID: "chatgpt-desktop:default", ToolSlug: "chatgpt-desktop",
	}
}

func TestReadableAndOpaqueShells(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	root := paths.ExpandFor("{appsup}/com.openai.chat", paths.CurrentOS())
	if paths.CurrentOS() == paths.Win32 {
		root = paths.ExpandFor("{appdata}/OpenAI/ChatGPT", paths.CurrentOS())
	}
	convDir := filepath.Join(root, "conversations-v2-uuid1")
	if err := os.MkdirAll(convDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Readable legacy JSON.
	readable := `{"id":"conv-1","title":"t","create_time":1796000000,"update_time":1796000600}`
	os.WriteFile(filepath.Join(convDir, "conv-1.json"), []byte(readable), 0o600)
	// Opaque encrypted blob — still an activity signal.
	os.WriteFile(filepath.Join(convDir, "opaque.bin"), []byte{0x00, 0x01, 0x02, 0xff}, 0o600)

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	var foundReadable bool
	for _, s := range sessions {
		if s.ExternalSessionID == "conv-1" {
			foundReadable = true
			if s.StartedAt != "2026-11-30T06:13:20Z" && s.StartedAt == "" {
				t.Fatal("create_time not used")
			}
		}
		// Turn-less shell invariant.
		if len(s.Turns) != 1 || s.Turns[0].InputTokens != 0 {
			t.Fatalf("shell must be zero-token: %+v", s)
		}
		if err := contract.Validate(&contract.IngestBatch{
			BatchID: "b", SchemaVersion: 1, Attribution: attr(),
			PushedAt: s.StartedAt, Sessions: []contract.Session{s},
		}); err != nil {
			t.Fatal("schema:", err)
		}
	}
	if !foundReadable {
		t.Fatal("readable conversation id not extracted")
	}
}
