package claudedesktop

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
		AgentID: "claude-desktop:default", ToolSlug: "claude-desktop",
	}
}

func TestCodeTabAndCoworkShells(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	codeDir := paths.ExpandFor("{appsup}/Claude/claude-code-sessions", paths.CurrentOS())
	coworkDir := paths.ExpandFor("{appsup}/Claude/local-agent-mode-sessions", paths.CurrentOS())
	for _, d := range []string{codeDir, coworkDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	code := `{"sessionId":"s-code","cliSessionId":"cli-1","createdAt":1796000000000,"lastActivityAt":1796000600000,"model":"claude-sonnet-4-5","title":"work"}`
	cowork := `{"sessionId":"s-vm","vmProcessName":"claude-vm","cwd":"/sessions/x","createdAt":1796000000000,"lastActivityAt":1796000600000}`
	os.WriteFile(filepath.Join(codeDir, "s-code.json"), []byte(code), 0o600)
	os.WriteFile(filepath.Join(coworkDir, "s-vm.json"), []byte(cowork), 0o600)

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 2 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	slugs := map[string]bool{}
	for _, s := range sessions {
		slugs[s.Attribution.ToolSlug] = true
		// Turn-less shells: exactly one zero-token metadata turn.
		if len(s.Turns) != 1 || s.Turns[0].InputTokens != 0 || len(s.Actions) != 0 {
			t.Fatalf("shell must be turn-less/zero-token: %+v", s)
		}
		if err := contract.Validate(&contract.IngestBatch{
			BatchID: "b", SchemaVersion: 1, Attribution: s.Attribution,
			PushedAt: s.StartedAt, Sessions: []contract.Session{s},
		}); err != nil {
			t.Fatal("schema:", err)
		}
	}
	if !slugs["claude-desktop"] || !slugs["claude-cowork"] {
		t.Fatalf("cowork must get its own slug: %v", slugs)
	}
}
