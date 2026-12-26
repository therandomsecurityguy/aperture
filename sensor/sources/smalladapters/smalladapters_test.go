package smalladapters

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
		AgentID: "x:default", ToolSlug: "x",
	}
}

func TestAmpThreads(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// Registry probes {localappdata}/{appdata} on win32, XDG elsewhere —
	// expand the bundle's first candidate for the current OS.
	b := paths.Find("amp.threads")
	if b == nil || len(b.Candidates[paths.CurrentOS()]) == 0 {
		t.Fatal("amp.threads bundle missing")
	}
	dir := paths.ExpandFor(b.Candidates[paths.CurrentOS()][0], paths.CurrentOS())
	os.MkdirAll(dir, 0o755)
	doc := `{"id":"T-abc","created":1796000000000,"messages":[
		{"role":"user","content":"hi"},
		{"role":"assistant","content":"hello","usage":{"inputTokens":5,"outputTokens":7}}
	]}`
	os.WriteFile(filepath.Join(dir, "T-abc.json"), []byte(doc), 0o600)
	sessions, err := Amp{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 || sessions[0].Turns[0].OutputTokens != 7 {
		t.Fatalf("amp parse: %v %+v", err, sessions)
	}
}
