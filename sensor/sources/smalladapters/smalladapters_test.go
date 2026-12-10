package smalladapters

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
		AgentID: "x:default", ToolSlug: "x",
	}
}

func TestContinueSessions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".continue", "sessions")
	os.MkdirAll(dir, 0o755)
	secret := "sk-ant-api03-" + strings.Repeat("c", 40)
	doc := `{"sessionId":"cont-1","chatModelTitle":"claude","history":[
		{"message":{"role":"user","content":"key ` + secret + `"}},
		{"message":{"role":"assistant","content":"ok"}}
	],"usage":{"promptTokens":10,"completionTokens":20}}`
	os.WriteFile(filepath.Join(dir, "cont-1.json"), []byte(doc), 0o600)
	os.WriteFile(filepath.Join(dir, "sessions.json"), []byte(`[]`), 0o600) // index: skipped

	sessions, err := Continue{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.Turns[0].InputTokens != 10 || len(s.PromptSecrets) == 0 {
		t.Fatalf("continue parse wrong: %+v", s)
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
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

func TestLMStudioLocalTag(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".lmstudio", "conversations")
	os.MkdirAll(dir, 0o755)
	doc := `{"id":"lm-1","messages":[{"role":"user","content":"local question"}]}`
	os.WriteFile(filepath.Join(dir, "lm-1.json"), []byte(doc), 0o600)
	sessions, err := LMStudio{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("lmstudio: %v %d", err, len(sessions))
	}
	if len(sessions[0].Tags) == 0 || sessions[0].Tags[0] != "local-model" {
		t.Fatal("local-model tag required (device-only visibility)")
	}
}
