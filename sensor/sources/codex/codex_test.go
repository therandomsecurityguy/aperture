package codex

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
		AgentID: "codex:default", ToolSlug: "codex",
	}
}

func writeRollout(t *testing.T, lines ...string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".codex", "sessions", "2026", "12", "01")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fp := filepath.Join(dir, "rollout-1.jsonl")
	if err := os.WriteFile(fp, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFunctionCallsAttachToNextTurnAndTailFolds(t *testing.T) {
	writeRollout(t,
		`{"timestamp":"2026-12-01T10:00:00Z","type":"session_meta","payload":{"id":"cx-1","cwd":"/tmp","git":{"branch":"main"}}}`,
		`{"timestamp":"2026-12-01T10:00:01Z","type":"turn_context","payload":{"model":"gpt-5.5"}}`,
		`{"timestamp":"2026-12-01T10:00:02Z","type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":[\"bash\",\"-lc\",\"ls\"]}"}}`,
		`{"timestamp":"2026-12-01T10:00:03Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":1000,"cached_input_tokens":800,"output_tokens":100}}}}`,
		// Tail call after the last token_count — must fold into final turn.
		`{"timestamp":"2026-12-01T10:00:04Z","type":"response_item","payload":{"type":"function_call","name":"shell","arguments":"{\"command\":[\"bash\",\"-lc\",\"rm -rf /tmp/x\"]}"}}`,
	)
	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	if s.ExternalSessionID != "cx-1" || s.GitBranch != "main" {
		t.Fatalf("meta not read: %+v", s)
	}
	if len(s.Turns) != 1 {
		t.Fatalf("expected 1 turn, got %d", len(s.Turns))
	}
	// input includes cached: 1000-800=200 uncached, 800 cache-read.
	if s.Turns[0].InputTokens != 200 || s.Turns[0].CacheReadTokens != 800 {
		t.Fatalf("cache split wrong: %+v", s.Turns[0])
	}
	if len(s.Actions) != 2 {
		t.Fatalf("tail call must fold into final turn: %d actions", len(s.Actions))
	}
	if s.Actions[1].ToolClass != "destructive" {
		t.Fatalf("rm -rf must classify destructive: %+v", s.Actions[1])
	}
	if err := contract.Validate(&contract.IngestBatch{
		BatchID: "b", SchemaVersion: 1, Attribution: attr(),
		PushedAt: s.StartedAt, Sessions: []contract.Session{s},
	}); err != nil {
		t.Fatal("schema:", err)
	}
}

func TestLegacyFlatFormat(t *testing.T) {
	writeRollout(t,
		`{"timestamp":"2026-12-01T10:00:00Z","session_id":"old-1","model":"o3","usage":{"input_tokens":10,"output_tokens":20}}`,
	)
	sessions, _ := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if len(sessions) != 1 || sessions[0].Turns[0].OutputTokens != 20 {
		t.Fatalf("legacy fallback failed: %+v", sessions)
	}
}
