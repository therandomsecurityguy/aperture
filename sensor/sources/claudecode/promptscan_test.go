package claudecode

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/sources"
)

func TestPromptSecretScannedRedactedOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".claude", "projects", "-p")
	os.MkdirAll(dir, 0o755)
	secret := "sk-ant-api03-" + strings.Repeat("z", 40)
	body := strings.Join([]string{
		`{"type":"user","sessionId":"ps1","timestamp":"2026-12-01T10:00:00Z","message":{"role":"user","content":"debug this key ` + secret + ` please"}}`,
		`{"type":"assistant","sessionId":"ps1","uuid":"u1","timestamp":"2026-12-01T10:00:05Z","message":{"id":"m","usage":{"input_tokens":1,"output_tokens":1},"content":[]}}`,
	}, "\n")
	os.WriteFile(filepath.Join(dir, "ps1.jsonl"), []byte(body), 0o600)

	sessions, err := Adapter{}.Scan(sources.ScanOpts{Attribution: attr()})
	if err != nil || len(sessions) != 1 {
		t.Fatalf("scan: %v %d", err, len(sessions))
	}
	s := sessions[0]
	// The catalog may match the same value under multiple patterns
	// (specific + generic); at least the specific one must be present.
	if len(s.PromptSecrets) == 0 {
		t.Fatal("expected prompt-secret hits")
	}
	var hit *struct{ Pattern, Redacted string }
	for i := range s.PromptSecrets {
		if s.PromptSecrets[i].Pattern == "anthropic_api_key" {
			h := s.PromptSecrets[i]
			hit = &struct{ Pattern, Redacted string }{h.Pattern, h.Redacted}
		}
	}
	if hit == nil {
		t.Fatalf("anthropic_api_key pattern missing: %+v", s.PromptSecrets)
	}
	if strings.Contains(hit.Redacted, secret) || !strings.Contains(hit.Redacted, "…") {
		t.Fatal("evidence must be masked")
	}
	// The RAW secret must appear NOWHERE in the emitted session.
	if strings.Contains(s.ExternalSessionID, secret) {
		t.Fatal("secret leaked")
	}
	for _, a := range s.Actions {
		if strings.Contains(a.Input, secret) {
			t.Fatal("secret leaked into actions")
		}
	}
}
