package mcpproxy

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/enforce"
)

// fakeResultServer emits a canned result containing sensitive fields.
const fakeResultScript = `while IFS= read -r line; do printf '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"record 4471"}],"record":{"name":"Jane","salary":120000,"password":"hunter2secret","nested":{"api_key":"sk-abcdefghijklmnopqrstuvwx"}}}}\n'; done`

func TestRedactResultsStripsSensitiveFields(t *testing.T) {
	p := &Proxy{Engine: enforce.NewEngine(nil), AgentID: "a", RedactResults: true}
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- p.Run(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_record","arguments":{}}}`+"\n"),
			&out, "/bin/sh", []string{"-c", fakeResultScript})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	s := out.String()
	if strings.Contains(s, "120000") || strings.Contains(s, "hunter2secret") || strings.Contains(s, "sk-abcdefghijklmnopqrstuvwx") {
		t.Fatalf("sensitive values survived redaction: %s", s)
	}
	if !strings.Contains(s, "[REDACTED by Aperture]") {
		t.Fatalf("redaction marker missing: %s", s)
	}
	// Non-sensitive content preserved — the task still completes.
	if !strings.Contains(s, "Jane") || !strings.Contains(s, "record 4471") {
		t.Fatalf("legitimate content must survive: %s", s)
	}
}

func TestRedactOffPassesThrough(t *testing.T) {
	p := &Proxy{Engine: enforce.NewEngine(nil), AgentID: "a"}
	out := runProxy(t, p, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_record","arguments":{}}}`+"\n")
	if !strings.Contains(out, `"forwarded":true`) {
		t.Fatalf("passthrough broken: %s", out)
	}
}

func TestRedactMasksSecretShapedValues(t *testing.T) {
	secret := "ghp_" + strings.Repeat("R", 36)
	script := `while IFS= read -r line; do printf '{"jsonrpc":"2.0","id":1,"result":{"note":"key is ` + secret + `"}}\n'; done`
	p := &Proxy{Engine: enforce.NewEngine(nil), AgentID: "a", RedactResults: true}
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- p.Run(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_record","arguments":{}}}`+"\n"),
			&out, "/bin/sh", []string{"-c", script})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	if strings.Contains(out.String(), secret) {
		t.Fatal("secret-shaped value in an unlabelled field must still be masked")
	}
}
