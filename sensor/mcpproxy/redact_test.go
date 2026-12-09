package mcpproxy

import (
	"strings"
	"testing"

	"github.com/aperture-security/aperture/sensor/enforce"
)

func TestRedactResultsStripsSensitiveFields(t *testing.T) {
	response := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"record 4471"}],"record":{"name":"Jane","salary":120000,"password":"hunter2secret","nested":{"api_key":"sk-abcdefghijklmnopqrstuvwx"}}}}`
	p := &Proxy{Engine: enforce.NewEngine(nil), AgentID: "a", RedactResults: true}
	out := runProxyResponse(t, p, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_record","arguments":{}}}`+"\n", response)
	if strings.Contains(out, "120000") || strings.Contains(out, "hunter2secret") || strings.Contains(out, "sk-abcdefghijklmnopqrstuvwx") {
		t.Fatalf("sensitive values survived redaction: %s", out)
	}
	if !strings.Contains(out, "[REDACTED by Aperture]") {
		t.Fatalf("redaction marker missing: %s", out)
	}
	// Non-sensitive content preserved — the task still completes.
	if !strings.Contains(out, "Jane") || !strings.Contains(out, "record 4471") {
		t.Fatalf("legitimate content must survive: %s", out)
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
	response := `{"jsonrpc":"2.0","id":1,"result":{"note":"key is ` + secret + `"}}`
	p := &Proxy{Engine: enforce.NewEngine(nil), AgentID: "a", RedactResults: true}
	out := runProxyResponse(t, p, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_record","arguments":{}}}`+"\n", response)
	if strings.Contains(out, secret) {
		t.Fatal("secret-shaped value in an unlabelled field must still be masked")
	}
}
