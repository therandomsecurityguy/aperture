package mcpproxy

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aperture-security/aperture/sensor/enforce"
)

// fakeServerBin is a compiled cross-platform helper (testdata/fake-mcp-
// server): reads JSON-RPC lines, emits a canned result per line. Built
// once per test binary — no /bin/sh dependency, so Windows runs too.
var (
	fakeServerOnce sync.Once
	fakeServerPath string
	fakeServerErr  error
)

func fakeServer(t *testing.T) string {
	t.Helper()
	fakeServerOnce.Do(func() {
		dir, err := os.MkdirTemp("", "aperture-fake-mcp")
		if err != nil {
			fakeServerErr = err
			return
		}
		bin := filepath.Join(dir, "fake-mcp-server")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		out, err := exec.Command("go", "build", "-o", bin, "./testdata/fake-mcp-server").CombinedOutput()
		if err != nil {
			fakeServerErr = err
			t.Logf("build fake server: %s", out)
			return
		}
		fakeServerPath = bin
	})
	if fakeServerErr != nil {
		t.Fatal(fakeServerErr)
	}
	return fakeServerPath
}

func runProxy(t *testing.T, p *Proxy, input string) string {
	t.Helper()
	return runProxyResponse(t, p, input, "")
}

func runProxyResponse(t *testing.T, p *Proxy, input, response string) string {
	t.Helper()
	bin := fakeServer(t)
	if response != "" {
		t.Setenv("FAKE_MCP_RESPONSE", response)
	}
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- p.Run(strings.NewReader(input), &out, bin, nil)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("proxy did not terminate")
	}
	return out.String()
}

func TestAllowedCallForwards(t *testing.T) {
	p := &Proxy{Engine: enforce.NewEngine(nil), AgentID: "a"}
	out := runProxy(t, p, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_record","arguments":{"id":1}}}`+"\n")
	if !strings.Contains(out, `"forwarded":true`) {
		t.Fatalf("read-class call must forward: %s", out)
	}
}

func TestDangerousCallBlocked(t *testing.T) {
	p := &Proxy{Engine: enforce.NewEngine(nil), AgentID: "a"}
	out := runProxy(t, p, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_database","arguments":{}}}`+"\n")
	if strings.Contains(out, "forwarded") {
		t.Fatal("destructive call must NOT forward")
	}
	if !strings.Contains(out, "Aperture hold") && !strings.Contains(out, "Aperture block") {
		t.Fatalf("expected a policy error response: %s", out)
	}
}

func TestOutOfScopeToolDenied(t *testing.T) {
	p := &Proxy{Engine: enforce.NewEngine(nil), AgentID: "a", AllowedTools: []string{"get_record"}}
	out := runProxy(t, p, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_email","arguments":{}}}`+"\n")
	if !strings.Contains(out, "outside agent scope") {
		t.Fatalf("out-of-scope tool must be denied: %s", out)
	}
}

func TestKillSwitchBlocksNextCall(t *testing.T) {
	e := enforce.NewEngine(nil)
	p := &Proxy{Engine: e, AgentID: "a"}
	e.Revoke("a")
	out := runProxy(t, p, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_record","arguments":{}}}`+"\n")
	if strings.Contains(out, "forwarded") {
		t.Fatal("revoked agent's read must be blocked mid-flight")
	}
	if !strings.Contains(out, "kill-switch") {
		t.Fatalf("expected kill-switch reason: %s", out)
	}
}

func TestNonCallMessagesPassThrough(t *testing.T) {
	p := &Proxy{Engine: enforce.NewEngine(nil), AgentID: "a"}
	out := runProxy(t, p, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`+"\n")
	if !strings.Contains(out, `"forwarded":true`) {
		t.Fatalf("tools/list must pass through: %s", out)
	}
}

func TestClassifyTool(t *testing.T) {
	cases := map[string]string{
		"get_record": "read", "list_users": "read",
		"delete_database": "destructive", "drop_table": "destructive",
		"send_email": "sensitive", "upload_file": "sensitive",
		"update_record": "write", "mystery_tool": "write",
	}
	for name, want := range cases {
		if got := classifyTool(name); got != want {
			t.Errorf("%s: got %s want %s", name, got, want)
		}
	}
}
