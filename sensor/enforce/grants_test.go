package enforce

import (
	"testing"
	"time"
)

func TestGrantSoftensHoldOnly(t *testing.T) {
	p := DefaultPolicy()
	p.Grants = []Grant{{AgentID: "opencode:build", ToolClass: "destructive", ExpiresAt: time.Now().Add(time.Hour)}}
	e := NewEngine(p)

	// Granted agent+class: hold → allow.
	d := e.Evaluate(req("destructive"))
	if d.Decision != "allow" || d.Rule != "grant:destructive" {
		t.Fatalf("live grant must soften hold: %+v", d)
	}
	// Other agent: still hold.
	other := Request{AgentID: "other", ToolName: "Bash", ToolClass: "destructive"}
	if e.Evaluate(other).Decision != "hold" {
		t.Fatal("grant must be agent-scoped")
	}
	// Other class: still hold.
	if e.Evaluate(req("sensitive")).Decision != "hold" {
		t.Fatal("grant must be class-scoped")
	}
	// Grants NEVER override block.
	if e.Evaluate(req("dangerous")).Decision != "block" {
		t.Fatal("grant must never override block")
	}
	// Expired grant: back to hold.
	p.Grants[0].ExpiresAt = time.Now().Add(-time.Minute)
	if e.Evaluate(req("destructive")).Decision != "hold" {
		t.Fatal("expired grant must not apply")
	}
}

func TestGrantNeverOverridesKillSwitch(t *testing.T) {
	p := DefaultPolicy()
	p.Grants = []Grant{{AgentID: "opencode:build", ToolClass: "destructive", ExpiresAt: time.Now().Add(time.Hour)}}
	e := NewEngine(p)
	e.Revoke("opencode:build")
	if e.Evaluate(req("destructive")).Decision != "block" {
		t.Fatal("revocation must beat any grant")
	}
}

func TestClassifyByName(t *testing.T) {
	cases := map[string]string{
		"Bash": "write", "Read": "read", "Edit": "write",
		"WebFetch": "sensitive", "delete_file": "destructive",
		"mystery": "write",
	}
	for name, want := range cases {
		if got := ClassifyByName(name); got != want {
			t.Errorf("%s: got %s want %s", name, got, want)
		}
	}
}
