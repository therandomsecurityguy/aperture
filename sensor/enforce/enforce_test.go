package enforce

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func req(class string, signals ...string) Request {
	return Request{AgentID: "opencode:build", ToolName: "Bash", ToolClass: class, RiskSignals: signals}
}

func TestClassDefaults(t *testing.T) {
	e := NewEngine(nil)
	cases := map[string]string{
		"read": "allow", "write": "allow",
		"destructive": "hold", "sensitive": "hold", "dangerous": "block",
	}
	for class, want := range cases {
		if got := e.Evaluate(req(class)).Decision; got != want {
			t.Errorf("%s: got %s want %s", class, got, want)
		}
	}
}

func TestFailClosed(t *testing.T) {
	e := NewEngine(nil)
	// Unclassified tool ⇒ hold.
	if e.Evaluate(req("")).Decision != "hold" {
		t.Fatal("missing class must hold")
	}
	// Unknown class with no wildcard ⇒ hold.
	if e.Evaluate(req("weird")).Decision != "hold" {
		t.Fatal("unknown class must hold")
	}
	// Stale policy ⇒ hold, never allow.
	p := DefaultPolicy()
	p.FetchedAt = time.Now().Add(-10 * time.Minute)
	e2 := NewEngine(p)
	if e2.Evaluate(req("read")).Decision != "hold" {
		t.Fatal("stale policy must hold (fail closed)")
	}
}

func TestKillSwitchMidFlight(t *testing.T) {
	e := NewEngine(nil)
	if e.Evaluate(req("read")).Decision != "allow" {
		t.Fatal("baseline allow")
	}
	e.Revoke("opencode:build")
	d := e.Evaluate(req("read"))
	if d.Decision != "block" || d.Rule != "kill-switch:agent" {
		t.Fatalf("revoked agent must block the NEXT call: %+v", d)
	}
	// Other agents unaffected.
	other := Request{AgentID: "other:agent", ToolClass: "read"}
	if e.Evaluate(other).Decision != "allow" {
		t.Fatal("revocation must be agent-scoped")
	}
	e.Halt()
	if e.Evaluate(other).Decision != "block" {
		t.Fatal("global halt must block everything")
	}
}

func TestTrifectaEscalation(t *testing.T) {
	e := NewEngine(nil)
	d := e.Evaluate(req("read", "private_data_reach", "untrusted_content", "egress_path"))
	if d.Decision != "hold" {
		t.Fatalf("trifecta must escalate even reads: %+v", d)
	}
	if e.Evaluate(req("read", "private_data_reach")).Decision != "allow" {
		t.Fatal("partial signals must not escalate")
	}
}

func TestObserveModeNeverBlocks(t *testing.T) {
	p := DefaultPolicy()
	p.Mode = "observe"
	e := NewEngine(p)
	d := e.Evaluate(req("dangerous"))
	if d.Decision != "allow" || d.Reason != "observe: would_block" {
		t.Fatalf("observe mode records but allows: %+v", d)
	}
	// Kill switch still applies in observe mode — it is not a policy
	// projection, it is an operator action.
	e.Halt()
	if e.Evaluate(req("read")).Decision != "block" {
		t.Fatal("kill switch must apply even in observe mode")
	}
}

func TestLoopbackEndpoint(t *testing.T) {
	e := NewEngine(nil)
	addr, stop, err := e.Serve("tok", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	body, _ := json.Marshal(req("dangerous"))
	// Unauthorized.
	resp, err := http.Post("http://"+addr+"/decide", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	// Authorized decision.
	r, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/decide", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer tok")
	resp, err = http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d Decision
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		t.Fatal(err)
	}
	if d.Decision != "block" {
		t.Fatalf("dangerous must block: %+v", d)
	}
	// Malformed body fails closed.
	r2, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/decide", bytes.NewReader([]byte("not json")))
	r2.Header.Set("Authorization", "Bearer tok")
	resp2, err := http.DefaultClient.Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var d2 Decision
	json.NewDecoder(resp2.Body).Decode(&d2)
	if d2.Decision != "hold" {
		t.Fatal("malformed request must hold")
	}
}

func TestHookResponseShapes(t *testing.T) {
	block := HookResponse(Decision{Decision: "block", Rule: "class:dangerous"})
	out := block["hookSpecificOutput"].(map[string]any)
	if out["permissionDecision"] != "deny" {
		t.Fatal("block must render deny")
	}
	hold := HookResponse(Decision{Decision: "hold", Rule: "class:destructive"})
	if hold["hookSpecificOutput"].(map[string]any)["permissionDecision"] != "ask" {
		t.Fatal("hold must render ask (human in the loop)")
	}
	if len(HookResponse(Decision{Decision: "allow"})) != 0 {
		t.Fatal("allow must be a no-op hook response")
	}
}
