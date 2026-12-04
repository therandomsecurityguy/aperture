package enforce

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchPolicyAppliesRevocations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{
			"mode":"enforce",
			"classDecisions":{"read":"allow","write":"allow","destructive":"hold","sensitive":"hold","dangerous":"block"},
			"trifectaEscalation":true,
			"revokedAgents":["opencode:build"],
			"globalHalt":false,
			"ttlSeconds":60
		}`))
	}))
	defer srv.Close()

	e := NewEngine(nil)
	if e.Evaluate(req("read")).Decision != "allow" {
		t.Fatal("baseline")
	}
	if err := FetchPolicy(e, srv.URL, "tok", "m1"); err != nil {
		t.Fatal(err)
	}
	// The server-side revocation now blocks the NEXT call locally.
	if e.Evaluate(req("read")).Decision != "block" {
		t.Fatal("synced revocation must block mid-flight")
	}
}

func TestFetchPolicyGlobalHalt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"mode":"enforce","classDecisions":{"read":"allow"},"revokedAgents":[],"globalHalt":true,"ttlSeconds":60}`))
	}))
	defer srv.Close()
	e := NewEngine(nil)
	if err := FetchPolicy(e, srv.URL, "tok", ""); err != nil {
		t.Fatal(err)
	}
	if e.Evaluate(Request{AgentID: "any", ToolClass: "read"}).Decision != "block" {
		t.Fatal("global halt must block every agent")
	}
}

func TestFetchPolicyRejectsEmptyBundle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"mode":"enforce","classDecisions":{},"ttlSeconds":60}`))
	}))
	defer srv.Close()
	e := NewEngine(nil)
	if err := FetchPolicy(e, srv.URL, "tok", ""); err == nil {
		t.Fatal("empty class rules must be refused (never silently weaken policy)")
	}
	// Original policy intact.
	if e.Evaluate(req("dangerous")).Decision != "block" {
		t.Fatal("failed fetch must not alter the cached policy")
	}
}

func TestFetchFailureLeavesCacheToExpire(t *testing.T) {
	e := NewEngine(nil)
	err := FetchPolicy(e, "http://127.0.0.1:1", "tok", "")
	if err == nil {
		t.Fatal("unreachable server must error")
	}
	// Cache still works until TTL; then fail-closed (tested elsewhere).
	if e.Evaluate(req("read")).Decision != "allow" {
		t.Fatal("fresh cache must survive a fetch failure")
	}
}
