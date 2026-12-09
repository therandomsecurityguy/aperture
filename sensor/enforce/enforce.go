// Package enforce is the opt-in local decision point (plan U10/U11).
//
// A loopback HTTP endpoint evaluates tool calls against the cached
// policy and returns allow / hold / block. Agent hooks (Claude Code
// PreToolUse, Cursor beforeShellExecution) and the MCP proxy shim call
// it before executing. FAIL-CLOSED: any evaluation problem ⇒ hold.
//
// The kill switch is authoritative: a revoked agent (or global halt)
// denies the NEXT call, not the next restart. Policy + revocations are
// fetched from the server and cached locally; a stale cache past its
// TTL fails closed (hold), never open.
package enforce

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aperture-security/aperture/sensor/redact"
)

// Decision is the response to a tool-call evaluation.
type Decision struct {
	Decision string `json:"decision"` // allow | hold | block
	Rule     string `json:"rule"`
	Reason   string `json:"reason,omitempty"`
}

// Grant is a time-boxed per-agent class override from an approved hold.
type Grant struct {
	AgentID   string    `json:"agentId"`
	ToolClass string    `json:"toolClass"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Policy mirrors the server's class rules (observe-mode config shape).
type Policy struct {
	Mode             string            `json:"mode"`           // off | observe | enforce
	ClassDecisions   map[string]string `json:"classDecisions"` // class → allow|hold|block
	TrifectaEscalate bool              `json:"trifectaEscalation"`
	RevokedAgents    []string          `json:"revokedAgents"`
	GlobalHalt       bool              `json:"globalHalt"`
	Grants           []Grant           `json:"grants"`
	FetchedAt        time.Time         `json:"-"`
	TTL              time.Duration     `json:"-"`
}

// DefaultPolicy: reads/writes allow, destructive/sensitive hold,
// dangerous block — the same defaults as the server's observe config.
func DefaultPolicy() *Policy {
	return &Policy{
		Mode: "enforce",
		ClassDecisions: map[string]string{
			"read": "allow", "write": "allow",
			"destructive": "hold", "sensitive": "hold", "dangerous": "block",
		},
		TrifectaEscalate: true,
		TTL:              5 * time.Minute,
		FetchedAt:        time.Now(),
	}
}

// Engine holds the cached policy + revocation state.
type Engine struct {
	mu     sync.RWMutex
	policy *Policy
}

func NewEngine(p *Policy) *Engine {
	if p == nil {
		p = DefaultPolicy()
	}
	return &Engine{policy: p}
}

// Update replaces the cached policy (server fetch / kill-switch push).
func (e *Engine) Update(p *Policy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p.FetchedAt = time.Now()
	if p.TTL == 0 {
		p.TTL = 5 * time.Minute
	}
	e.policy = p
}

// Revoke adds an agent to the kill list immediately (mid-flight).
func (e *Engine) Revoke(agentID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range e.policy.RevokedAgents {
		if a == agentID {
			return
		}
	}
	e.policy.RevokedAgents = append(e.policy.RevokedAgents, agentID)
}

// Halt engages the global kill switch.
func (e *Engine) Halt() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policy.GlobalHalt = true
}

// Request is one tool-call evaluation request.
type Request struct {
	AgentID     string   `json:"agentId"`
	ToolName    string   `json:"toolName"`
	ToolClass   string   `json:"toolClass"`
	RiskSignals []string `json:"riskSignals"`
}

// ClassifyByName maps a harness tool name to a consequence class when
// the caller doesn't supply one (hooks know names, not classes).
// Conservative defaults: unknown ⇒ write (routed through policy).
func ClassifyByName(name string) string {
	l := strings.ToLower(name)
	switch {
	case strings.Contains(l, "delete") || strings.Contains(l, "drop") || strings.Contains(l, "destroy"):
		return "destructive"
	case l == "bash" || strings.Contains(l, "shell") || strings.Contains(l, "exec"):
		return "write"
	case l == "read" || l == "grep" || l == "glob" || strings.HasPrefix(l, "get_") || strings.HasPrefix(l, "list_"):
		return "read"
	case l == "edit" || l == "write" || strings.Contains(l, "patch"):
		return "write"
	case strings.Contains(l, "fetch") || strings.Contains(l, "web") || strings.Contains(l, "send"):
		return "sensitive"
	default:
		return "write"
	}
}

var trifecta = []string{"private_data_reach", "untrusted_content", "egress_path"}

// Evaluate is pure and fail-closed.
func (e *Engine) Evaluate(req Request) Decision {
	e.mu.RLock()
	p := e.policy
	e.mu.RUnlock()

	if p.GlobalHalt {
		return Decision{Decision: "block", Rule: "kill-switch:global", Reason: "global halt engaged"}
	}
	for _, a := range p.RevokedAgents {
		if a == req.AgentID {
			return Decision{Decision: "block", Rule: "kill-switch:agent", Reason: "agent scope revoked"}
		}
	}
	// Stale policy fails closed — a guardrail that fails open protects
	// you only while nothing is wrong.
	if p.TTL > 0 && time.Since(p.FetchedAt) > p.TTL {
		return Decision{Decision: "hold", Rule: "policy-stale", Reason: "policy cache expired; cannot verify current scope"}
	}
	if p.Mode == "off" {
		return Decision{Decision: "allow", Rule: "policy-off"}
	}
	if req.ToolClass == "" {
		return Decision{Decision: "hold", Rule: "unclassified", Reason: "tool class missing — fail closed"}
	}
	if p.TrifectaEscalate {
		has := map[string]bool{}
		for _, s := range req.RiskSignals {
			has[s] = true
		}
		all := true
		for _, s := range trifecta {
			if !has[s] {
				all = false
			}
		}
		if all {
			return e.modeDecision(p, "hold", "trifecta-escalation")
		}
	}
	d, ok := p.ClassDecisions[req.ToolClass]
	if !ok {
		d, ok = p.ClassDecisions["*"]
	}
	if !ok {
		return Decision{Decision: "hold", Rule: "no-match", Reason: "no policy rule for class — fail closed"}
	}
	// Approved-hold grant: a live, agent+class-scoped override softens
	// hold→allow. It NEVER overrides block, revocation, or the halt.
	if d == "hold" {
		for _, g := range p.Grants {
			if g.AgentID == req.AgentID && g.ToolClass == req.ToolClass && time.Now().Before(g.ExpiresAt) {
				return Decision{Decision: "allow", Rule: "grant:" + req.ToolClass, Reason: "approved hold grant (time-boxed)"}
			}
		}
	}
	return e.modeDecision(p, d, "class:"+req.ToolClass)
}

// modeDecision maps a policy decision through the mode: observe records
// would_* but allows execution; enforce applies it.
func (e *Engine) modeDecision(p *Policy, d, rule string) Decision {
	if p.Mode == "observe" {
		switch d {
		case "hold":
			return Decision{Decision: "allow", Rule: rule, Reason: "observe: would_hold"}
		case "block":
			return Decision{Decision: "allow", Rule: rule, Reason: "observe: would_block"}
		}
		return Decision{Decision: "allow", Rule: rule}
	}
	switch d {
	case "allow", "hold", "block":
		return Decision{Decision: d, Rule: rule}
	default:
		return Decision{Decision: "hold", Rule: rule, Reason: "unknown decision — fail closed"}
	}
}

// Serve starts the loopback decision endpoint. Token-gated; binds
// 127.0.0.1 only. Returns the listener address and a shutdown func.
func (e *Engine) Serve(token string, port int) (string, func(), error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/decide", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req Request
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
			// Malformed request: fail closed.
			writeJSON(w, Decision{Decision: "hold", Rule: "bad-request"})
			return
		}
		if req.ToolClass == "" && req.ToolName != "" {
			req.ToolClass = ClassifyByName(req.ToolName)
		}
		writeJSON(w, e.Evaluate(req))
	})
	// Prompt prevention (plan Layer 2): scan a prompt for credential
	// shapes BEFORE submission. The prompt text stays on this machine —
	// the endpoint is loopback; only the decision leaves. hold ⇒ the
	// UserPromptSubmit hook blocks submission pending human review.
	mux.HandleFunc("/scan-prompt", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Prompt string `json:"prompt"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
			writeJSON(w, map[string]any{"decision": "hold", "reason": "bad-request"})
			return
		}
		hits := redact.Scan(req.Prompt, 5)
		if len(hits) > 0 {
			patterns := make([]string, 0, len(hits))
			for _, h := range hits {
				patterns = append(patterns, h.Pattern)
			}
			writeJSON(w, map[string]any{
				"decision": "hold",
				"rule":     "secret_shaped_prompt",
				"patterns": patterns,
				"reason":   "credential-shaped content in prompt — review before sending to the model",
			})
			return
		}
		writeJSON(w, map[string]any{"decision": "allow"})
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]string{"ok": "true"})
	})
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	addr := ln.Addr().String()
	return addr, func() { _ = srv.Close() }, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// HookResponse renders the decision in Claude Code PreToolUse hook
// format (permissionDecision deny/block semantics).
func HookResponse(d Decision) map[string]any {
	switch d.Decision {
	case "block":
		return map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "deny",
				"permissionDecisionReason": fmt.Sprintf("Aperture policy %s: %s", d.Rule, d.Reason),
			},
		}
	case "hold":
		return map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "ask",
				"permissionDecisionReason": fmt.Sprintf("Aperture hold (%s): awaiting owner approval", d.Rule),
			},
		}
	default:
		return map[string]any{}
	}
}
