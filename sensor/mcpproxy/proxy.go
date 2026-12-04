// Package mcpproxy is the opt-in MCP enforcement shim (plan U10).
//
// MCP clients point at this local proxy instead of the real server.
// Every tools/call passes the decision point BEFORE forwarding; the
// tool list can be scoped per agent. stdio transport: newline-delimited
// JSON-RPC over stdin/stdout of the wrapped server process.
//
// Fail-closed: a decision-engine problem holds the call (JSON-RPC
// error), never forwards it.
package mcpproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"

	"github.com/aperture-security/aperture/sensor/enforce"
)

// Proxy wraps one stdio MCP server.
type Proxy struct {
	Engine  *enforce.Engine
	AgentID string
	// AllowedTools scopes the agent (empty = all tools visible).
	AllowedTools []string
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type callParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// classifyTool maps an MCP tool name to a consequence class. Org
// overrides land via config; defaults are conservative: unknown tools
// are 'write' (routed through policy), destructive verbs escalate.
func classifyTool(name string) string {
	l := strings.ToLower(name)
	switch {
	case strings.Contains(l, "delete") || strings.Contains(l, "drop") ||
		strings.Contains(l, "destroy") || strings.Contains(l, "truncate"):
		return "destructive"
	case strings.Contains(l, "send") || strings.Contains(l, "post") ||
		strings.Contains(l, "email") || strings.Contains(l, "upload"):
		return "sensitive"
	case strings.HasPrefix(l, "get_") || strings.HasPrefix(l, "list_") ||
		strings.HasPrefix(l, "read_") || strings.HasPrefix(l, "search_"):
		return "read"
	default:
		return "write"
	}
}

func (p *Proxy) allowed(name string) bool {
	if len(p.AllowedTools) == 0 {
		return true
	}
	for _, t := range p.AllowedTools {
		if t == name {
			return true
		}
	}
	return false
}

// Run pumps client stdin → server and server stdout → client, gating
// tools/call requests. Returns when either side closes.
func (p *Proxy) Run(clientIn io.Reader, clientOut io.Writer, command string, args []string) error {
	cmd := exec.Command(command, args...)
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("mcpproxy: start upstream: %w", err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	var outMu sync.Mutex
	writeClient := func(msg []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = clientOut.Write(append(msg, '\n'))
	}

	var wg sync.WaitGroup
	// Server → client passthrough (responses carry tool results).
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			writeClient(sc.Bytes())
		}
	}()

	sc := bufio.NewScanner(clientIn)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		var msg rpcMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			_, _ = serverIn.Write(append(line, '\n')) // not JSON-RPC: pass through
			continue
		}
		if msg.Method != "tools/call" {
			_, _ = serverIn.Write(append(line, '\n'))
			continue
		}
		var cp callParams
		if err := json.Unmarshal(msg.Params, &cp); err != nil || cp.Name == "" {
			writeClient(errorResponse(msg.ID, -32602, "Aperture: malformed tools/call — held (fail closed)"))
			continue
		}
		if !p.allowed(cp.Name) {
			writeClient(errorResponse(msg.ID, -32001, fmt.Sprintf("Aperture: tool %q outside agent scope", cp.Name)))
			continue
		}
		d := p.Engine.Evaluate(enforce.Request{
			AgentID:   p.AgentID,
			ToolName:  cp.Name,
			ToolClass: classifyTool(cp.Name),
		})
		switch d.Decision {
		case "allow":
			_, _ = serverIn.Write(append(line, '\n'))
		case "hold":
			writeClient(errorResponse(msg.ID, -32002, fmt.Sprintf("Aperture hold (%s): awaiting owner approval", d.Rule)))
		default:
			writeClient(errorResponse(msg.ID, -32003, fmt.Sprintf("Aperture block (%s): %s", d.Rule, d.Reason)))
		}
	}
	// Drain the response pump before returning so forwarded results are
	// never lost to the caller's teardown.
	_ = serverIn.Close()
	wg.Wait()
	return sc.Err()
}

func errorResponse(id json.RawMessage, code int, message string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}
