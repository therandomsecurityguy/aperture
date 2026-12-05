// Policy sync: the decision endpoint fetches the authoritative policy
// bundle (class rules + revocations + global halt) from the server on a
// short cadence. Revocation stops the NEXT call; a fetch failure leaves
// the cache to expire into fail-closed holds, never silent allowance.
package enforce

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// PolicyBundle is the server's /api/v1/enforce/policy response.
type PolicyBundle struct {
	Mode             string            `json:"mode"`
	ClassDecisions   map[string]string `json:"classDecisions"`
	TrifectaEscalate bool              `json:"trifectaEscalation"`
	RevokedAgents    []string          `json:"revokedAgents"`
	GlobalHalt       bool              `json:"globalHalt"`
	Grants           []Grant           `json:"grants"`
	TTLSeconds       int               `json:"ttlSeconds"`
}

// FetchPolicy pulls the bundle and applies it to the engine.
func FetchPolicy(e *Engine, serverURL, token, machineID string) error {
	url := strings.TrimRight(serverURL, "/") + "/api/v1/enforce/policy"
	if machineID != "" {
		url += "?machine=" + machineID
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("policy fetch: server %d", resp.StatusCode)
	}
	var b PolicyBundle
	if err := json.Unmarshal(body, &b); err != nil {
		return fmt.Errorf("policy fetch: bad bundle: %w", err)
	}
	if len(b.ClassDecisions) == 0 {
		return fmt.Errorf("policy fetch: empty class rules — refusing to apply")
	}
	ttl := time.Duration(b.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	e.Update(&Policy{
		Mode:             b.Mode,
		ClassDecisions:   b.ClassDecisions,
		TrifectaEscalate: b.TrifectaEscalate,
		RevokedAgents:    b.RevokedAgents,
		GlobalHalt:       b.GlobalHalt,
		Grants:           b.Grants,
		TTL:              ttl,
	})
	return nil
}

// SyncLoop fetches policy on the bundle's cadence until stop is closed.
// Fetch failures are logged by the caller's callback; the stale cache
// fails closed on its own.
func SyncLoop(e *Engine, serverURL, token, machineID string, stop <-chan struct{}, onErr func(error)) {
	interval := 30 * time.Second
	for {
		if err := FetchPolicy(e, serverURL, token, machineID); err != nil && onErr != nil {
			onErr(err)
		}
		select {
		case <-stop:
			return
		case <-time.After(interval):
		}
	}
}
