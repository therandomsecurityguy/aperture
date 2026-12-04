// Checkin: every push (and every no-op heartbeat) reports its outcome to
// the server so the fleet panel can classify each machine against its OWN
// push interval: ok / failing / late / silent.
package push

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Checkin is the collector→server health report.
type Checkin struct {
	MachineID       string   `json:"machineId"`
	Hostname        string   `json:"hostname"`
	UserEmail       string   `json:"userEmail"`
	IntervalMinutes int      `json:"intervalMinutes"`
	PushedAt        string   `json:"pushedAt"`
	BatchesAcked    int      `json:"batchesAcked"`
	SessionsShipped int      `json:"sessionsShipped"`
	DurationMS      int64    `json:"durationMs"`
	SourceErrors    []string `json:"sourceErrors,omitempty"`
	SourcesPresent  []string `json:"sourcesPresent"`
}

// SendCheckin posts the health report (bearer auth; JSON — it carries no
// agent content, only counts and source names).
func (c *Client) SendCheckin(ck Checkin) error {
	body, err := json.Marshal(ck)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost,
		strings.TrimRight(c.cfg.ServerURL, "/")+"/api/v1/collector/checkin",
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("checkin: server %d", resp.StatusCode)
	}
	return nil
}

// NewCheckin builds a report stamped with the current time.
func NewCheckin(machineID, hostname, email string, interval int) Checkin {
	return Checkin{
		MachineID:       machineID,
		Hostname:        hostname,
		UserEmail:       email,
		IntervalMinutes: interval,
		PushedAt:        time.Now().UTC().Format(time.RFC3339),
	}
}
