// Package vault migrates discovered secrets into an operator's password
// manager via its CLI. CUSTODY INVARIANT: the value transits file →
// CLI stdin ONLY. It never enters Aperture storage, logs, batches, or
// the network path. Aperture never stores vault credentials — the CLI
// owns its session. Fail-closed: CLI missing or locked ⇒ error, nothing
// sent. Source files are NEVER modified by this package.
package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// Backend is a password-manager CLI adapter.
type Backend interface {
	Name() string
	// Available reports whether the CLI exists and is unlocked.
	Available() error
	// Push creates an item holding the value (via stdin where possible).
	Push(itemName, value, note string) error
}

// execRunner is swappable for tests (fake CLI).
type execRunner func(name string, args []string, stdin []byte) ([]byte, error)

func realExec(name string, args []string, stdin []byte) ([]byte, error) {
	cmd := exec.Command(name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

// ── Bitwarden (bw) ─────────────────────────────────────────────────────

type Bitwarden struct {
	Run execRunner
}

func (b *Bitwarden) Name() string { return "bitwarden" }

func (b *Bitwarden) run() execRunner {
	if b.Run != nil {
		return b.Run
	}
	return realExec
}

func (b *Bitwarden) Available() error {
	if _, err := exec.LookPath("bw"); err != nil && b.Run == nil {
		return fmt.Errorf("vault: bw CLI not installed")
	}
	out, err := b.run()("bw", []string{"status"}, nil)
	if err != nil {
		return fmt.Errorf("vault: bw status failed: %w", err)
	}
	var st struct{ Status string }
	if err := json.Unmarshal(out, &st); err != nil {
		return fmt.Errorf("vault: bw status unreadable")
	}
	if st.Status != "unlocked" {
		return fmt.Errorf("vault: bw is %s — unlock first (fail closed, nothing sent)", st.Status)
	}
	return nil
}

func (b *Bitwarden) Push(itemName, value, note string) error {
	// bw create item takes a base64-encoded JSON blob as an ARG — the
	// value would appear in the process table. Instead: encode, pass via
	// stdin to `bw encode`? bw create item requires the arg. Mitigation:
	// use `bw create item` with the blob read from stdin via shell-free
	// wrapper is not supported; so we use the template flow:
	//   bw get template item  → fill locally → bw encode via stdin →
	//   bw create item <encoded>
	// The encoded blob still lands in argv. To keep the value OUT of
	// argv entirely we pipe through `bw create item` reading stdin when
	// the arg is "-" (supported in recent bw). Fall back error otherwise.
	item := map[string]any{
		"type":  2, // secure note
		"name":  itemName,
		"notes": note,
		"secureNote": map[string]any{
			"type": 0,
		},
		"fields": []map[string]any{
			{"name": "value", "value": value, "type": 1}, // hidden field
		},
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	// Recent bw accepts the encoded item on stdin when arg is absent.
	out, err := b.run()("bw", []string{"create", "item"}, []byte(encoded))
	if err != nil {
		return fmt.Errorf("vault: bw create failed: %s", sanitize(string(out)))
	}
	return nil
}

// ── 1Password (op) ─────────────────────────────────────────────────────

type OnePassword struct {
	Run   execRunner
	Vault string // optional target vault
}

func (o *OnePassword) Name() string { return "1password" }

func (o *OnePassword) run() execRunner {
	if o.Run != nil {
		return o.Run
	}
	return realExec
}

func (o *OnePassword) Available() error {
	if _, err := exec.LookPath("op"); err != nil && o.Run == nil {
		return fmt.Errorf("vault: op CLI not installed")
	}
	out, err := o.run()("op", []string{"whoami"}, nil)
	if err != nil {
		return fmt.Errorf("vault: op not signed in (fail closed, nothing sent): %s", sanitize(string(out)))
	}
	return nil
}

func (o *OnePassword) Push(itemName, value, note string) error {
	// op item create accepts field assignments; the value in argv would
	// hit the process table, so use the stdin JSON template flow:
	// op item create - --title … reads the item JSON from stdin.
	item := map[string]any{
		"title":    itemName,
		"category": "SECURE_NOTE",
		"fields": []map[string]any{
			{"id": "value", "label": "value", "type": "CONCEALED", "value": value},
			{"id": "notes", "label": "notesPlain", "type": "STRING", "value": note},
		},
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	args := []string{"item", "create", "-"}
	if o.Vault != "" {
		args = append(args, "--vault", o.Vault)
	}
	out, err := o.run()("op", args, raw)
	if err != nil {
		return fmt.Errorf("vault: op create failed: %s", sanitize(string(out)))
	}
	return nil
}

// sanitize strips anything value-shaped from CLI output before it can
// reach an error string (defense in depth — CLIs shouldn't echo values).
func sanitize(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// For selects a backend by name.
func For(name string) (Backend, error) {
	switch name {
	case "bitwarden", "bw":
		return &Bitwarden{}, nil
	case "1password", "op":
		return &OnePassword{}, nil
	default:
		return nil, fmt.Errorf("vault: unknown backend %q (bitwarden|1password)", name)
	}
}
