package scan

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMcpServersNeverLeaksValues(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	cfg := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := "ghp_" + strings.Repeat("K", 36)
	body := `{"mcpServers":{"github":{"command":"/usr/local/bin/github-mcp-server","args":["stdio"],"env":{"GITHUB_TOKEN":"` + secret + `"}},"remote":{"url":"https://mcp.example.com/sse","type":"sse"}}}`
	if err := os.WriteFile(filepath.Join(cfg, "mcp.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	obs := McpServers()
	if len(obs) != 2 {
		t.Fatalf("expected 2 servers, got %d: %+v", len(obs), obs)
	}
	for _, o := range obs {
		if strings.Contains(o.Source, secret) || strings.Contains(o.Name, secret) {
			t.Fatal("secret leaked into observation")
		}
		switch o.Name {
		case "github":
			if o.Transport != "stdio" || o.Command != "github-mcp-server" || !o.HasInlineSecret {
				t.Fatalf("github obs wrong: %+v", o)
			}
			if len(o.EnvKeys) != 1 || o.EnvKeys[0] != "GITHUB_TOKEN" {
				t.Fatalf("env KEYS only: %+v", o.EnvKeys)
			}
		case "remote":
			if o.Transport != "sse" || o.URLHost != "mcp.example.com" {
				t.Fatalf("remote obs wrong: %+v", o)
			}
		}
	}
}

func TestCredentialsRedactedEvidence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	secret := "AKIAIOSFODNN7EXAMPLE"
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte("AWS_KEY="+secret), 0o644); err != nil {
		t.Fatal(err)
	}
	res := Credentials()
	if res.FilesScanned == 0 {
		t.Fatal("coverage counter must count scanned files")
	}
	if len(res.Exposures) == 0 {
		t.Fatal("expected an exposure")
	}
	for _, e := range res.Exposures {
		if strings.Contains(e.Redacted, secret) {
			t.Fatal("raw secret in evidence")
		}
		if !strings.Contains(e.Redacted, "…") {
			t.Fatal("evidence must be masked")
		}
		if runtime.GOOS != "windows" && !e.WorldReadable {
			t.Fatal("0644 file must be flagged world-readable (unix)")
		}
	}
}

func TestInventoryDetectsDataPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".local", "share", "opencode")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "opencode.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	items := Inventory()
	found := false
	for _, it := range items {
		if it.ToolSlug == "opencode" && it.DetectedVia == "data_path" {
			found = true
		}
	}
	if !found {
		t.Fatalf("opencode data path not inventoried: %+v", items)
	}
}
