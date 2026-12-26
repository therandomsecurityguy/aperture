package hooksinstall

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func clearPaseoEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PASEO_HOME", "")
}

func TestPaseoAdapterLifecycleAndRefusals(t *testing.T) {
	clearPaseoEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("paseo-install-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "paseo-root", "config.json")
	pluginDir := paseoPluginDir(configPath)
	seed := `{
  "version": 1,
  "daemon": {"listen": "127.0.0.1:6800"},
  "pluginsEnabled": false,
  "plugins": {
    "keep-plugin": {"source": "directory", "path": "/tmp/keep-plugin", "enabled": true}
  },
  "agents": {"idleRuntimeCleanup": false}
}
`
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:8790"
	adapter := adapterByID(t, "paseo")
	opts := InstallOptions{Endpoint: endpoint, TokenFile: tokenFile, Scope: ScopeUser, SettingsPath: configPath}
	before := pathSnapshot(t, configPath)
	dry := opts
	dry.DryRun = true
	if change, err := adapter.Install(dir, dry); err != nil || !change.Changed || !change.DryRun {
		t.Fatalf("paseo dry-run change=%+v err=%v", change, err)
	}
	if after := pathSnapshot(t, configPath); before != after {
		t.Fatal("paseo dry-run modified config")
	}
	if _, err := os.Stat(pluginDir); !os.IsNotExist(err) {
		t.Fatalf("paseo dry-run created plugin directory: %v", err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || !change.Changed {
		t.Fatalf("paseo install change=%+v err=%v", change, err)
	}
	if change, err := adapter.Install(dir, opts); err != nil || change.Changed {
		t.Fatalf("paseo repeat install must be idempotent: change=%+v err=%v", change, err)
	}

	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(configData, &doc); err != nil {
		t.Fatalf("paseo config invalid: %v", err)
	}
	if doc["pluginsEnabled"] != true {
		t.Fatalf("paseo install did not enable plugins: %+v", doc)
	}
	if doc["daemon"].(map[string]any)["listen"] != "127.0.0.1:6800" || doc["agents"].(map[string]any)["idleRuntimeCleanup"] != false {
		t.Fatalf("paseo install lost foreign config: %+v", doc)
	}
	plugins := doc["plugins"].(map[string]any)
	if _, ok := plugins["keep-plugin"]; !ok {
		t.Fatalf("paseo install lost foreign plugin: %+v", plugins)
	}
	entry, ok := plugins["aperture-policy"].(map[string]any)
	if !ok || entry["source"] != "directory" || entry["path"] != pluginDir || entry["enabled"] != true || entry["required"] != true {
		t.Fatalf("paseo managed plugin entry wrong: %+v", plugins)
	}
	if strings.Contains(string(configData), "paseo-install-secret") {
		t.Fatal("raw token embedded in Paseo config")
	}
	serverPath := paseoPluginServerPath(configPath)
	manifestPath := paseoPluginManifestPath(configPath)
	serverData, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	serverText := string(serverData)
	if strings.Contains(serverText, "paseo-install-secret") || !strings.Contains(serverText, marker) {
		t.Fatalf("paseo plugin content wrong: %s", serverText)
	}
	encodedToken := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	encodedDecide := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	encodedPrompt := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	if !strings.Contains(serverText, encodedToken) || !strings.Contains(serverText, encodedDecide) || !strings.Contains(serverText, encodedPrompt) {
		t.Fatalf("paseo plugin encoding wrong: %s", serverText)
	}
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(manifestData, &manifest); err != nil || manifest["id"] != "aperture-policy" {
		t.Fatalf("paseo manifest invalid: %s err=%v", manifestData, err)
	}
	if _, err := os.Stat(configPath + ".aperture.bak"); err != nil {
		t.Fatalf("paseo backup missing: %v", err)
	}
	backup, _ := os.ReadFile(configPath + ".aperture.bak")
	if string(backup) != seed {
		t.Fatalf("paseo backup did not preserve original config: %s", backup)
	}
	if runtime.GOOS != "windows" {
		for _, file := range []string{configPath, serverPath, manifestPath} {
			info, err := os.Lstat(file)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("paseo file %s mode=%o want 600", file, info.Mode().Perm())
			}
		}
	}
	status, err := adapter.Status(dir, opts)
	if err != nil || !status.Installed || status.Degraded || status.Path != configPath {
		t.Fatalf("paseo status=%+v err=%v", status, err)
	}
	unDry := opts
	unDry.DryRun = true
	if change, err := adapter.Uninstall(dir, unDry); err != nil || !change.Changed {
		t.Fatalf("paseo uninstall dry-run change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(serverPath); err != nil {
		t.Fatal("dry-run uninstall removed plugin server file")
	}
	if change, err := adapter.Uninstall(dir, opts); err != nil || !change.Changed {
		t.Fatalf("paseo uninstall change=%+v err=%v", change, err)
	}
	if _, err := os.Stat(serverPath); !os.IsNotExist(err) {
		t.Fatalf("paseo uninstall left plugin server file: %v", err)
	}
	if _, err := os.Stat(manifestPath); !os.IsNotExist(err) {
		t.Fatalf("paseo uninstall left plugin manifest file: %v", err)
	}
	configData, _ = os.ReadFile(configPath)
	if err := json.Unmarshal(configData, &doc); err != nil {
		t.Fatalf("paseo config invalid after uninstall: %v", err)
	}
	plugins = doc["plugins"].(map[string]any)
	if _, ok := plugins["aperture-policy"]; ok {
		t.Fatalf("paseo uninstall left managed plugin entry: %s", configData)
	}
	if _, ok := plugins["keep-plugin"]; !ok {
		t.Fatalf("paseo uninstall lost foreign plugin: %s", configData)
	}
	if doc["daemon"].(map[string]any)["listen"] != "127.0.0.1:6800" {
		t.Fatalf("paseo uninstall lost foreign daemon config: %s", configData)
	}
	status, _ = adapter.Status(dir, opts)
	if status.Installed {
		t.Fatal("paseo still reports installed after uninstall")
	}

	t.Run("malformed and unsafe configs refused", func(t *testing.T) {
		badCases := []struct {
			name string
			seed string
		}{
			{"malformed json", `{"plugins":`},
			{"non-object top level", `[]`},
			{"unsupported version", `{"version":2}`},
			{"non-boolean pluginsEnabled", `{"version":1,"pluginsEnabled":"yes"}`},
			{"non-object plugins", `{"version":1,"plugins":[]}`},
			{"non-object plugin entry", `{"version":1,"plugins":{"foreign":"bad"}}`},
			{"conflicting aperture-policy path", `{"version":1,"plugins":{"aperture-policy":{"source":"directory","path":"/other/plugin","enabled":true}}}`},
			{"conflicting aperture-policy source", `{"version":1,"plugins":{"aperture-policy":{"source":"git","path":"/other/plugin","enabled":true}}}`},
		}
		for index, tc := range badCases {
			path := filepath.Join(dir, "bad-"+string(rune('a'+index)), "config.json")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.seed), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := InstallPaseo(path, endpoint, tokenFile); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			got, _ := os.ReadFile(path)
			if string(got) != tc.seed {
				t.Fatalf("refused %s config modified: %s", tc.name, got)
			}
			if _, err := os.Stat(paseoPluginDir(path)); !os.IsNotExist(err) {
				t.Fatalf("refused %s created plugin dir", tc.name)
			}
		}
		target := filepath.Join(dir, "target-config.json")
		if err := os.WriteFile(target, []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		linkDirPath := filepath.Join(dir, "link-config-root", "config.json")
		if err := os.MkdirAll(filepath.Dir(linkDirPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, linkDirPath); err != nil {
			t.Logf("symlink unavailable on this platform: %v", err)
		} else {
			if err := InstallPaseo(linkDirPath, endpoint, tokenFile); err == nil {
				t.Fatal("symlinked config must be refused")
			}
			if err := UninstallPaseo(linkDirPath); err == nil {
				t.Fatal("symlinked config must not be uninstalled")
			}
			if got, _ := os.ReadFile(target); string(got) != `{"version":1}` {
				t.Fatalf("symlink target modified: %s", got)
			}
		}
		foreignRoot := filepath.Join(dir, "foreign-root")
		if err := os.MkdirAll(filepath.Join(foreignRoot, "hooks", "aperture-policy"), 0o700); err != nil {
			t.Fatal(err)
		}
		foreignConfig := filepath.Join(foreignRoot, "config.json")
		if err := os.WriteFile(foreignConfig, []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		foreignServer := filepath.Join(foreignRoot, "hooks", "aperture-policy", "index.server.ts")
		if err := os.WriteFile(foreignServer, []byte("// foreign plugin\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallPaseo(foreignConfig, endpoint, tokenFile); err == nil {
			t.Fatal("foreign plugin file must be refused")
		}
		if err := UninstallPaseo(foreignConfig); err == nil {
			t.Fatal("foreign plugin file must not be removed")
		}
		if got, _ := os.ReadFile(foreignServer); string(got) != "// foreign plugin\n" {
			t.Fatalf("foreign plugin modified: %s", got)
		}
		extraRoot := filepath.Join(dir, "extra-root")
		if err := os.MkdirAll(filepath.Join(extraRoot, "hooks", "aperture-policy"), 0o700); err != nil {
			t.Fatal(err)
		}
		extraConfig := filepath.Join(extraRoot, "config.json")
		if err := os.WriteFile(extraConfig, []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(extraRoot, "hooks", "aperture-policy", "extra.txt"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := InstallPaseo(extraConfig, endpoint, tokenFile); err == nil {
			t.Fatal("plugin dir with unexpected file must be refused")
		}
		linkHooksRoot := filepath.Join(dir, "link-hooks-root")
		if err := os.MkdirAll(linkHooksRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(linkHooksRoot, "config.json"), []byte(`{"version":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(foreignRoot, filepath.Join(linkHooksRoot, "hooks")); err == nil {
			if err := InstallPaseo(filepath.Join(linkHooksRoot, "config.json"), endpoint, tokenFile); err == nil {
				t.Fatal("symlinked hooks directory must be refused")
			}
		}
	})

	t.Run("status missing malformed partial disabled and foreign", func(t *testing.T) {
		status, err := adapter.Status(dir, InstallOptions{SettingsPath: filepath.Join(dir, "missing-config.json"), TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 {
			t.Fatalf("missing status wrong: %+v err=%v", status, err)
		}
		bad := filepath.Join(dir, "bad-status.json")
		if err := os.WriteFile(bad, []byte(`{"plugins":`), 0o600); err != nil {
			t.Fatal(err)
		}
		status, err = adapter.Status(dir, InstallOptions{SettingsPath: bad, TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 {
			t.Fatalf("malformed status wrong: %+v err=%v", status, err)
		}
		partial := filepath.Join(dir, "partial-root", "config.json")
		if err := os.MkdirAll(filepath.Dir(partial), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := InstallPaseo(partial, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(paseoPluginManifestPath(partial)); err != nil {
			t.Fatal(err)
		}
		status, err = adapter.Status(dir, InstallOptions{SettingsPath: partial, TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 ||
			!strings.Contains(strings.Join(status.Warnings, " "), "partially") {
			t.Fatalf("partial status wrong: %+v err=%v", status, err)
		}
		disabled := filepath.Join(dir, "disabled-root", "config.json")
		if err := os.MkdirAll(filepath.Dir(disabled), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := InstallPaseo(disabled, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(disabled)
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		doc["pluginsEnabled"] = false
		raw, _ = json.Marshal(doc)
		if err := os.WriteFile(disabled, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		status, err = adapter.Status(dir, InstallOptions{SettingsPath: disabled, TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 ||
			!strings.Contains(strings.Join(status.Warnings, " "), "disabled") {
			t.Fatalf("disabled status wrong: %+v err=%v", status, err)
		}
		notReq := filepath.Join(dir, "not-required-root", "config.json")
		if err := os.MkdirAll(filepath.Dir(notReq), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := InstallPaseo(notReq, endpoint, tokenFile); err != nil {
			t.Fatal(err)
		}
		raw, _ = os.ReadFile(notReq)
		_ = json.Unmarshal(raw, &doc)
		entry := doc["plugins"].(map[string]any)["aperture-policy"].(map[string]any)
		entry["required"] = false
		raw, _ = json.Marshal(doc)
		if err := os.WriteFile(notReq, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		status, err = adapter.Status(dir, InstallOptions{SettingsPath: notReq, TokenFile: tokenFile})
		if err != nil || status.Installed || len(status.Warnings) == 0 ||
			!strings.Contains(strings.Join(status.Warnings, " "), "not required") {
			t.Fatalf("not-required status wrong: %+v err=%v", status, err)
		}
	})
}

func TestPaseoGeneratedPluginBehavior(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	clearPaseoEnv(t)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enforce.token")
	if err := os.WriteFile(tokenFile, []byte("paseo-script-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	type call struct {
		path string
		auth string
		body map[string]any
	}
	var mu sync.Mutex
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		mu.Lock()
		calls = append(calls, call{path: r.URL.Path, auth: r.Header.Get("Authorization"), body: req})
		mu.Unlock()
		if r.URL.Path == "/scan-prompt" {
			if req["prompt"] == "clean prompt" {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "secret_shaped_prompt", "patterns": []string{"test_credential"}})
			}
			return
		}
		command, _ := req["command"].(string)
		target, _ := req["targetPath"].(string)
		toolName, _ := req["toolName"].(string)
		switch {
		case command == "hold-me":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "hold", "rule": "step_up"})
		case command == "echo hi", command == "echo terminal", command == "printf ok":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
		case target == "/repo/a.ts":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "allow"})
		case toolName == "Read" && target == "/etc/shadow":
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "block", "rule": "class:sensitive"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"decision": "block", "rule": "class:dangerous"})
		}
	}))
	defer srv.Close()

	pluginPath := filepath.Join(dir, "aperture-policy.mjs")
	if err := os.WriteFile(pluginPath, []byte(buildPaseoPlugin(srv.URL, tokenFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	deadPlugin := filepath.Join(dir, "dead-policy.mjs")
	if err := os.WriteFile(deadPlugin, []byte(buildPaseoPlugin("http://127.0.0.1:1", tokenFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	harnessPath := filepath.Join(dir, "harness.mjs")
	harness := `import { pathToFileURL } from 'node:url'
const [pluginPath, mode, scenario, payloadJson] = process.argv.slice(2)
const plugin = await import(pathToFileURL(pluginPath).href)
const hooks = {}
const events = {}
const out = { error: null, responded: [], hooks: [], events: [] }
const server = {
  addHook(name, fn) {
    if (mode === 'legacy' && name === 'agent.message.before') throw new Error('Unknown lifecycle hook: ' + name)
    if (mode === 'legacy' && name === 'agent.permission.before') throw new Error('legacy mode must use agent.permission_requested')
    hooks[name] = fn
    return () => { delete hooks[name] }
  },
  on(name, fn) {
    if (mode !== 'legacy') throw new Error('unexpected legacy on: ' + name)
    events[name] = fn
    return () => { delete events[name] }
  },
}
const cleanup = plugin.default(server)
out.hooks = Object.keys(hooks)
out.events = Object.keys(events)
const payload = JSON.parse(payloadJson)
try {
  if (scenario === 'permission') {
    out.result = await hooks['agent.permission.before'](payload, {})
  } else if (scenario === 'permission-legacy') {
    await events['agent.permission_requested'](payload, {
      paseo: {
        agents: {
          ref(id) {
            return {
              respondToPermission: async (options) => {
                out.responded.push({ id, options })
              },
            }
          },
        },
      },
    })
  } else if (scenario === 'message') {
    out.result = await hooks['agent.message.before'](payload, {})
  } else if (scenario === 'command') {
    await hooks['command.run.before'](payload, {})
  } else if (scenario === 'terminal') {
    await hooks['terminal.create.before'](payload, {})
  }
} catch (error) {
  out.error = error instanceof Error ? error.message : String(error)
}
if (typeof cleanup === 'function') await cleanup()
process.stdout.write(JSON.stringify(out))
`
	if err := os.WriteFile(harnessPath, []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(plugin, mode, scenario string, payload any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("node", harnessPath, plugin, mode, scenario, string(raw))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("node harness failed: %v out=%s", err, out)
		}
		var result map[string]any
		if err := json.Unmarshal(out, &result); err != nil {
			t.Fatalf("node harness output invalid: %v out=%s", err, out)
		}
		return result
	}
	resultOf := func(r map[string]any) map[string]any {
		t.Helper()
		m, _ := r["result"].(map[string]any)
		return m
	}
	errorOf := func(r map[string]any) string {
		t.Helper()
		s, _ := r["error"].(string)
		return s
	}

	modern := run(pluginPath, "modern", "permission", map[string]any{
		"request": map[string]any{
			"id": "req-1", "kind": "tool", "name": "Bash",
			"detail": map[string]any{"type": "shell", "command": "echo hi"},
		},
	})
	if m := resultOf(modern); m["type"] != "allow" {
		t.Fatalf("modern allowed permission wrong: %+v", modern)
	}
	if hooks := modern["hooks"].([]any); len(hooks) != 4 {
		t.Fatalf("modern hooks wrong: %+v", modern)
	}
	if m := resultOf(run(pluginPath, "modern", "permission", map[string]any{
		"request": map[string]any{
			"id": "req-2", "kind": "tool", "name": "Bash",
			"detail": map[string]any{"type": "shell", "command": "hold-me"},
		},
	})); m["type"] != "deny" || !strings.Contains(toString(m["message"]), "STEP_UP") {
		t.Fatalf("modern hold permission wrong: %+v", m)
	}
	if m := resultOf(run(pluginPath, "modern", "permission", map[string]any{
		"request": map[string]any{
			"id": "req-3", "kind": "tool", "name": "Bash",
			"detail": map[string]any{"type": "shell", "command": "rm -rf /"},
		},
	})); m["type"] != "deny" || !strings.Contains(toString(m["message"]), "Aperture class:dangerous") {
		t.Fatalf("modern deny permission wrong: %+v", m)
	}
	if m := resultOf(run(pluginPath, "modern", "permission", map[string]any{
		"request": map[string]any{
			"id": "req-read", "kind": "tool", "name": "Read",
			"detail": map[string]any{"type": "read", "filePath": "/etc/shadow"},
		},
	})); m["type"] != "deny" {
		t.Fatalf("modern read permission wrong: %+v", m)
	}
	if m := resultOf(run(pluginPath, "modern", "permission", map[string]any{
		"request": map[string]any{
			"id": "req-edit", "kind": "tool", "name": "Edit",
			"input": map[string]any{"path": "/repo/a.ts"},
		},
	})); m["type"] != "allow" {
		t.Fatalf("modern edit input fallback wrong: %+v", m)
	}
	if m := resultOf(run(pluginPath, "modern", "permission", map[string]any{
		"request": map[string]any{"id": "req-plan", "kind": "plan", "name": "ExitPlanMode"},
	})); m["type"] != "passthrough" {
		t.Fatalf("modern plan permission must passthrough: %+v", m)
	}
	if m := resultOf(run(deadPlugin, "modern", "permission", map[string]any{
		"request": map[string]any{
			"id": "req-dead", "kind": "tool", "name": "Bash",
			"detail": map[string]any{"type": "shell", "command": "echo hi"},
		},
	})); m["type"] != "deny" || !strings.Contains(strings.ToLower(toString(m["message"])), "fail closed") {
		t.Fatalf("dead endpoint permission must fail closed: %+v", m)
	}
	secretPrompt := "my secret prompt " + "ghp_" + strings.Repeat("A", 36)
	if m := resultOf(run(pluginPath, "modern", "message", map[string]any{
		"request": map[string]any{"source": "user", "text": secretPrompt},
	})); m["type"] != "deny" || !strings.Contains(toString(m["message"]), "credential-shaped") ||
		strings.Contains(toString(m["message"]), secretPrompt) {
		t.Fatalf("modern prompt deny wrong: %+v", m)
	}
	if m := resultOf(run(pluginPath, "modern", "message", map[string]any{
		"request": map[string]any{"source": "queue", "text": secretPrompt},
	})); m["type"] != "deny" {
		t.Fatalf("modern queued prompt deny wrong: %+v", m)
	}
	if m := resultOf(run(pluginPath, "modern", "message", map[string]any{
		"request": map[string]any{"source": "user", "text": "clean prompt"},
	})); m["type"] != "allow" {
		t.Fatalf("modern clean prompt wrong: %+v", m)
	}
	if m := resultOf(run(pluginPath, "modern", "message", map[string]any{
		"request": map[string]any{"source": "agent", "text": secretPrompt},
	})); m["type"] != "allow" {
		t.Fatalf("modern agent-source prompt must skip scanning: %+v", m)
	}
	if m := resultOf(run(deadPlugin, "modern", "message", map[string]any{
		"request": map[string]any{"source": "user", "text": secretPrompt},
	})); m["type"] != "allow" {
		t.Fatalf("dead endpoint prompt must fail open: %+v", m)
	}
	if r := run(pluginPath, "modern", "command", map[string]any{
		"request": map[string]any{"purpose": "setup", "command": "echo hi"},
	}); errorOf(r) != "" {
		t.Fatalf("allowed command.run.before failed: %+v", r)
	}
	if r := run(pluginPath, "modern", "command", map[string]any{
		"request": map[string]any{"purpose": "setup", "command": "hold-me"},
	}); !strings.Contains(errorOf(r), "STEP_UP") {
		t.Fatalf("held command.run.before must fail: %+v", r)
	}
	if r := run(deadPlugin, "modern", "command", map[string]any{
		"request": map[string]any{"purpose": "setup", "command": "echo hi"},
	}); !strings.Contains(strings.ToLower(errorOf(r)), "fail closed") {
		t.Fatalf("dead endpoint command.run.before must fail closed: %+v", r)
	}
	if r := run(pluginPath, "modern", "terminal", map[string]any{
		"request": map[string]any{"command": "echo", "args": []any{"terminal"}, "input": nil},
	}); errorOf(r) != "" {
		t.Fatalf("allowed terminal.create.before failed: %+v", r)
	}
	if r := run(pluginPath, "modern", "terminal", map[string]any{
		"request": map[string]any{"command": nil, "args": []any{}, "input": "rm -rf /"},
	}); !strings.Contains(errorOf(r), "Aperture class:dangerous") {
		t.Fatalf("denied terminal.create.before must fail: %+v", r)
	}

	legacy := run(pluginPath, "legacy", "permission-legacy", map[string]any{
		"agent": map[string]any{"id": "agent-1"},
		"request": map[string]any{
			"id": "req-legacy-1", "kind": "tool", "name": "Bash",
			"detail": map[string]any{"type": "shell", "command": "echo hi"},
		},
	})
	if errorOf(legacy) != "" || len(legacy["responded"].([]any)) != 1 {
		t.Fatalf("legacy allow permission wrong: %+v", legacy)
	}
	legacyAllow := legacy["responded"].([]any)[0].(map[string]any)
	if legacyAllow["id"] != "agent-1" ||
		legacyAllow["options"].(map[string]any)["response"].(map[string]any)["behavior"] != "allow" {
		t.Fatalf("legacy allow response wrong: %+v", legacyAllow)
	}
	legacyHold := run(pluginPath, "legacy", "permission-legacy", map[string]any{
		"agent": map[string]any{"id": "agent-2"},
		"request": map[string]any{
			"id": "req-legacy-2", "kind": "tool", "name": "Bash",
			"detail": map[string]any{"type": "shell", "command": "hold-me"},
		},
	})
	if len(legacyHold["responded"].([]any)) != 1 {
		t.Fatalf("legacy hold response missing: %+v", legacyHold)
	}
	legacyHoldResp := legacyHold["responded"].([]any)[0].(map[string]any)["options"].(map[string]any)["response"].(map[string]any)
	if legacyHoldResp["behavior"] != "deny" || !strings.Contains(toString(legacyHoldResp["message"]), "STEP_UP") {
		t.Fatalf("legacy hold response wrong: %+v", legacyHoldResp)
	}
	legacyDead := run(deadPlugin, "legacy", "permission-legacy", map[string]any{
		"agent": map[string]any{"id": "agent-3"},
		"request": map[string]any{
			"id": "req-legacy-3", "kind": "tool", "name": "Bash",
			"detail": map[string]any{"type": "shell", "command": "echo hi"},
		},
	})
	legacyDeadResp := legacyDead["responded"].([]any)[0].(map[string]any)["options"].(map[string]any)["response"].(map[string]any)
	if legacyDeadResp["behavior"] != "deny" || !strings.Contains(strings.ToLower(toString(legacyDeadResp["message"])), "fail closed") {
		t.Fatalf("legacy dead endpoint must deny: %+v", legacyDead)
	}
	legacyPlan := run(pluginPath, "legacy", "permission-legacy", map[string]any{
		"agent":   map[string]any{"id": "agent-4"},
		"request": map[string]any{"id": "req-legacy-4", "kind": "plan", "name": "ExitPlanMode"},
	})
	if len(legacyPlan["responded"].([]any)) != 0 {
		t.Fatalf("legacy plan permission must not be answered: %+v", legacyPlan)
	}
	if hooks := legacy["hooks"].([]any); len(hooks) != 2 {
		t.Fatalf("legacy hooks wrong: %+v", legacy)
	}
	if events := legacy["events"].([]any); len(events) != 1 || events[0] != "agent.permission_requested" {
		t.Fatalf("legacy events wrong: %+v", legacy)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) == 0 {
		t.Fatal("no Paseo hook calls recorded")
	}
	var bodies []string
	for _, c := range calls {
		if c.auth != "Bearer paseo-script-secret" {
			t.Fatalf("hook did not read token file: %+v", c)
		}
		switch c.path {
		case "/decide", "/scan-prompt":
		default:
			t.Fatalf("unexpected hook path: %+v", c)
		}
		blob, _ := json.Marshal(c.body)
		bodies = append(bodies, c.path+" "+string(blob))
	}
	joined := strings.Join(bodies, "\n")
	for _, needle := range []string{
		`"agentId":"paseo:default"`, `"toolName":"Bash"`, `"command":"echo hi"`,
		`"command":"hold-me"`, `"command":"rm -rf /"`, `"toolName":"Read"`, `"targetPath":"/etc/shadow"`,
		`"toolName":"Edit"`, `"targetPath":"/repo/a.ts"`, `"command":"echo terminal"`,
		`"prompt":"clean prompt"`, `"toolName":"bash"`, `"command":"echo hi"`,
	} {
		if !strings.Contains(joined, needle) {
			t.Fatalf("hook requests missing %q: %s", needle, joined)
		}
	}
	if strings.Contains(joined, "paseo-script-secret") {
		t.Fatal("hook request leaked bearer secret")
	}
}

func TestPaseoPathResolution(t *testing.T) {
	clearPaseoEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if got := paseoConfigPath(home); got != filepath.Join(home, ".paseo", "config.json") {
		t.Fatalf("default paseo config=%q want %q", got, filepath.Join(home, ".paseo", "config.json"))
	}
	alt := filepath.Join(home, "custom-paseo")
	t.Setenv("PASEO_HOME", alt)
	if got := paseoConfigPath(home); got != filepath.Join(alt, "config.json") {
		t.Fatalf("PASEO_HOME config=%q", got)
	}
	t.Setenv("PASEO_HOME", "~/tilde-paseo")
	if got := paseoConfigPath(home); got != filepath.Join(home, "tilde-paseo", "config.json") {
		t.Fatalf("tilde PASEO_HOME config=%q", got)
	}
	t.Setenv("PASEO_HOME", "relative-paseo")
	got := paseoConfigPath(home)
	if !filepath.IsAbs(got) || filepath.Base(filepath.Dir(got)) != "relative-paseo" {
		t.Fatalf("relative PASEO_HOME config not absolutized: %q", got)
	}
	t.Setenv("PASEO_HOME", "  \t ")
	if got := paseoConfigPath(home); got != filepath.Join(home, ".paseo", "config.json") {
		t.Fatalf("whitespace PASEO_HOME config=%q", got)
	}
}
