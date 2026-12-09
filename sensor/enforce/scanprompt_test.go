package enforce

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestScanPromptEndpoint(t *testing.T) {
	e := NewEngine(nil)
	addr, stop, err := e.Serve("tok", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	post := func(body string) map[string]any {
		r, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/scan-prompt", bytes.NewReader([]byte(body)))
		r.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	// Clean prompt: allow.
	if d := post(`{"prompt":"refactor the auth module please"}`); d["decision"] != "allow" {
		t.Fatalf("clean prompt must allow: %+v", d)
	}
	// Secret-shaped prompt: hold with patterns, NEVER the value.
	secret := "sk-ant-api03-" + strings.Repeat("k", 40)
	d := post(`{"prompt":"debug this key ` + secret + `"}`)
	if d["decision"] != "hold" || d["rule"] != "secret_shaped_prompt" {
		t.Fatalf("secret prompt must hold: %+v", d)
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), secret) {
		t.Fatal("raw secret must never appear in the response")
	}
	patterns, _ := d["patterns"].([]any)
	if len(patterns) == 0 {
		t.Fatal("patterns must be reported")
	}
	// Malformed body: fail closed (hold).
	if d := post("not json"); d["decision"] != "hold" {
		t.Fatal("malformed prompt request must hold")
	}
	// Unauthorized.
	r, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/scan-prompt", bytes.NewReader([]byte(`{"prompt":"x"}`)))
	resp, _ := http.DefaultClient.Do(r)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
}
