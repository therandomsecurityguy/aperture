package vault

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// fakeCLI records invocations; asserts the custody invariant: the value
// arrives ONLY via stdin, never in argv, and the backend keeps no copy.
type fakeCLI struct {
	calls []struct {
		name  string
		args  []string
		stdin []byte
	}
	statusOut string
	failCreate bool
}

func (f *fakeCLI) runner() execRunner {
	return func(name string, args []string, stdin []byte) ([]byte, error) {
		f.calls = append(f.calls, struct {
			name  string
			args  []string
			stdin []byte
		}{name, args, stdin})
		if len(args) > 0 && (args[0] == "status" || args[0] == "whoami") {
			return []byte(f.statusOut), nil
		}
		if f.failCreate {
			return []byte("create failed"), errFake
		}
		return []byte(`{"id":"item-1"}`), nil
	}
}

var errFake = &fakeErr{}

type fakeErr struct{}

func (*fakeErr) Error() string { return "fake failure" }

const secretValue = "sk-ant-SUPERSECRETVALUE1234567890abcdef"

func TestBitwardenCustodyStdinOnly(t *testing.T) {
	f := &fakeCLI{statusOut: `{"status":"unlocked"}`}
	b := &Bitwarden{Run: f.runner()}
	if err := b.Available(); err != nil {
		t.Fatal(err)
	}
	if err := b.Push("aperture/test-key", secretValue, "migrated by aperture"); err != nil {
		t.Fatal(err)
	}
	var createCall *struct {
		name  string
		args  []string
		stdin []byte
	}
	for i := range f.calls {
		if len(f.calls[i].args) > 0 && f.calls[i].args[0] == "create" {
			createCall = &f.calls[i]
		}
	}
	if createCall == nil {
		t.Fatal("no create call")
	}
	// Value must NOT appear in any argv.
	for _, c := range f.calls {
		for _, a := range c.args {
			if strings.Contains(a, secretValue) {
				t.Fatal("secret value leaked into argv")
			}
		}
	}
	// Value arrives via stdin (base64 JSON).
	decoded, err := base64.StdEncoding.DecodeString(string(createCall.stdin))
	if err != nil {
		t.Fatal("stdin must be base64:", err)
	}
	if !strings.Contains(string(decoded), secretValue) {
		t.Fatal("value must transit stdin")
	}
}

func TestBitwardenLockedFailsClosed(t *testing.T) {
	f := &fakeCLI{statusOut: `{"status":"locked"}`}
	b := &Bitwarden{Run: f.runner()}
	if err := b.Available(); err == nil {
		t.Fatal("locked vault must fail closed")
	}
	// Nothing was sent.
	for _, c := range f.calls {
		if len(c.args) > 0 && c.args[0] == "create" {
			t.Fatal("create must not run when locked")
		}
	}
}

func TestOnePasswordCustodyStdinOnly(t *testing.T) {
	f := &fakeCLI{statusOut: `{"url":"x"}`}
	o := &OnePassword{Run: f.runner(), Vault: "Private"}
	if err := o.Available(); err != nil {
		t.Fatal(err)
	}
	if err := o.Push("aperture/test-key", secretValue, "note"); err != nil {
		t.Fatal(err)
	}
	var create *struct {
		name  string
		args  []string
		stdin []byte
	}
	for i := range f.calls {
		if len(f.calls[i].args) > 1 && f.calls[i].args[0] == "item" && f.calls[i].args[1] == "create" {
			create = &f.calls[i]
		}
	}
	if create == nil {
		t.Fatal("no item create call")
	}
	for _, c := range f.calls {
		for _, a := range c.args {
			if strings.Contains(a, secretValue) {
				t.Fatal("secret value leaked into argv")
			}
		}
	}
	var item map[string]any
	if err := json.Unmarshal(create.stdin, &item); err != nil {
		t.Fatal("op stdin must be JSON:", err)
	}
	if !strings.Contains(string(create.stdin), secretValue) {
		t.Fatal("value must transit stdin")
	}
	if item["title"] != "aperture/test-key" {
		t.Fatal("title wrong")
	}
}

func TestUnknownBackend(t *testing.T) {
	if _, err := For("lastpass"); err == nil {
		t.Fatal("unknown backend must error")
	}
	if _, err := For("bitwarden"); err != nil {
		t.Fatal(err)
	}
	if _, err := For("1password"); err != nil {
		t.Fatal(err)
	}
}
