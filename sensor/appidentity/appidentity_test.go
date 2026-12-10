package appidentity

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/aperture-security/aperture/sensor/paths"
)

func TestCursorIdentityExcludesTokens(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dbPath := paths.ExpandFor("{appsup}/Cursor/User/globalStorage/state.vscdb", paths.CurrentOS())
	if paths.CurrentOS() == paths.Win32 {
		dbPath = paths.ExpandFor("{localappdata}/Cursor/User/globalStorage/state.vscdb", paths.CurrentOS())
	}
	os.MkdirAll(filepath.Dir(dbPath), 0o755)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(`CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)`)
	db.Exec(`INSERT INTO ItemTable VALUES ('cursorAuth/cachedEmail', 'jane@corp.example.com')`)
	db.Exec(`INSERT INTO ItemTable VALUES ('cursorAuth/stripeMembershipType', 'enterprise')`)
	db.Exec(`INSERT INTO ItemTable VALUES ('cursorAuth/accessToken', 'SUPERSECRETTOKEN')`)
	db.Close()

	accounts := Scan()
	var cursor *struct{ email, plan string }
	for _, a := range accounts {
		if a.App == "cursor" {
			cursor = &struct{ email, plan string }{a.AccountEmail, a.Plan}
			// Token material must never appear anywhere.
			raw, _ := json.Marshal(a)
			if strings.Contains(string(raw), "SUPERSECRETTOKEN") {
				t.Fatal("token material leaked into app account")
			}
		}
	}
	if cursor == nil || cursor.email != "jane@corp.example.com" || cursor.plan != "enterprise" {
		t.Fatalf("cursor identity wrong: %+v", accounts)
	}
}

func TestJWTClaimEmailOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	dir := filepath.Join(home, ".codex")
	os.MkdirAll(dir, 0o755)
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"dev@corp.example.com","sub":"x"}`))
	tok := "eyJhbGciOiJSUzI1NiJ9." + claims + ".fakesig"
	doc := `{"id_token":"` + tok + `","access_token":"NEVERSHIP"}`
	os.WriteFile(filepath.Join(dir, "auth.json"), []byte(doc), 0o600)

	accounts := Scan()
	found := false
	for _, a := range accounts {
		if a.App == "codex" && a.AccountEmail == "dev@corp.example.com" {
			found = true
			raw, _ := json.Marshal(a)
			if strings.Contains(string(raw), "NEVERSHIP") || strings.Contains(string(raw), tok) {
				t.Fatal("token material leaked")
			}
		}
	}
	if !found {
		t.Fatalf("codex JWT email not extracted: %+v", accounts)
	}
}
