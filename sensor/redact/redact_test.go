package redact

import (
	"strings"
	"testing"
)

func TestScanDetectsCatalogShapes(t *testing.T) {
	cases := map[string]string{
		"anthropic_api_key":       "sk-ant-api03-" + strings.Repeat("a", 40),
		"github_pat":              "ghp_" + strings.Repeat("B", 36),
		"github_fine_grained_pat": "github_pat_" + strings.Repeat("c", 50),
		"aws_access_key_id":       "AKIAIOSFODNN7EXAMPLE",
		"slack_token":             "xoxb-123456789012-abcdef",
		"gitlab_pat":              "glpat-" + strings.Repeat("d", 24),
		"google_api_key":          "AIza" + strings.Repeat("E", 35),
		"huggingface_token":       "hf_" + strings.Repeat("f", 34),
		"stripe_live_key":         "sk_live_" + strings.Repeat("g", 28),
		"postgres_uri":            "postgres://user:pass123456@db.example.com/app",
		"generic_credential":      `api_key = "abcdef0123456789ABCDEF"`,
	}
	for want, sample := range cases {
		hits := Scan("prefix "+sample+" suffix", 0)
		found := false
		for _, h := range hits {
			if h.Pattern == want {
				found = true
				if !strings.Contains(h.Redacted, "…") {
					t.Fatalf("%s: redaction must carry the mask marker", want)
				}
				if strings.Contains(h.Redacted, sample) {
					t.Fatalf("%s: raw secret leaked into evidence", want)
				}
			}
		}
		if !found {
			t.Fatalf("%s not detected in %q (hits: %+v)", want, sample, hits)
		}
	}
}

func TestScanQuietOnProse(t *testing.T) {
	prose := "the token bucket algorithm refills tokens at a fixed rate; password policies matter"
	if hits := Scan(prose, 0); len(hits) != 0 {
		t.Fatalf("prose must not trigger: %+v", hits)
	}
}

func TestTextRedacts(t *testing.T) {
	secret := "ghp_" + strings.Repeat("Z", 36)
	out := Text("run: export GH_TOKEN=" + secret + " && go test")
	if strings.Contains(out, secret) {
		t.Fatal("raw secret survived Text()")
	}
	if !strings.Contains(out, "…") {
		t.Fatal("masked form missing")
	}
}

func TestMaskBounds(t *testing.T) {
	if got := Mask("ab"); got != "…" {
		t.Fatalf("tiny input: %q", got)
	}
	if got := Mask("abcdefgh"); got != "ab…gh" {
		t.Fatalf("short input: %q", got)
	}
}

func TestCapRuneBoundary(t *testing.T) {
	s := strings.Repeat("é", 300) // 600 bytes
	got := Cap(s, 500)
	if len(got) > 500 {
		t.Fatal("cap exceeded")
	}
	if !strings.HasPrefix(s, got) || len(got)%2 != 0 {
		t.Fatal("cap must land on a rune boundary")
	}
}
