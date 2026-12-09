// Package redact implements on-device secret detection + redaction.
//
// Privacy contract (docs/HOUSE-RULES.md): raw secrets NEVER ship or
// persist. Detection returns only the pattern name and a masked excerpt
// (`ghp_…a4f2`). All scanning is bounded; parse/read failures are skipped,
// never fatal.
package redact

import (
	"regexp"
	"strings"
)

// Pattern is one credential shape in the catalog.
type Pattern struct {
	Name string
	Re   *regexp.Regexp
}

// catalog is ordered most-specific first; the generic key:value pattern
// is last so labelled secrets other shapes miss still get caught.
var catalog = []Pattern{
	{"anthropic_api_key", regexp.MustCompile(`\bsk-ant-[a-z0-9-]{2,}[A-Za-z0-9_-]{20,}`)},
	{"openai_api_key", regexp.MustCompile(`\bsk-(proj|svcacct|admin)?-?[A-Za-z0-9_-]{24,}`)},
	{"github_pat", regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b`)},
	{"github_fine_grained_pat", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{40,}\b`)},
	{"aws_access_key_id", regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"gitlab_pat", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{35}\b`)},
	{"private_key_block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{"aperture_token", regexp.MustCompile(`\baperture_[A-Za-z0-9]{24,}\b`)},
	{"huggingface_token", regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`)},
	{"stripe_live_key", regexp.MustCompile(`\b(sk|rk)_live_[A-Za-z0-9]{24,}\b`)},
	{"mongodb_uri", regexp.MustCompile(`\bmongodb(?:\+srv)?://[^\s:/@]+:[^\s@]+@[^\s]+`)},
	{"postgres_uri", regexp.MustCompile(`\bpostgres(?:ql)?://[^\s:/@]+:[^\s@]+@[^\s]+`)},
	{"generic_credential", regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b["']?\s*[:=]\s*["']?([A-Za-z0-9/+_-]{16,})["']?`)},
}

// Hit is one detected credential — REDACTED evidence only.
type Hit struct {
	Pattern  string
	Redacted string
}

// Mask renders `ghp_XXXXXXXX…` → `ghp_…a4f2` (first 6 + last 4 chars).
// The ellipsis marker is required by the ingest schema's privacy canary.
func Mask(match string) string {
	s := strings.TrimSpace(match)
	if len(s) <= 12 {
		if len(s) <= 4 {
			return "…"
		}
		return s[:2] + "…" + s[len(s)-2:]
	}
	return s[:6] + "…" + s[len(s)-4:]
}

// Scan finds credential shapes in text, returning bounded redacted hits.
// maxHits caps the result (0 = default 20).
func Scan(text string, maxHits int) []Hit {
	if maxHits <= 0 {
		maxHits = 20
	}
	var hits []Hit
	seen := map[string]bool{}
	for _, p := range catalog {
		for _, m := range p.Re.FindAllString(text, maxHits) {
			red := Mask(m)
			key := p.Name + "|" + red
			if seen[key] {
				continue
			}
			seen[key] = true
			hits = append(hits, Hit{Pattern: p.Name, Redacted: red})
			if len(hits) >= maxHits {
				return hits
			}
		}
	}
	return hits
}

// FirstMatch returns the raw first credential match (for local-only
// vault migration — the caller must never store/log/transmit it).
func FirstMatch(text string) string {
	for _, p := range catalog {
		if m := p.Re.FindString(text); m != "" {
			return m
		}
	}
	return ""
}

// Text replaces every credential-shaped match with its masked form.
// Used for tool-call inputs before they enter the event schema.
func Text(text string) string {
	for _, p := range catalog {
		text = p.Re.ReplaceAllStringFunc(text, Mask)
	}
	return text
}

// Cap bounds a string to n bytes on a rune boundary (schema input ≤500).
func Cap(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Back off to a rune boundary.
	for n > 0 && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n]
}
