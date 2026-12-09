// Prompt secret scanning: user-message text is scanned IN MEMORY with
// the redact catalog before the adapter discards it. Only pattern +
// masked excerpt leave the device — prompt text never ships (privacy
// invariant). Shared by all adapters that read user messages.
package sources

import (
	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/redact"
)

// PromptScanner accumulates deduped, bounded prompt-secret hits for one
// session. Safe to call on every user message; the text is never stored.
type PromptScanner struct {
	hits []contract.PromptSecretHit
	seen map[string]bool
}

func NewPromptScanner() *PromptScanner {
	return &PromptScanner{seen: map[string]bool{}}
}

// ScanText scans one user message in memory. Bounded to 10 hits/session.
func (p *PromptScanner) ScanText(text string) {
	if text == "" || len(p.hits) >= 10 {
		return
	}
	// Bound the scan window: secrets pasted into prompts appear early;
	// scanning megabytes of pasted logs per message is wasteful.
	if len(text) > 64*1024 {
		text = text[:64*1024]
	}
	for _, h := range redact.Scan(text, 10) {
		key := h.Pattern + "|" + h.Redacted
		if p.seen[key] {
			continue
		}
		p.seen[key] = true
		p.hits = append(p.hits, contract.PromptSecretHit{Pattern: h.Pattern, Redacted: h.Redacted})
		if len(p.hits) >= 10 {
			return
		}
	}
}

// Hits returns the accumulated evidence (nil when clean).
func (p *PromptScanner) Hits() []contract.PromptSecretHit {
	return p.hits
}

// ContentText flattens message content (string or [{text}] parts) for
// scanning. Returns "" for non-text shapes.
func ContentText(content any) string {
	switch v := content.(type) {
	case string:
		return v
	case []any:
		var out string
		for _, item := range v {
			if s, ok := item.(string); ok {
				out += s + "\n"
			} else if m, ok := item.(map[string]any); ok {
				if s, ok := m["text"].(string); ok {
					out += s + "\n"
				}
			}
		}
		return out
	default:
		return ""
	}
}
