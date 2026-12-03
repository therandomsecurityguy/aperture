// Package paths is Aperture's on-device source path registry — the single
// source of truth for the files the sensor knows how to read, covering
// macOS, Linux, and Windows.
//
// Each bundle lists OS-specific candidate paths; adapters probe every
// existing candidate (multi-install machines hold several stores).
// Templates use {home}, {appsup}, {localappdata}, {appdata}, {caches} and
// env-var overrides like {env:GEMINI_CLI_HOME|~/.gemini}.
package paths

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// OS names are the registry keys.
type OS string

const (
	Darwin OS = "darwin"
	Linux  OS = "linux"
	Win32  OS = "win32"
)

// Kind describes what data a path holds.
type Kind string

const (
	JSONLDir  Kind = "jsonl_dir"
	JSONLFile Kind = "jsonl_file"
	SQLiteDB  Kind = "sqlite_db"
	JSONFile  Kind = "json_file"
	TasksDir  Kind = "tasks_dir"
	ConfigDir Kind = "config_dir"
)

// Bundle is one known on-device data source location.
type Bundle struct {
	Slug        string
	Description string
	Kind        Kind
	// FullDiskAccess marks macOS paths behind TCC Full Disk Access.
	FullDiskAccess bool
	// Candidates per OS, in probe order. First existing wins for
	// Resolve; ResolveAll returns every existing candidate.
	Candidates map[OS][]string
}

// CurrentOS maps runtime.GOOS to a registry OS key.
func CurrentOS() OS {
	switch runtime.GOOS {
	case "darwin":
		return Darwin
	case "windows":
		return Win32
	default:
		return Linux
	}
}

// expand resolves {home}/{appsup}/{appdata}/{localappdata}/{caches} and
// {env:VAR|default} templates against the current OS layout.
func expand(tmpl string, o OS) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.Getenv("HOME")
	}
	var appsup, appdata, localappdata, caches string
	switch o {
	case Darwin:
		appsup = filepath.Join(home, "Library", "Application Support")
		caches = filepath.Join(home, "Library", "Caches")
		appdata = appsup
		localappdata = appsup
	case Win32:
		appdata = filepath.Join(home, "AppData", "Roaming")
		localappdata = filepath.Join(home, "AppData", "Local")
		appsup = appdata
		caches = localappdata
	default:
		appsup = filepath.Join(home, ".config")
		appdata = appsup
		localappdata = filepath.Join(home, ".local", "share")
		caches = filepath.Join(home, ".cache")
	}

	s := tmpl
	// {env:VAR|default} — env override with a templated default. The
	// default may itself contain templates, so find the MATCHING brace.
	for {
		i := strings.Index(s, "{env:")
		if i < 0 {
			break
		}
		depth := 1
		j := -1
		for k := i + 5; k < len(s); k++ {
			switch s[k] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					j = k
				}
			}
			if j >= 0 {
				break
			}
		}
		if j < 0 {
			break
		}
		spec := s[i+5 : j]
		name, def, _ := strings.Cut(spec, "|")
		val := strings.TrimSpace(os.Getenv(name))
		if val == "" {
			val = def
		}
		s = s[:i] + val + s[j+1:]
	}
	s = strings.ReplaceAll(s, "{home}", home)
	s = strings.ReplaceAll(s, "{appsup}", appsup)
	s = strings.ReplaceAll(s, "{appdata}", appdata)
	s = strings.ReplaceAll(s, "{localappdata}", localappdata)
	s = strings.ReplaceAll(s, "{caches}", caches)
	// Registry templates always use '/'; convert for Windows regardless
	// of the host OS (tests expand win32 paths on any platform).
	if o == Win32 {
		s = strings.ReplaceAll(s, "/", "\\")
	}
	return s
}

// ResolveAll returns every existing candidate path for a bundle on this OS.
// Best-effort and read-only: stat failures are skipped, never fatal.
func ResolveAll(slug string) []string {
	b := Find(slug)
	if b == nil {
		return nil
	}
	o := CurrentOS()
	var out []string
	seen := map[string]bool{}
	for _, tmpl := range b.Candidates[o] {
		p := expand(tmpl, o)
		if seen[p] {
			continue
		}
		seen[p] = true
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Resolve returns the first existing candidate for a bundle, or "".
func Resolve(slug string) string {
	all := ResolveAll(slug)
	if len(all) == 0 {
		return ""
	}
	return all[0]
}

// Find looks up a bundle by slug.
func Find(slug string) *Bundle {
	for i := range KnownPaths {
		if KnownPaths[i].Slug == slug {
			return &KnownPaths[i]
		}
	}
	return nil
}

// Discovered is a bundle that resolved on this machine.
type Discovered struct {
	Bundle   *Bundle
	Resolved string
}

// Discover returns every bundle with at least one existing candidate —
// the sensor's coverage view (and the checkin coverage report).
func Discover() []Discovered {
	var out []Discovered
	seen := map[string]bool{}
	for i := range KnownPaths {
		b := &KnownPaths[i]
		for _, p := range ResolveAll(b.Slug) {
			if seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, Discovered{Bundle: b, Resolved: p})
		}
	}
	return out
}

// ExpandFor exposes template expansion for a specific OS (tests, doctor).
func ExpandFor(tmpl string, o OS) string { return expand(tmpl, o) }
