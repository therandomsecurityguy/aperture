// Package claudedesktop reads Claude Desktop Code-tab metadata, Cowork
// session manifests, and Cowork transcripts/audit logs.
//
// Layout:
//   - claude-code-sessions/<account>/<org>/local_<uuid>.json (also legacy
//     local-agent-mode-sessions/<account>/<org>/): Code-tab metadata shells.
//     Code-tab conversation transcripts live in Claude Code's own
//     ~/.claude/projects store and are handled by the claude-code adapter, so
//     these remain zero-token metadata shells to avoid double-counting.
//   - local-agent-mode-sessions/<account>/<org>/local_<uuid>.json: Cowork
//     manifests. A working directory beside the manifest (named local_<uuid>
//     or the UUID's first eight characters) contains audit.jsonl and/or
//     .claude/projects/<encoded-cwd>/<cliSessionId>.jsonl with sibling
//     <cliSessionId>/subagents/agent-*.jsonl child transcripts. Current and
//     legacy layouts are discovered with bounded, symlink-refusing reads and
//     .zst/.zstd manifest variants.
//
// Cowork transcripts use Claude Code-compatible JSONL: user text/tool_result
// lines, assistant text/thinking/tool_use lines with Anthropic usage, and
// toolUseResult envelopes (Bash code/interrupted/durationMs, Agent
// agentId/totalDurationMs, etc.). Streaming assistant chunks share a message
// id/request id and are deduplicated with fullest-call semantics; tool calls
// become classified actions with native IDs and safe scalar inputs (never
// file contents, edit hunks, tool output, or subagent prompts) and
// tool_result blocks pair results with explicit exit codes/durations or
// derived call-to-result durations. Bash outcomes preserve structured `code`
// and text exit-code fallback, foreground success 0, errored/denied results 1,
// and background/timeout/signal/interrupted acknowledgements invent no exit
// code. Sidechain lines in the main transcript are excluded; separate
// subagent files become child sessions with ParentSessionId/SubAgentId and
// their prompts are never scanned.
//
// When no usable transcript exists, audit.jsonl is parsed as a fallback
// (lines are Agent SDK-shaped with _audit_timestamp; synthetic/replay lines
// excluded). Audit result usage is an aggregate session_rollup fallback only
// when the transcript produced no per-message usage turns (never double
// counted). Manifest-only Cowork sessions and Code-tab metadata remain
// zero-token session_rollup shells; Code-tab manifests are not prompt-scanned
// because their transcripts are covered by the claude-code adapter.
//
// Prompt-secret scanning is limited to genuine human user text in root
// Cowork sessions: main transcript user text blocks (with complete
// <system-reminder> blocks and local-command wrappers stripped, and
// command/interrupted/task-notification/synthetic prefixes excluded) and the
// manifest initialMessage. Images, assistant text/thinking, tool arguments
// (file contents, edit hunks, MCP arguments, subagent prompts), tool results
// and toolUseResult stdout/stderr, system/init/progress/file-history snapshot
// lines, audit result/summary text, sidechain/subagent prompts, and raw
// JSONL/DB payloads are never prompt-scanned or emitted as prompt text.
// Malformed manifests/JSONL/usage/records, compressed/read failures,
// symlink/non-regular refusals, and parse limits emit content-free
// diagnostics.
package claudedesktop

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

const (
	slug       = "claude-desktop"
	coworkSlug = "claude-cowork"
)

const (
	maxManifestFiles   = 2000
	maxSessions        = 500
	maxManifestBytes   = 8 * 1024 * 1024
	maxTranscriptLines = 50000
	maxProjectFiles    = 5000
	maxProjectDepth    = 4
	maxManifestDepth   = 3
	maxTurns           = 2000
	maxActions         = 5000
	maxCallsPerMessage = 100
	maxDurationMS      = 31_536_000_000
	maxExitCodeMatches = 64
)

var claudeExitCodeRe = regexp.MustCompile(`(?i)(?:exit code|exit status|exited with (?:exit )?(?:code|status)|exited with (?:non-zero )?status(?: code)?|command exited with (?:exit )?(?:code|status))\s*[:=]?\s*(-?\d+)`)

// Adapter implements sources.Adapter.
type Adapter struct{}

func (Adapter) Slug() string { return slug }

func (Adapter) Discover() bool {
	for _, bundle := range []string{"claude-desktop.sessions", "claude-cowork.sessions"} {
		for _, dir := range paths.ResolveAll(bundle) {
			info, err := os.Lstat(dir)
			if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				return true
			}
		}
	}
	return false
}

type manifestRoot struct {
	path string
}

type sessionMeta struct {
	SessionID      string
	CLISessionID   string
	Cwd            string
	ProcessName    string
	VMProcessName  string
	Model          string
	InitialMessage string
	SystemPrompt   string
	Branch         string
	HostLoopMode   bool
	CreatedAt      int64
	LastActivityAt int64
}

func (m sessionMeta) isCowork() bool {
	return m.VMProcessName != "" || m.ProcessName != "" ||
		m.InitialMessage != "" || m.SystemPrompt != "" || m.HostLoopMode ||
		strings.HasPrefix(m.Cwd, "/sessions/")
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var roots []manifestRoot
	seenRoots := map[string]bool{}
	for _, dir := range paths.ResolveAll("claude-desktop.sessions") {
		if !seenRoots[dir] {
			seenRoots[dir] = true
			roots = append(roots, manifestRoot{path: dir})
		}
	}
	for _, dir := range paths.ResolveAll("claude-cowork.sessions") {
		if !seenRoots[dir] {
			seenRoots[dir] = true
			roots = append(roots, manifestRoot{path: dir})
		}
	}
	var out []contract.Session
	seenSessions := map[string]bool{}
	manifestsSeen := 0
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}
	for _, root := range roots {
		info, err := os.Lstat(root.path)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Claude desktop root could not be inspected")
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-desktop-artifact", 1, "symlinked or non-regular Claude desktop root refused")
			continue
		}
		files := listManifestFiles(root.path, diag)
		sort.Strings(files)
		for _, manifestPath := range files {
			if manifestsSeen >= maxManifestFiles {
				reportLimit("additional Claude desktop session manifests skipped")
				return out, nil
			}
			manifestsSeen++
			sessions := scanManifest(manifestPath, opts, diag)
			for i := range sessions {
				sess := &sessions[i]
				if beforeSince(sess, opts.SinceMillis) {
					continue
				}
				if seenSessions[sess.SessionID] {
					continue
				}
				seenSessions[sess.SessionID] = true
				out = append(out, *sess)
				if len(out) >= maxSessions {
					reportLimit("additional Claude desktop sessions skipped")
					return out, nil
				}
			}
		}
	}
	return out, nil
}

// ── manifest discovery/parsing ──────────────────────────────────────

func isCompressedName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd")
}

func trimJSONSuffix(name string) string {
	lower := strings.ToLower(name)
	for _, suffix := range []string{".json.zstd", ".json.zst", ".json"} {
		if strings.HasSuffix(lower, suffix) {
			return name[:len(name)-len(suffix)]
		}
	}
	return name
}

func isManifestName(name string) bool {
	if strings.HasPrefix(name, ".") {
		return false
	}
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".json") && !strings.HasSuffix(lower, ".json.zst") && !strings.HasSuffix(lower, ".json.zstd") {
		return false
	}
	switch lower {
	case "cowork_account_settings.json", "plan-usage-history.json":
		return false
	}
	return true
}

func skipManifestDir(name string) bool {
	switch name {
	case ".claude", ".git", "uploads", "outputs", "memory", "spaces", "cowork_plugins", "node_modules":
		return true
	}
	return false
}

func listManifestFiles(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if len(out) >= maxManifestFiles || depth > maxManifestDepth {
			if len(out) >= maxManifestFiles && !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional Claude desktop manifests skipped")
			}
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Claude desktop directory could not be read")
			return
		}
		for _, entry := range entries {
			if len(out) >= maxManifestFiles {
				if !limitReported {
					limitReported = true
					diag.AddCount("parse-limit-reached", 1, "additional Claude desktop manifests skipped")
				}
				return
			}
			name := entry.Name()
			path := filepath.Join(dir, name)
			info, err := os.Lstat(path)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Claude desktop manifest entry could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-desktop-artifact", 1, "symlinked Claude desktop artifact refused")
				continue
			}
			if info.IsDir() {
				if skipManifestDir(name) {
					continue
				}
				walk(path, depth+1)
				continue
			}
			if !info.Mode().IsRegular() || !isManifestName(name) {
				continue
			}
			out = append(out, path)
		}
	}
	walk(root, 1)
	return out
}

func readJSONFile(path string, diag *sources.Diagnostics) (map[string]any, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Claude desktop artifact could not be inspected")
		}
		return nil, false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-desktop-artifact", 1, "symlinked or non-regular Claude desktop artifact refused")
		return nil, false
	}
	data, err := sources.ReadFileBounded(path, maxManifestBytes)
	if err != nil {
		if isCompressedName(path) {
			diag.AddCount("zstd-decode-failed", 1, "compressed Claude desktop manifest skipped")
		} else {
			diag.AddCount("unreadable-file", 1, "Claude desktop manifest unreadable or oversized")
		}
		return nil, false
	}
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		diag.AddCount("malformed-session-json", 1, "Claude desktop session manifest JSON skipped")
		return nil, false
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		diag.AddCount("malformed-session-json", 1, "Claude desktop session manifest shape skipped")
		return nil, false
	}
	return obj, true
}

func manifestString(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func manifestBool(m map[string]any, key string) bool {
	if v, ok := m[key].(bool); ok {
		return v
	}
	return false
}

func manifestMillis(m map[string]any, key string, fallback int64) int64 {
	raw, ok := m[key]
	if !ok || raw == nil {
		return fallback
	}
	n, ok := numericValue(raw)
	if !ok || n <= 0 {
		return fallback
	}
	if n < 100_000_000_000 {
		n *= 1000
	}
	return n
}

func parseManifest(m map[string]any, mtimeMS int64) (sessionMeta, bool) {
	meta := sessionMeta{
		SessionID:      manifestString(m, "sessionId"),
		CLISessionID:   manifestString(m, "cliSessionId"),
		Cwd:            manifestString(m, "cwd"),
		ProcessName:    manifestString(m, "processName"),
		VMProcessName:  manifestString(m, "vmProcessName"),
		Model:          manifestString(m, "model"),
		InitialMessage: manifestString(m, "initialMessage"),
		SystemPrompt:   manifestString(m, "systemPrompt"),
		Branch:         firstNonEmpty(manifestString(m, "branch"), manifestString(m, "gitBranch")),
		HostLoopMode:   manifestBool(m, "hostLoopMode"),
		CreatedAt:      manifestMillis(m, "createdAt", mtimeMS),
		LastActivityAt: manifestMillis(m, "lastActivityAt", mtimeMS),
	}
	if meta.SessionID == "" {
		return sessionMeta{}, false
	}
	if meta.CreatedAt == 0 {
		meta.CreatedAt = meta.LastActivityAt
	}
	if meta.LastActivityAt == 0 {
		meta.LastActivityAt = meta.CreatedAt
	}
	if meta.CreatedAt == 0 {
		meta.CreatedAt = mtimeMS
	}
	if meta.LastActivityAt == 0 {
		meta.LastActivityAt = meta.CreatedAt
	}
	if meta.LastActivityAt < meta.CreatedAt {
		meta.LastActivityAt = meta.CreatedAt
	}
	return meta, true
}

func scanManifest(path string, opts sources.ScanOpts, diag *sources.Diagnostics) []contract.Session {
	info, err := os.Lstat(path)
	if err != nil {
		diag.AddCount("unreadable-file", 1, "Claude desktop manifest could not be inspected")
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-desktop-artifact", 1, "symlinked or non-regular Claude desktop manifest refused")
		return nil
	}
	mtimeMS := info.ModTime().UnixMilli()
	obj, ok := readJSONFile(path, diag)
	if !ok {
		return nil
	}
	meta, ok := parseManifest(obj, mtimeMS)
	if !ok {
		diag.AddCount("malformed-session-json", 1, "Claude desktop session manifest identity missing")
		return nil
	}
	// Manifests may be mis-copied between the Code and Cowork roots; classify
	// by their Cowork fields (or legacy /sessions cwd), not only the root.
	if meta.isCowork() {
		return scanCowork(path, meta, opts, diag)
	}
	return []contract.Session{buildCodeShell(path, meta, opts)}
}

func buildCodeShell(manifestPath string, meta sessionMeta, opts sources.ScanOpts) contract.Session {
	_ = manifestPath
	attr := opts.Attribution
	attr.ToolSlug = slug
	attr.AgentID = slug + ":default"
	started := msToTS(meta.CreatedAt)
	ended := msToTS(meta.LastActivityAt)
	model := redact.Cap(redact.Text(meta.Model), 200)
	provider := providerForModel(meta.Model)
	return contract.Session{
		SessionID:         sources.SessionID(slug, meta.SessionID),
		ExternalSessionID: redact.Cap(meta.SessionID, 200),
		Attribution:       attr,
		StartedAt:         started,
		EndedAt:           ended,
		GitBranch:         redact.Cap(meta.Branch, 250),
		Turns: []contract.Turn{{
			TurnID:        "session_rollup",
			TS:            ended,
			ModelProvider: provider,
			ModelSlug:     model,
		}},
		Actions: []contract.ActionEvent{},
		Tags:    []string{"surface:desktop"},
	}
}

// ── Cowork working-dir, transcript, and audit discovery ─────────────

func safeDir(path string, diag *sources.Diagnostics) bool {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Claude desktop directory could not be inspected")
		}
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		diag.AddCount("unsafe-desktop-artifact", 1, "symlinked or non-regular Claude desktop directory refused")
		return false
	}
	return true
}

func safeRegularFile(path string, diag *sources.Diagnostics) bool {
	info, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			diag.AddCount("unreadable-file", 1, "Claude desktop artifact could not be inspected")
		}
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		diag.AddCount("unsafe-desktop-artifact", 1, "symlinked or non-regular Claude desktop artifact refused")
		return false
	}
	return true
}

func safeSubdir(root string, parts []string, diag *sources.Diagnostics) (string, bool) {
	path := root
	for _, part := range parts {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if err != nil {
			return "", false
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-desktop-artifact", 1, "symlinked or non-regular Claude desktop directory refused")
			return "", false
		}
	}
	return path, true
}

func findCoworkWorkingDir(manifestPath, sessionID string, diag *sources.Diagnostics) string {
	manifestDir := filepath.Dir(manifestPath)
	var names []string
	seen := map[string]bool{}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || seen[name] {
			return
		}
		seen[name] = true
		names = append(names, name)
	}
	add(sessionID)
	if strings.HasPrefix(sessionID, "local_") {
		rest := strings.TrimPrefix(sessionID, "local_")
		if len(rest) >= 8 {
			add(rest[:8])
		}
	}
	base := trimJSONSuffix(filepath.Base(manifestPath))
	add(base)
	var firstDir string
	for _, name := range names {
		path := filepath.Join(manifestDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-desktop-artifact", 1, "symlinked or non-regular Claude cowork working directory refused")
			continue
		}
		if firstDir == "" {
			firstDir = path
		}
		if _, err := os.Lstat(filepath.Join(path, "audit.jsonl")); err == nil {
			return path
		}
		if info, err := os.Lstat(filepath.Join(path, ".claude")); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return path
		}
	}
	return firstDir
}

func listProjectJSONL(root string, diag *sources.Diagnostics) []string {
	var out []string
	limitReported := false
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > maxProjectDepth || len(out) >= maxProjectFiles {
			if !limitReported {
				limitReported = true
				diag.AddCount("parse-limit-reached", 1, "additional Claude cowork transcript files skipped")
			}
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Claude cowork projects directory could not be read")
			return
		}
		for _, entry := range entries {
			if len(out) >= maxProjectFiles {
				if !limitReported {
					limitReported = true
					diag.AddCount("parse-limit-reached", 1, "additional Claude cowork transcript files skipped")
				}
				return
			}
			name := entry.Name()
			path := filepath.Join(dir, name)
			info, err := os.Lstat(path)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Claude cowork transcript entry could not be inspected")
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				diag.AddCount("unsafe-desktop-artifact", 1, "symlinked Claude cowork transcript artifact refused")
				continue
			}
			if info.IsDir() {
				walk(path, depth+1)
				continue
			}
			if info.Mode().IsRegular() && strings.HasSuffix(strings.ToLower(name), ".jsonl") {
				out = append(out, path)
			}
		}
	}
	walk(root, 1)
	sort.Strings(out)
	return out
}

func findMainTranscript(workingDir, cliSessionID string, diag *sources.Diagnostics) (string, []string) {
	if workingDir == "" {
		return "", nil
	}
	projectsDir, ok := safeSubdir(workingDir, []string{".claude", "projects"}, diag)
	if !ok {
		return "", nil
	}
	files := listProjectJSONL(projectsDir, diag)
	if len(files) == 0 {
		return "", nil
	}
	cliID := filepath.Base(strings.TrimSpace(cliSessionID))
	cliID = strings.TrimSuffix(cliID, ".jsonl")
	if cliID != "" && cliID != "." {
		target := cliID + ".jsonl"
		for _, path := range files {
			if filepath.Base(path) == target {
				return path, files
			}
		}
		return "", files
	}
	if len(files) == 1 {
		return files[0], files
	}
	return "", files
}

func findSubagentFiles(mainPath string, diag *sources.Diagnostics) []string {
	if mainPath == "" {
		return nil
	}
	base := strings.TrimSuffix(mainPath, ".jsonl")
	candidates := []string{
		filepath.Join(base, "subagents"),
		filepath.Join(filepath.Dir(mainPath), "subagents"),
	}
	seenDir := map[string]bool{}
	seenFile := map[string]bool{}
	var out []string
	for _, dir := range candidates {
		if seenDir[dir] {
			continue
		}
		seenDir[dir] = true
		info, err := os.Lstat(dir)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			diag.AddCount("unsafe-desktop-artifact", 1, "symlinked or non-regular Claude cowork subagent directory refused")
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			diag.AddCount("unreadable-file", 1, "Claude cowork subagent directory could not be read")
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(strings.ToLower(name), ".jsonl") {
				continue
			}
			path := filepath.Join(dir, name)
			fileInfo, err := os.Lstat(path)
			if err != nil {
				diag.AddCount("unreadable-file", 1, "Claude cowork subagent transcript could not be inspected")
				continue
			}
			if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
				diag.AddCount("unsafe-desktop-artifact", 1, "symlinked or non-regular Claude cowork subagent transcript refused")
				continue
			}
			if seenFile[path] {
				continue
			}
			seenFile[path] = true
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out
}

func findAuditFile(workingDir string, diag *sources.Diagnostics) string {
	if workingDir == "" {
		return ""
	}
	path := filepath.Join(workingDir, "audit.jsonl")
	if !safeRegularFile(path, diag) {
		return ""
	}
	return path
}

func subAgentIDFromPath(path string) string {
	base := trimJSONSuffix(filepath.Base(path))
	base = strings.TrimSuffix(base, ".jsonl")
	base = strings.TrimPrefix(base, "agent-")
	if strings.TrimSpace(base) == "" {
		return trimJSONSuffix(filepath.Base(path))
	}
	return strings.TrimSpace(base)
}

// ── Cowork session assembly ─────────────────────────────────────────

func scanCowork(manifestPath string, meta sessionMeta, opts sources.ScanOpts, diag *sources.Diagnostics) []contract.Session {
	attr := opts.Attribution
	attr.ToolSlug = coworkSlug
	attr.AgentID = coworkSlug + ":default"
	mainSessionID := sources.SessionID(coworkSlug, meta.SessionID)
	prompts := sources.NewPromptScanner()
	scanClaudeUserText(meta.InitialMessage, prompts)

	workingDir := findCoworkWorkingDir(manifestPath, meta.SessionID, diag)
	mainPath, _ := findMainTranscript(workingDir, meta.CLISessionID, diag)
	auditPath := findAuditFile(workingDir, diag)

	var mainParsed *coworkParsed
	if mainPath != "" && safeRegularFile(mainPath, diag) {
		mainParsed = parseCoworkJSONL(mainPath, parseOpts{
			sessionID:      mainSessionID,
			extID:          meta.SessionID,
			sourcePath:     mainPath,
			attr:           attr,
			prompts:        prompts,
			promptEligible: true,
			fallbackTS:     msToTS(meta.LastActivityAt),
			diag:           diag,
		})
		if mainParsed != nil && !mainParsed.sawContent && len(mainParsed.actions) == 0 && len(mainParsed.turns) == 0 {
			mainParsed = nil
		}
	}
	var auditParsed *coworkParsed
	if auditPath != "" && safeRegularFile(auditPath, diag) &&
		(mainParsed == nil || (!mainParsed.sawContent && len(mainParsed.actions) == 0 && len(mainParsed.turns) == 0)) {
		auditParsed = parseCoworkJSONL(auditPath, parseOpts{
			sessionID:      mainSessionID,
			extID:          meta.SessionID,
			sourcePath:     auditPath,
			attr:           attr,
			prompts:        prompts,
			promptEligible: true,
			audit:          true,
			fallbackTS:     msToTS(meta.LastActivityAt),
			diag:           diag,
		})
		if auditParsed != nil && (auditParsed.sawContent || len(auditParsed.actions) > 0 || len(auditParsed.turns) > 0) {
			mainParsed = auditParsed
		}
	}
	aggregateUsage := coworkUsage{}
	aggregatePresent := false
	aggregateModel := ""
	if auditParsed != nil {
		aggregateUsage = auditParsed.auditUsage
		aggregatePresent = auditParsed.auditUsagePresent
		aggregateModel = auditParsed.auditUsageModel
	}
	if auditPath != "" && auditParsed == nil && safeRegularFile(auditPath, diag) &&
		(mainParsed == nil || len(mainParsed.turns) == 0) {
		aggregateUsage, aggregateModel, aggregatePresent = parseAuditUsageOnly(auditPath, diag)
	}

	startMS, endMS := meta.CreatedAt, meta.LastActivityAt
	if mainParsed != nil {
		if mainParsed.minMS > 0 && (startMS == 0 || mainParsed.minMS < startMS) {
			startMS = mainParsed.minMS
		}
		if mainParsed.maxMS > endMS {
			endMS = mainParsed.maxMS
		}
	}
	if startMS == 0 {
		startMS = endMS
	}
	if endMS < startMS {
		endMS = startMS
	}
	startedTS := msToTS(startMS)
	endedTS := msToTS(endMS)

	var actions []contract.ActionEvent
	toolCalls := 0
	var parsedTurns []contract.Turn
	modelUsed := meta.Model
	if mainParsed != nil {
		actions = mainParsed.actions
		toolCalls = mainParsed.toolCalls
		parsedTurns = mainParsed.turns
		if mainParsed.modelUsed != "" {
			modelUsed = mainParsed.modelUsed
		}
	}
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	turns := parsedTurns
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedTS,
			ModelProvider: providerForModel(modelUsed),
			ModelSlug:     redact.Cap(redact.Text(modelUsed), 200),
		}
		if aggregatePresent && aggregateUsage.any() {
			rollup.InputTokens = aggregateUsage.input
			rollup.OutputTokens = aggregateUsage.output
			rollup.CacheReadTokens = aggregateUsage.cacheRead
			rollup.CacheWriteTokens = aggregateUsage.cacheWrite
			if aggregateModel != "" {
				rollup.ModelProvider = providerForModel(aggregateModel)
				rollup.ModelSlug = redact.Cap(redact.Text(aggregateModel), 200)
			}
		}
		if toolCalls > 0 {
			tc := toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}
	main := contract.Session{
		SessionID:         mainSessionID,
		ExternalSessionID: redact.Cap(meta.SessionID, 200),
		Attribution:       attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
		Tags:              []string{"surface:desktop"},
	}
	sessions := []contract.Session{main}

	for _, subPath := range findSubagentFiles(mainPath, diag) {
		if !safeRegularFile(subPath, diag) {
			continue
		}
		agentID := subAgentIDFromPath(subPath)
		if agentID == "" {
			continue
		}
		extID := meta.SessionID + ":subagent:" + agentID
		childSessionID := sources.SessionID(coworkSlug, extID)
		child := parseCoworkJSONL(subPath, parseOpts{
			sessionID:      childSessionID,
			extID:          extID,
			sourcePath:     subPath,
			attr:           attr,
			child:          true,
			subAgentID:     agentID,
			promptEligible: false,
			fallbackTS:     endedTS,
			diag:           diag,
		})
		if child == nil || (!child.sawContent && len(child.actions) == 0 && len(child.turns) == 0) {
			continue
		}
		childStart, childEnd := startMS, endMS
		if child.minMS > 0 && child.minMS < childStart {
			childStart = child.minMS
		}
		if child.maxMS > childEnd {
			childEnd = child.maxMS
		}
		if childEnd < childStart {
			childEnd = childStart
		}
		childTurns := child.turns
		childActions := child.actions
		if childActions == nil {
			childActions = []contract.ActionEvent{}
		}
		if len(childTurns) == 0 {
			childModel := child.modelUsed
			if childModel == "" {
				childModel = meta.Model
			}
			rollup := contract.Turn{
				TurnID:        "session_rollup",
				TS:            msToTS(childEnd),
				ModelProvider: providerForModel(childModel),
				ModelSlug:     redact.Cap(redact.Text(childModel), 200),
			}
			if child.toolCalls > 0 {
				tc := child.toolCalls
				rollup.ToolCallCount = &tc
			}
			childTurns = []contract.Turn{rollup}
		}
		if len(childTurns) > maxTurns {
			childTurns = childTurns[:maxTurns]
		}
		sessions = append(sessions, contract.Session{
			SessionID:         childSessionID,
			ExternalSessionID: redact.Cap(extID, 200),
			Attribution:       attr,
			StartedAt:         msToTS(childStart),
			EndedAt:           msToTS(childEnd),
			ParentSessionID:   mainSessionID,
			SubAgentID:        redact.Cap(agentID, 200),
			Turns:             childTurns,
			Actions:           childActions,
			Tags:              []string{"surface:desktop"},
		})
	}
	return sessions
}

// ── transcript / audit JSONL parser ─────────────────────────────────

type parseOpts struct {
	sessionID      string
	extID          string
	sourcePath     string
	attr           contract.Attribution
	prompts        *sources.PromptScanner
	promptEligible bool
	child          bool
	subAgentID     string
	audit          bool
	fallbackTS     string
	diag           *sources.Diagnostics
}

type coworkUsage struct {
	input      int64
	output     int64
	cacheRead  int64
	cacheWrite int64
}

func (u coworkUsage) any() bool {
	return u.input > 0 || u.output > 0 || u.cacheRead > 0 || u.cacheWrite > 0
}

type coworkCall struct {
	id   string
	name string
	args map[string]any
}

type coworkTurnEntry struct {
	key          string
	ts           string
	tsMS         int64
	hasTS        bool
	model        string
	provider     string
	usage        coworkUsage
	usagePresent bool
	callIDs      map[string]bool
}

type coworkCallMeta struct {
	tool        string
	kind        string
	class       string
	callID      string
	tsMS        int64
	hasTS       bool
	background  bool
	actionIndex int
}

type coworkResultSpec struct {
	callID           string
	isError          bool
	content          string
	explicitExit     *int
	explicitDuration *int64
	status           string
	interrupted      bool
	ts               string
	tsMS             int64
	hasTS            bool
}

type coworkParsed struct {
	turns             []contract.Turn
	actions           []contract.ActionEvent
	hits              []contract.PromptSecretHit
	sawContent        bool
	minMS             int64
	maxMS             int64
	toolCalls         int
	modelUsed         string
	auditUsage        coworkUsage
	auditUsagePresent bool
	auditUsageModel   string
}

type coworkParser struct {
	sessionID      string
	extID          string
	sourcePath     string
	subAgentID     string
	child          bool
	audit          bool
	promptEligible bool
	fallbackTS     string
	diag           *sources.Diagnostics
	prompts        *sources.PromptScanner

	builder    *coworkActionBuilder
	entries    map[string]*coworkTurnEntry
	order      []string
	turns      []contract.Turn
	limitDiag  bool
	minMS      int64
	maxMS      int64
	lineCount  int
	sawContent bool
	modelUsed  string

	auditUsage        coworkUsage
	auditUsagePresent bool
	auditUsageModel   string
}

func parseCoworkJSONL(path string, opts parseOpts) *coworkParsed {
	if opts.prompts == nil {
		opts.prompts = sources.NewPromptScanner()
	}
	p := &coworkParser{
		sessionID:      opts.sessionID,
		extID:          opts.extID,
		sourcePath:     opts.sourcePath,
		subAgentID:     opts.subAgentID,
		child:          opts.child,
		audit:          opts.audit,
		promptEligible: opts.promptEligible,
		fallbackTS:     opts.fallbackTS,
		diag:           opts.diag,
		prompts:        opts.prompts,
		entries:        map[string]*coworkTurnEntry{},
	}
	p.builder = newCoworkActionBuilder(opts.sessionID, opts.sourcePath, opts.subAgentID, p.diag)
	_ = sources.EachLineWithDiagnostics(path, p.diag, func(m map[string]any) bool {
		return p.processLine(m)
	})
	p.finalize()
	actions := p.builder.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &coworkParsed{
		turns:             p.turns,
		actions:           actions,
		hits:              p.prompts.Hits(),
		sawContent:        p.sawContent,
		minMS:             p.minMS,
		maxMS:             p.maxMS,
		toolCalls:         p.builder.toolCalls,
		modelUsed:         p.modelUsed,
		auditUsage:        p.auditUsage,
		auditUsagePresent: p.auditUsagePresent,
		auditUsageModel:   p.auditUsageModel,
	}
}

func parseAuditUsageOnly(path string, diag *sources.Diagnostics) (coworkUsage, string, bool) {
	var usage coworkUsage
	var model string
	present := false
	_ = sources.EachLineWithDiagnostics(path, diag, func(m map[string]any) bool {
		if !strings.EqualFold(strings.TrimSpace(sources.Str(m, "type")), "result") {
			return true
		}
		if u, ok := parseCoworkUsage(sources.Sub(m, "usage"), diag); ok && u.any() {
			usage = u
			present = true
		}
		if model == "" {
			if mu := sources.Sub(m, "modelUsage"); mu != nil {
				keys := make([]string, 0, len(mu))
				for k := range mu {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				if len(keys) > 0 {
					model = keys[0]
				}
			}
		}
		return true
	})
	return usage, model, present
}

func (p *coworkParser) processLine(m map[string]any) bool {
	p.lineCount++
	if p.lineCount > maxTranscriptLines {
		if !p.limitDiag {
			p.limitDiag = true
			p.diag.AddCount("parse-limit-reached", 1, "additional Claude cowork JSONL lines skipped")
		}
		return false
	}
	if boolField(m, "is_replay") || boolField(m, "is_synthetic") || boolField(m, "isSynthetic") {
		return true
	}
	if boolField(m, "isSidechain") && !p.child {
		return true
	}
	lineType := strings.ToLower(strings.TrimSpace(sources.Str(m, "type")))
	if p.audit && lineType == "result" {
		p.parseAuditResultLine(m)
		return true
	}
	if lineType != "user" && lineType != "assistant" {
		return true
	}
	msg := sources.Sub(m, "message")
	if msg == nil {
		if _, ok := m["content"]; ok {
			msg = m
		} else {
			return true
		}
	}
	ts, tsMS, hasTS := parseLineTimestamp(m)
	if ts == "" {
		ts = p.fallbackTS
	}
	if hasTS {
		if p.minMS == 0 || tsMS < p.minMS {
			p.minMS = tsMS
		}
		if tsMS > p.maxMS {
			p.maxMS = tsMS
		}
	}
	switch lineType {
	case "user":
		p.sawContent = true
		p.processUserLine(m, msg, ts, tsMS, hasTS)
	case "assistant":
		p.sawContent = true
		p.processAssistantLine(m, msg, ts, tsMS, hasTS)
	}
	return true
}

func (p *coworkParser) processAssistantLine(line, msg map[string]any, ts string, tsMS int64, hasTS bool) {
	key := firstNonEmpty(
		sources.Str(msg, "id"),
		sources.Str(line, "requestId"),
		sources.Str(line, "request_id"),
		sources.Str(line, "uuid"),
	)
	if key == "" {
		key = fmt.Sprintf("%s:line:%d", p.extID, p.lineCount)
	}
	entry := p.entries[key]
	if entry == nil {
		entry = &coworkTurnEntry{key: key, ts: ts, tsMS: tsMS, hasTS: hasTS, callIDs: map[string]bool{}}
		p.entries[key] = entry
		p.order = append(p.order, key)
	}
	if ts != "" {
		entry.ts = ts
	}
	if hasTS {
		entry.ts = ts
		entry.tsMS = tsMS
		entry.hasTS = true
	}
	if model := strings.TrimSpace(sources.Str(msg, "model")); model != "" {
		entry.model = model
		if p.modelUsed == "" {
			p.modelUsed = model
		}
	}
	if msgID := strings.TrimSpace(sources.Str(msg, "id")); strings.HasPrefix(msgID, "msg_bdrk_") {
		entry.provider = "anthropic-bedrock"
	}
	if usageMap := sources.Sub(msg, "usage"); usageMap != nil {
		usage, _ := parseCoworkUsage(usageMap, p.diag)
		entry.usage = usage
		entry.usagePresent = true
	}
	calls := extractCoworkCalls(msg["content"], p.diag)
	entryCalls := 0
	for _, call := range calls {
		if call.name == "" {
			continue
		}
		entryCalls++
		if entryCalls > maxCallsPerMessage {
			break
		}
		background := isBackgroundCall(call.name, call.args)
		callID := p.builder.addCall(call.id, call.name, call.args, ts, tsMS, hasTS, background)
		if callID != "" {
			entry.callIDs[callID] = true
		}
	}
}

func (p *coworkParser) processUserLine(line, msg map[string]any, ts string, tsMS int64, hasTS bool) {
	promptAllowed := p.promptEligible && p.prompts != nil &&
		!boolField(line, "isMeta") && !boolField(line, "isVisibleInTranscriptOnly")
	content := msg["content"]
	switch c := content.(type) {
	case string:
		if strings.TrimSpace(c) != "" {
			p.sawContent = true
			if promptAllowed {
				scanClaudeUserText(c, p.prompts)
			}
		}
	case []any:
		if len(c) > 0 {
			p.sawContent = true
		}
		var results []map[string]any
		for _, raw := range c {
			switch block := raw.(type) {
			case string:
				if strings.TrimSpace(block) != "" {
					p.sawContent = true
					if promptAllowed {
						scanClaudeUserText(block, p.prompts)
					}
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
				switch typ {
				case "text":
					if text, ok := block["text"].(string); ok && strings.TrimSpace(text) != "" {
						p.sawContent = true
						if promptAllowed {
							scanClaudeUserText(text, p.prompts)
						}
					}
				case "tool_result":
					results = append(results, block)
				}
			}
		}
		for i, block := range results {
			env := toolUseResultForIndex(line["toolUseResult"], i, len(results))
			p.processToolResult(block, env, ts, tsMS, hasTS)
		}
	}
}

func (p *coworkParser) processToolResult(block map[string]any, env any, ts string, tsMS int64, hasTS bool) {
	callID := firstNonEmpty(
		sources.Str(block, "tool_use_id"),
		sources.Str(block, "toolUseId"),
	)
	if callID == "" {
		p.diag.AddCount("malformed-cowork-record", 1, "Claude cowork tool_result without tool_use_id skipped")
		return
	}
	p.sawContent = true
	spec := coworkResultSpec{
		callID:  strings.TrimSpace(callID),
		isError: boolField(block, "is_error") || boolField(block, "isError"),
		content: flattenClaudeText(block["content"]),
		ts:      ts,
		tsMS:    tsMS,
		hasTS:   hasTS,
	}
	if envMap, ok := env.(map[string]any); ok {
		if code, ok := intField(envMap, "code", "exit_code", "exitCode", "exitedCode"); ok && code >= math.MinInt32 && code <= math.MaxInt32 {
			v := int(code)
			spec.explicitExit = &v
		}
		if duration, ok := intField(envMap, "durationMs", "totalDurationMs", "duration_ms", "total_duration_ms"); ok && duration > 0 && duration <= maxDurationMS {
			v := duration
			spec.explicitDuration = &v
		}
		if status, ok := envMap["status"].(string); ok {
			spec.status = strings.ToLower(strings.TrimSpace(status))
		}
		if interrupted, ok := envMap["interrupted"].(bool); ok {
			spec.interrupted = interrupted
		}
	}
	p.builder.addResult(spec)
}

func (p *coworkParser) parseAuditResultLine(m map[string]any) {
	if usageMap := sources.Sub(m, "usage"); usageMap != nil {
		if usage, ok := parseCoworkUsage(usageMap, p.diag); ok && usage.any() {
			p.auditUsage = usage
			p.auditUsagePresent = true
		}
	}
	if p.auditUsageModel == "" {
		if mu := sources.Sub(m, "modelUsage"); mu != nil {
			keys := make([]string, 0, len(mu))
			for k := range mu {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			if len(keys) > 0 {
				p.auditUsageModel = keys[0]
			}
		}
	}
}

func (p *coworkParser) finalize() {
	for _, key := range p.order {
		entry := p.entries[key]
		if !entry.usagePresent || !entry.usage.any() {
			continue
		}
		if len(p.turns) >= maxTurns {
			if !p.limitDiag {
				p.limitDiag = true
				p.diag.AddCount("parse-limit-reached", 1, "additional Claude cowork usage turns skipped")
			}
			continue
		}
		ts := entry.ts
		if ts == "" {
			ts = p.fallbackTS
		}
		model := entry.model
		provider := entry.provider
		if provider == "" {
			provider = providerForModel(model)
		}
		turn := contract.Turn{
			TurnID:           redact.Cap(entry.key, 200),
			TS:               ts,
			ModelProvider:    redact.Cap(redact.Text(provider), 200),
			ModelSlug:        redact.Cap(redact.Text(model), 200),
			InputTokens:      entry.usage.input,
			OutputTokens:     entry.usage.output,
			CacheReadTokens:  entry.usage.cacheRead,
			CacheWriteTokens: entry.usage.cacheWrite,
		}
		if len(entry.callIDs) > 0 {
			tc := len(entry.callIDs)
			turn.ToolCallCount = &tc
		}
		p.turns = append(p.turns, turn)
	}
}

// ── action builder / tool result outcomes ───────────────────────────

type coworkActionBuilder struct {
	sessionID   string
	sourcePath  string
	subAgentID  string
	diag        *sources.Diagnostics
	actions     []contract.ActionEvent
	calls       map[string]coworkCallMeta
	pending     map[string]coworkResultSpec
	resultSeen  map[string]bool
	seq         int
	syntheticID int
	toolCalls   int
	limitDiag   bool
}

func newCoworkActionBuilder(sessionID, sourcePath, subAgentID string, diag *sources.Diagnostics) *coworkActionBuilder {
	return &coworkActionBuilder{
		sessionID:  sessionID,
		sourcePath: sourcePath,
		subAgentID: subAgentID,
		diag:       diag,
		calls:      map[string]coworkCallMeta{},
		pending:    map[string]coworkResultSpec{},
		resultSeen: map[string]bool{},
	}
}

func (b *coworkActionBuilder) sourceRef() *contract.SourceRef {
	if b.sourcePath == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *coworkActionBuilder) canEmit() bool {
	if len(b.actions) < maxActions {
		return true
	}
	if !b.limitDiag {
		b.limitDiag = true
		b.diag.AddCount("parse-limit-reached", 1, "additional Claude cowork actions skipped")
	}
	return false
}

func (b *coworkActionBuilder) addCall(id, name string, args map[string]any, ts string, tsMS int64, hasTS, background bool) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	callID := strings.TrimSpace(id)
	if callID == "" {
		b.syntheticID++
		callID = "claude-cowork:call:" + strconv.Itoa(b.syntheticID)
	}
	key := strings.ToLower(callID)
	normalized := normalizeClaudeToolName(name)
	input := claudeToolInput(name, args)
	kind, class, redactedInput, signals := sources.Classify(normalized, input)
	toolName := redact.Cap(redact.Text(name), 200)
	capCallID := redact.Cap(redact.Text(callID), 200)
	if existing, ok := b.calls[key]; ok {
		existing.tool = toolName
		existing.kind = kind
		existing.class = class
		existing.background = background
		if hasTS {
			existing.tsMS = tsMS
			existing.hasTS = true
		}
		if existing.actionIndex >= 0 && existing.actionIndex < len(b.actions) {
			a := &b.actions[existing.actionIndex]
			updateActionClassification(a, toolName, kind, class, redactedInput, signals)
			if hasTS && ts != "" {
				a.TS = ts
			}
		}
		b.calls[key] = existing
		return key
	}
	b.toolCalls++
	meta := coworkCallMeta{
		tool: toolName, kind: kind, class: class, callID: capCallID,
		tsMS: tsMS, hasTS: hasTS, background: background, actionIndex: -1,
	}
	b.calls[key] = meta
	if b.canEmit() {
		action := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "cowork", b.seq),
			SessionID:   b.sessionID,
			Seq:         b.seq,
			TS:          ts,
			ToolName:    toolName,
			Kind:        kind,
			ToolClass:   class,
			Input:       redactedInput,
			RiskSignals: signals,
			EventType:   contract.DefaultEventType(kind),
			ToolCallID:  capCallID,
			SourceType:  "artifact",
			Confidence:  "high",
			SourceRef:   b.sourceRef(),
		}
		if b.subAgentID != "" {
			action.SubAgentID = redact.Cap(redact.Text(b.subAgentID), 200)
		}
		if kind == "fetch" {
			action.TargetHost = sources.TargetHost(redactedInput)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			action.TargetPath = sources.TargetPath(redactedInput)
		}
		meta.actionIndex = len(b.actions)
		b.calls[key] = meta
		b.actions = append(b.actions, action)
		b.seq++
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(key, meta, pending)
	}
	return key
}

func updateActionClassification(a *contract.ActionEvent, toolName, kind, class, input string, signals []string) {
	a.ToolName = toolName
	a.Kind = kind
	a.ToolClass = class
	a.Input = input
	a.RiskSignals = signals
	a.EventType = contract.DefaultEventType(kind)
	a.TargetHost = ""
	a.TargetPath = ""
	if kind == "fetch" {
		a.TargetHost = sources.TargetHost(input)
	}
	if kind == "read" || kind == "edit" || kind == "write" {
		a.TargetPath = sources.TargetPath(input)
	}
}

func (b *coworkActionBuilder) addResult(spec coworkResultSpec) {
	callID := strings.TrimSpace(spec.callID)
	if callID == "" {
		return
	}
	key := strings.ToLower(callID)
	if b.resultSeen[key] {
		return
	}
	if meta, ok := b.calls[key]; ok {
		b.emitResult(key, meta, spec)
		return
	}
	if _, exists := b.pending[key]; !exists {
		b.pending[key] = spec
	}
}

func (b *coworkActionBuilder) emitResult(key string, meta coworkCallMeta, spec coworkResultSpec) {
	if b.resultSeen[key] {
		return
	}
	b.resultSeen[key] = true
	if !b.canEmit() {
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	result := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "cowork", b.seq),
		SessionID:  b.sessionID,
		Seq:        b.seq,
		TS:         spec.ts,
		ToolName:   meta.tool,
		Kind:       meta.kind,
		ToolClass:  meta.class,
		EventType:  eventType,
		ToolCallID: meta.callID,
		SourceType: "artifact",
		Confidence: "high",
		SourceRef:  b.sourceRef(),
	}
	if b.subAgentID != "" {
		result.SubAgentID = redact.Cap(redact.Text(b.subAgentID), 200)
	}
	if exit := claudeResultExit(meta, spec); exit != nil {
		v := *exit
		result.ExitCode = &v
	}
	if spec.explicitDuration != nil {
		v := *spec.explicitDuration
		result.DurationMS = &v
	} else if meta.hasTS && spec.hasTS {
		if ms := spec.tsMS - meta.tsMS; ms > 0 && ms <= maxDurationMS {
			v := ms
			result.DurationMS = &v
		}
	}
	b.actions = append(b.actions, result)
	b.seq++
}

func claudeResultExit(meta coworkCallMeta, spec coworkResultSpec) *int {
	statusError := spec.status == "error" || spec.status == "failed" || spec.status == "failure" ||
		spec.status == "denied" || spec.status == "rejected"
	if meta.kind == "bash" {
		if spec.explicitExit != nil {
			v := *spec.explicitExit
			return &v
		}
		if code, ok := claudeLastExitCode(spec.content); ok {
			v := code
			return &v
		}
		if meta.background || spec.interrupted || claudeNoExitStatus(spec.status) ||
			claudeNoExitAcknowledgement(strings.ToLower(spec.content)) {
			return nil
		}
		if spec.isError || statusError {
			v := 1
			return &v
		}
		v := 0
		return &v
	}
	if spec.isError || statusError {
		v := 1
		return &v
	}
	return nil
}

func claudeNoExitStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "running", "background", "backgrounded", "async", "pending",
		"timeout", "timed_out", "timedout", "cancelled", "canceled",
		"interrupted", "signal":
		return true
	}
	return false
}

func claudeLastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := claudeExitCodeRe.FindAllStringSubmatch(text, maxExitCodeMatches)
	if len(matches) == 0 {
		return 0, false
	}
	last := matches[len(matches)-1]
	if len(last) != 2 {
		return 0, false
	}
	code, err := strconv.Atoi(strings.TrimSpace(last[1]))
	if err != nil || code < math.MinInt32 || code > math.MaxInt32 {
		return 0, false
	}
	return code, true
}

func claudeNoExitAcknowledgement(lower string) bool {
	for _, marker := range []string{
		"command running in background",
		"running in background",
		"moved to background",
		"timed out",
		"command timed out",
		"terminated by signal",
		"process terminated by signal",
		"command was interrupted",
		"interrupted",
		"killed",
		"exit code: <undefined",
		"exit code is undefined",
		"exit status is undefined",
		"exit status: unknown",
		"unknown exit code",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// ── prompt gating ───────────────────────────────────────────────────

func stripTagBlocks(text, openTag, closeTag string) string {
	for {
		start := strings.Index(text, openTag)
		if start < 0 {
			return text
		}
		relEnd := strings.Index(text[start:], closeTag)
		if relEnd < 0 {
			return text[:start]
		}
		end := start + relEnd + len(closeTag)
		text = text[:start] + text[end:]
	}
}

func scanClaudeUserText(text string, prompts *sources.PromptScanner) {
	if prompts == nil || strings.TrimSpace(text) == "" {
		return
	}
	cleaned := stripTagBlocks(text, "<system-reminder>", "</system-reminder>")
	cleaned = stripTagBlocks(cleaned, "<local-command-stdout>", "</local-command-stdout>")
	cleaned = stripTagBlocks(cleaned, "<local-command-stderr>", "</local-command-stderr>")
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return
	}
	lower := strings.ToLower(cleaned)
	for _, prefix := range []string{
		"<system-reminder", "<system_reminder", "<command-name>", "<command-message>",
		"<command-args>", "<local-command", "[request interrupted", "[task notification",
		"<task-notification", "<environment_details>", "caveat: the messages below were generated",
	} {
		if strings.HasPrefix(lower, prefix) {
			return
		}
	}
	prompts.ScanText(cleaned)
}

// ── tool extraction/classification ──────────────────────────────────

func extractCoworkCalls(content any, diag *sources.Diagnostics) []coworkCall {
	arr, ok := content.([]any)
	if !ok {
		return nil
	}
	var out []coworkCall
	for _, raw := range arr {
		block, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(sources.Str(block, "type")), "tool_use") {
			continue
		}
		name := strings.TrimSpace(sources.Str(block, "name"))
		if name == "" {
			diag.AddCount("malformed-cowork-record", 1, "Claude cowork tool_use without name skipped")
			continue
		}
		id := strings.TrimSpace(sources.Str(block, "id"))
		var args map[string]any
		if input, exists := block["input"]; exists && input != nil {
			switch v := input.(type) {
			case map[string]any:
				args = v
			case string:
				if strings.TrimSpace(v) != "" {
					if parsed := parseArgs(v); parsed != nil {
						args = parsed
					} else {
						diag.AddCount("malformed-cowork-record", 1, "Claude cowork tool input JSON skipped")
					}
				}
			default:
				diag.AddCount("malformed-cowork-record", 1, "Claude cowork tool input shape skipped")
			}
		}
		out = append(out, coworkCall{id: id, name: name, args: args})
		if len(out) >= maxCallsPerMessage {
			break
		}
	}
	return out
}

func flattenClaudeText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, raw := range x {
			switch item := raw.(type) {
			case string:
				if strings.TrimSpace(item) != "" {
					parts = append(parts, item)
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(item, "type")))
				if typ == "image" || (typ != "" && typ != "text") {
					continue
				}
				if s, ok := item["text"].(string); ok && strings.TrimSpace(s) != "" {
					parts = append(parts, s)
					continue
				}
				if content, ok := item["content"]; ok {
					if s := flattenClaudeText(content); strings.TrimSpace(s) != "" {
						parts = append(parts, s)
					}
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		typ := strings.ToLower(strings.TrimSpace(sources.Str(x, "type")))
		if typ == "image" || (typ != "" && typ != "text") {
			return ""
		}
		if s, ok := x["text"].(string); ok {
			return s
		}
		if content, ok := x["content"]; ok {
			return flattenClaudeText(content)
		}
	}
	return ""
}

func toolUseResultForIndex(v any, index, total int) any {
	switch t := v.(type) {
	case map[string]any:
		if total == 1 {
			return t
		}
		return nil
	case []any:
		if index >= 0 && index < len(t) {
			return t[index]
		}
	}
	return nil
}

func normalizeClaudeToolName(name string) string {
	raw := strings.TrimSpace(name)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "mcp__") {
		return raw
	}
	if strings.HasPrefix(lower, "mcp_") {
		return "mcp__" + raw
	}
	switch lower {
	case "bash", "execute", "shell", "terminal", "killbash", "bashoutput":
		return "Bash"
	case "read", "read_file":
		return "Read"
	case "write", "write_file", "create":
		return "Write"
	case "edit", "multiedit", "notebookedit", "edit_file", "search_replace", "replace":
		return "Edit"
	case "grep", "search":
		return "Grep"
	case "glob", "ls", "list", "list_files":
		return "Glob"
	case "webfetch", "fetch":
		return "FetchURL"
	case "websearch", "web_search", "search_web":
		return "Search"
	case "task", "agent", "subagent", "spawn_agent":
		return "Subagent"
	default:
		return raw
	}
}

var claudeSafeInputKeys = []string{
	"command", "cmd", "file_path", "filePath", "notebook_path", "path", "url", "uri",
	"query", "pattern", "regex", "glob", "description", "subagent_type", "subagentType",
	"question", "title", "name", "id", "shell_id", "bash_id", "task_id", "taskId",
	"skill", "mode", "cwd", "artifact_id",
}

func claudeToolInput(rawName string, args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := claudeScalarString(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(rawName)) {
	case "bash", "execute", "shell", "terminal":
		return get("command", "cmd")
	case "read", "write", "edit", "multiedit", "notebookedit", "read_file", "write_file", "edit_file", "search_replace", "create":
		return get("file_path", "notebook_path", "path")
	case "grep", "search":
		return get("pattern", "regex", "query", "path")
	case "glob", "ls", "list", "list_files":
		return get("pattern", "glob", "path", "directory")
	case "webfetch", "fetch":
		return get("url", "uri")
	case "websearch", "web_search", "search_web":
		return get("query")
	case "task", "agent", "subagent", "spawn_agent":
		// Never emit the subagent prompt.
		return get("description", "subagent_type", "subagentType", "name")
	case "askuserquestion":
		if questions, ok := args["questions"].([]any); ok {
			for _, raw := range questions {
				if q, ok := raw.(map[string]any); ok {
					if question, ok := q["question"].(string); ok && strings.TrimSpace(question) != "" {
						return question
					}
				}
			}
		}
		return get("question")
	case "bashoutput", "killbash", "kill_shell", "taskoutput":
		return get("shell_id", "bash_id", "task_id", "taskId", "id")
	case "skill":
		return get("skill", "name", "command")
	case "slashcommand":
		return get("command")
	default:
		for _, key := range claudeSafeInputKeys {
			if s := claudeScalarString(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
}

func claudeScalarString(v any) string {
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case float64:
		if math.IsNaN(s) || math.IsInf(s, 0) || s != math.Trunc(s) {
			return ""
		}
		return strconv.FormatInt(int64(s), 10)
	case int:
		return strconv.Itoa(s)
	case int64:
		return strconv.FormatInt(s, 10)
	case json.Number:
		return strings.TrimSpace(string(s))
	}
	return ""
}

func isBackgroundCall(name string, args map[string]any) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower != "bash" && !strings.Contains(lower, "bash") && lower != "execute" && lower != "shell" && lower != "terminal" {
		return false
	}
	if b, ok := args["run_in_background"].(bool); ok && b {
		return true
	}
	if b, ok := args["runInBackground"].(bool); ok && b {
		return true
	}
	return false
}

func parseArgs(v any) map[string]any {
	switch a := v.(type) {
	case map[string]any:
		return a
	case string:
		raw := strings.TrimSpace(a)
		if raw == "" {
			return nil
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if m, ok := parsed.(map[string]any); ok {
				return m
			}
		}
	}
	return nil
}

// ── helpers ─────────────────────────────────────────────────────────

func parseCoworkUsage(m map[string]any, diag *sources.Diagnostics) (coworkUsage, bool) {
	if m == nil {
		return coworkUsage{}, false
	}
	var u coworkUsage
	valid := true
	read := func(keys ...string) int64 {
		for _, key := range keys {
			raw, ok := m[key]
			if !ok || raw == nil {
				continue
			}
			n, ok := numericValue(raw)
			if !ok || n < 0 {
				diag.AddCount("malformed-cowork-usage", 1, "Claude cowork usage token field skipped")
				valid = false
				return 0
			}
			return n
		}
		return 0
	}
	u.input = read("input_tokens", "inputTokens")
	u.output = read("output_tokens", "outputTokens")
	u.cacheRead = read("cache_read_input_tokens", "cacheReadInputTokens", "cache_read_tokens", "cacheReadTokens")
	u.cacheWrite = read("cache_creation_input_tokens", "cacheCreationInputTokens", "cache_write_tokens", "cacheWriteTokens")
	return u, valid
}

func parseLineTimestamp(m map[string]any) (string, int64, bool) {
	for _, key := range []string{"timestamp", "_audit_timestamp"} {
		raw, ok := m[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case string:
			s := strings.TrimSpace(v)
			if s == "" {
				continue
			}
			tm, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				tm, err = time.Parse(time.RFC3339, s)
			}
			if err == nil {
				return tm.UTC().Format(time.RFC3339), tm.UnixMilli(), true
			}
		default:
			if n, ok := numericValue(raw); ok && n > 0 {
				if n < 100_000_000_000 {
					n *= 1000
				}
				return msToTS(n), n, true
			}
		}
	}
	return "", 0, false
}

func numericValue(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < math.MinInt64 || n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case int:
		return int64(n), true
	case int64:
		return n, true
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		i, err := strconv.ParseInt(s, 10, 64)
		return i, err == nil
	}
	return 0, false
}

func intField(m map[string]any, keys ...string) (int64, bool) {
	for _, key := range keys {
		if raw, ok := m[key]; ok && raw != nil {
			if n, ok := numericValue(raw); ok {
				return n, true
			}
		}
	}
	return 0, false
}

func boolField(m map[string]any, key string) bool {
	if b, ok := m[key].(bool); ok {
		return b
	}
	return false
}

func providerForModel(model string) string {
	lower := strings.ToLower(strings.TrimSpace(model))
	if lower == "" {
		return ""
	}
	if i := strings.Index(lower, "/"); i > 0 {
		prefix := lower[:i]
		switch prefix {
		case "anthropic", "openai", "google", "google-vertex", "bedrock", "anthropic-bedrock":
			return prefix
		}
		lower = lower[i+1:]
	}
	switch {
	case strings.Contains(lower, "claude"):
		return "anthropic"
	case strings.HasPrefix(lower, "gpt"), strings.HasPrefix(lower, "o1"),
		strings.HasPrefix(lower, "o3"), strings.HasPrefix(lower, "o4"):
		return "openai"
	case strings.Contains(lower, "gemini"):
		return "google"
	case strings.Contains(lower, "grok"):
		return "xai"
	case strings.Contains(lower, "deepseek"):
		return "deepseek"
	case strings.Contains(lower, "qwen"):
		return "alibaba"
	case strings.Contains(lower, "llama"):
		return "meta"
	}
	return ""
}

func msToTS(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 {
		return false
	}
	ts := sess.EndedAt
	if ts == "" {
		ts = sess.StartedAt
	}
	tm, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return false
	}
	return tm.UnixMilli() < sinceMillis
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
