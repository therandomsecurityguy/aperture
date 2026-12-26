// Package roofamily reads Cline/Roo/Kilo/Zoo task stores — one parser,
// distinct tool slugs per product. Shared layout: tasks/<id>/ with
// api_conversation_history.json (legacy claude_messages.json),
// ui_messages.json, and history_item.json (plus bounded .zst/.zstd
// variants). Artifacts are read bounded and symlinks/non-regular files are
// refused.
//
// API history uses Anthropic-style content blocks: user text blocks
// (with <environment_details> stripped and <user_message> wrappers
// unwrapped), assistant tool_use blocks, and user tool_result blocks paired
// by tool_use_id. Summaries (isSummary), truncation markers
// (isTruncationMarker), and top-level reasoning messages are excluded.
// Images, reasoning/thinking blocks, assistant text, and tool outputs are
// never prompt-scanned or emitted. Prompt-secret scanning is limited to
// genuine human user text in root tasks (no parentTaskId and no child
// rootTaskId): API user text blocks, <user_message> inside tool_result only
// for paired ask_followup_question/execute_command calls, approval feedback
// JSON ({"status":"approved"|"denied","feedback":...}), root
// history_item.task, UI user_feedback messages, and the UI first say text
// only when no API history exists. Ask-followup questions, environment
// details, images, summaries/truncation markers, reasoning/assistant text,
// tool results/outputs, and subagent prompts are excluded.
//
// Tool calls become classified actions with native call IDs and safe scalar
// inputs (never file contents, edit hunks, patches, tool output, or
// subagent prompts); tool_result blocks pair call/result actions with derived
// call-to-result durations when message timestamps allow. Roo terminal
// results parse "Exit code: N" text fallback, foreground success 0, errored
// results 1, and running/timeout/signal/undefined acknowledgements invent no
// exit code. When API history has no tool actions, UI ask/say command,
// ClineSayTool JSON (ask/say tool), and ask use_mcp_server messages provide
// fallback call-only actions. Usage turns come from UI
// api_req_started/api_req_finished text JSON and legacy direct fields, with
// fresh input max(0, tokensIn-cacheWrites-cacheReads) and apiProtocol
// provider when present; sessions without usage emit a zero-token
// session_rollup with the tool-call count. history_item.json parentTaskId/
// rootTaskId lineage supplies ParentSessionId/SubAgentId for child tasks,
// whose prompts are never scanned. Malformed JSON/messages/usage/history,
// compressed/read failures, symlink refusals, and parse limits emit
// content-free diagnostics.
package roofamily

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/paths"
	"github.com/aperture-security/aperture/sensor/redact"
	"github.com/aperture-security/aperture/sensor/sources"
)

// Spec maps a product to its registry bundles.
type Spec struct {
	Slug    string
	Bundles []string
}

var specs = []Spec{
	{"cline", []string{"cline-ext.tasks"}},
	{"roo", []string{"roo-ext.tasks"}},
	{"cline-standalone", []string{"cline-standalone.tasks"}},
	{"kilo", []string{"kilo-ext.tasks"}},
}

const (
	maxTasks             = 2000
	maxSessions          = 500
	maxMessages          = 20000
	maxActions           = 5000
	maxTurns             = 2000
	maxTaskArtifactBytes = 32 * 1024 * 1024
	maxDurationMS        = 31_536_000_000
	maxLeadingJSONObjs   = 3
)

var rooExitCodeRe = regexp.MustCompile(`(?i)exit code:\s*(-?\d+)`)

// Adapter scans all family products; each emits its own tool slug.
type Adapter struct{}

func (Adapter) Slug() string { return "roo-family" }

func (Adapter) Discover() bool {
	for _, spec := range specs {
		for _, bundle := range spec.Bundles {
			for _, dir := range paths.ResolveAll(bundle) {
				info, err := os.Lstat(dir)
				if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
					return true
				}
			}
		}
	}
	return false
}

type taskArtifact struct {
	path    string
	mtimeMS int64
	found   bool
	refused bool
}

func isCompressedArtifact(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".zst") || strings.HasSuffix(lower, ".zstd")
}

func findTaskArtifact(taskDir string, names []string, diag *sources.Diagnostics) taskArtifact {
	for _, base := range names {
		for _, suffix := range []string{"", ".zst", ".zstd"} {
			path := filepath.Join(taskDir, base+suffix)
			info, err := os.Lstat(path)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				diag.AddCount("unreadable-task-artifact", 1, "Roo-family task artifact could not be inspected")
				return taskArtifact{found: true, refused: true}
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				diag.AddCount("unsafe-task-artifact", 1, "symlinked or non-regular Roo-family task artifact refused")
				return taskArtifact{found: true, refused: true}
			}
			return taskArtifact{path: path, mtimeMS: info.ModTime().UnixMilli(), found: true}
		}
	}
	return taskArtifact{}
}

func readTaskArtifact(art taskArtifact, diag *sources.Diagnostics) ([]byte, bool) {
	if !art.found || art.refused {
		return nil, false
	}
	data, err := sources.ReadFileBounded(art.path, maxTaskArtifactBytes)
	if err != nil {
		if isCompressedArtifact(art.path) {
			diag.AddCount("zstd-decode-failed", 1, "compressed Roo-family task artifact skipped")
		} else {
			diag.AddCount("unreadable-task-artifact", 1, "Roo-family task artifact unreadable or over size limit")
		}
		return nil, false
	}
	return data, true
}

func readJSONArray(art taskArtifact, diag *sources.Diagnostics) ([]any, bool) {
	data, ok := readTaskArtifact(art, diag)
	if !ok {
		return nil, false
	}
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		diag.AddCount("malformed-task-json", 1, "Roo-family task JSON skipped")
		return nil, false
	}
	arr, ok := raw.([]any)
	if !ok {
		diag.AddCount("malformed-task-json", 1, "Roo-family task JSON is not an array")
		return nil, false
	}
	return arr, true
}

func readJSONObject(art taskArtifact, diag *sources.Diagnostics, malformedKind, malformedMsg string) (map[string]any, bool) {
	data, ok := readTaskArtifact(art, diag)
	if !ok {
		return nil, false
	}
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		diag.AddCount(malformedKind, 1, malformedMsg)
		return nil, false
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		diag.AddCount(malformedKind, 1, malformedMsg)
		return nil, false
	}
	return obj, true
}

func (Adapter) Scan(opts sources.ScanOpts) ([]contract.Session, error) {
	diag := opts.Diagnostics
	var out []contract.Session
	seen := map[string]bool{}
	tasksSeen := 0
	limitReported := false
	reportLimit := func(msg string) {
		if limitReported {
			return
		}
		limitReported = true
		diag.AddCount("parse-limit-reached", 1, msg)
	}
	for _, spec := range specs {
		attr := opts.Attribution
		attr.ToolSlug = spec.Slug
		attr.AgentID = spec.Slug + ":default"
		for _, bundle := range spec.Bundles {
			for _, tasksDir := range paths.ResolveAll(bundle) {
				info, err := os.Lstat(tasksDir)
				if err != nil {
					diag.AddCount("unreadable-task-artifact", 1, "Roo-family tasks directory could not be inspected")
					continue
				}
				if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
					diag.AddCount("unsafe-task-artifact", 1, "symlinked or non-regular Roo-family tasks root refused")
					continue
				}
				entries, err := os.ReadDir(tasksDir)
				if err != nil {
					diag.AddCount("unreadable-task-artifact", 1, "Roo-family tasks directory could not be read")
					continue
				}
				for _, entry := range entries {
					taskDir := filepath.Join(tasksDir, entry.Name())
					taskInfo, err := os.Lstat(taskDir)
					if err != nil {
						diag.AddCount("unreadable-task-artifact", 1, "Roo-family task directory could not be inspected")
						continue
					}
					if taskInfo.Mode()&os.ModeSymlink != 0 {
						diag.AddCount("unsafe-task-artifact", 1, "symlinked Roo-family task directory refused")
						continue
					}
					if !taskInfo.IsDir() {
						continue
					}
					if tasksSeen >= maxTasks {
						reportLimit("additional Roo-family tasks skipped")
						return out, nil
					}
					tasksSeen++
					sess := scanTask(taskDir, entry.Name(), spec.Slug, attr, diag)
					if sess == nil {
						continue
					}
					if beforeSince(sess, opts.SinceMillis) {
						continue
					}
					if seen[sess.SessionID] {
						continue
					}
					seen[sess.SessionID] = true
					out = append(out, *sess)
					if len(out) >= maxSessions {
						reportLimit("additional Roo-family task sessions skipped")
						return out, nil
					}
				}
			}
		}
	}
	return out, nil
}

type taskParser struct {
	taskID         string
	toolSlug       string
	diag           *sources.Diagnostics
	prompts        *sources.PromptScanner
	builder        *actionBuilder
	promptEligible bool
	endedTS        string
	sawContent     bool
	msgSeen        int
	msgLimitDiag   bool
	turnLimitDiag  bool
}

func (p *taskParser) countMessages(n int) bool {
	if p.msgSeen+n <= maxMessages {
		p.msgSeen += n
		return true
	}
	if !p.msgLimitDiag {
		p.msgLimitDiag = true
		p.diag.AddCount("parse-limit-reached", 1, "additional Roo-family messages skipped")
	}
	return false
}

func scanTask(taskDir, taskID, toolSlug string, attr contract.Attribution, diag *sources.Diagnostics) *contract.Session {
	apiArt := findTaskArtifact(taskDir, []string{"api_conversation_history.json", "claude_messages.json"}, diag)
	uiArt := findTaskArtifact(taskDir, []string{"ui_messages.json"}, diag)
	histArt := findTaskArtifact(taskDir, []string{"history_item.json"}, diag)
	if !apiArt.found && !uiArt.found && !histArt.found {
		return nil
	}
	apiRaw, apiLoaded := readJSONArray(apiArt, diag)
	uiRaw, uiLoaded := readJSONArray(uiArt, diag)
	hist, histLoaded := readJSONObject(histArt, diag, "malformed-history-item", "Roo-family history item JSON skipped")

	var (
		parentTaskID string
		rootTaskID   string
		historyTask  string
		historyTS    int64
		hasHistoryTS bool
	)
	if histLoaded {
		parentTaskID = historyStringField(hist, "parentTaskId", diag)
		rootTaskID = historyStringField(hist, "rootTaskId", diag)
		historyTask = historyStringField(hist, "task", diag)
		if v, ok := hist["ts"]; ok && v != nil {
			if ms, valid := rooMillis(v); valid {
				historyTS = ms
				hasHistoryTS = true
			} else {
				diag.AddCount("malformed-history-item", 1, "Roo-family history item timestamp skipped")
			}
		}
	}

	isChild := parentTaskID != "" || (rootTaskID != "" && rootTaskID != taskID)
	parentID := ""
	if parentTaskID != "" && parentTaskID != taskID {
		parentID = parentTaskID
	} else if rootTaskID != "" && rootTaskID != taskID {
		parentID = rootTaskID
	}
	parentSessionID := ""
	if parentID != "" {
		parentSessionID = sources.SessionID(toolSlug, parentID)
	}
	subAgentID := ""
	if isChild {
		subAgentID = redact.Cap(taskID, 200)
	}

	minMS, maxMS := int64(0), int64(0)
	addTS := func(ms int64) {
		if ms <= 0 {
			return
		}
		if minMS == 0 || ms < minMS {
			minMS = ms
		}
		if ms > maxMS {
			maxMS = ms
		}
	}
	for _, raw := range apiRaw {
		if m, ok := raw.(map[string]any); ok {
			if ms, ok := rooMillis(m["ts"]); ok {
				addTS(ms)
			}
		}
	}
	for _, raw := range uiRaw {
		if m, ok := raw.(map[string]any); ok {
			if ms, ok := rooMillis(m["ts"]); ok {
				addTS(ms)
			}
		}
	}
	if hasHistoryTS {
		addTS(historyTS)
	}
	fallbackMS := maxArtifactMtime(apiArt, uiArt, histArt)
	if minMS == 0 {
		minMS = fallbackMS
		maxMS = fallbackMS
	}
	if maxMS == 0 {
		maxMS = minMS
	}
	startedTS := msToTS(minMS)
	endedTS := msToTS(maxMS)

	sessionID := sources.SessionID(toolSlug, taskID)
	prompts := sources.NewPromptScanner()
	builder := newActionBuilder(sessionID, apiArt.path, subAgentID, diag, prompts, !isChild)
	parser := &taskParser{
		taskID:         taskID,
		toolSlug:       toolSlug,
		diag:           diag,
		prompts:        prompts,
		builder:        builder,
		promptEligible: !isChild,
		endedTS:        endedTS,
	}
	if !isChild && historyTask != "" {
		prompts.ScanText(historyTask)
	}
	if historyTask != "" {
		parser.sawContent = true
	}

	apiUsable := apiLoaded && len(apiRaw) > 0
	if apiLoaded {
		parser.processAPI(apiRaw)
	}
	var usageEntries []*rooUsageEntry
	var lastProvider string
	if uiLoaded {
		usageEntries, lastProvider = parser.processUI(uiRaw, apiUsable, uiArt.path)
	}
	turns := parser.buildUsageTurns(usageEntries)
	if !parser.sawContent && builder.toolCalls == 0 && len(turns) == 0 {
		return nil
	}
	if len(turns) == 0 {
		rollup := contract.Turn{
			TurnID:        "session_rollup",
			TS:            endedTS,
			ModelProvider: redact.Cap(redact.Text(strings.ToLower(strings.TrimSpace(lastProvider))), 200),
		}
		if builder.toolCalls > 0 {
			tc := builder.toolCalls
			rollup.ToolCallCount = &tc
		}
		turns = []contract.Turn{rollup}
	}
	if len(turns) > maxTurns {
		turns = turns[:maxTurns]
	}
	actions := builder.actions
	if actions == nil {
		actions = []contract.ActionEvent{}
	}
	return &contract.Session{
		SessionID:         sessionID,
		ExternalSessionID: redact.Cap(taskID, 200),
		Attribution:       attr,
		StartedAt:         startedTS,
		EndedAt:           endedTS,
		ParentSessionID:   parentSessionID,
		SubAgentID:        subAgentID,
		Turns:             turns,
		Actions:           actions,
		PromptSecrets:     prompts.Hits(),
	}
}

func maxArtifactMtime(arts ...taskArtifact) int64 {
	var max int64
	for _, art := range arts {
		if art.mtimeMS > max {
			max = art.mtimeMS
		}
	}
	return max
}

func historyStringField(m map[string]any, key string, diag *sources.Diagnostics) string {
	raw, ok := m[key]
	if !ok || raw == nil {
		return ""
	}
	s, ok := raw.(string)
	if !ok {
		diag.AddCount("malformed-history-item", 1, "Roo-family history item field skipped")
		return ""
	}
	return strings.TrimSpace(s)
}

func msToTS(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func rooMillis(v any) (int64, bool) {
	n, ok := rooIntValue(v)
	if !ok || n <= 0 {
		return 0, false
	}
	if n < 100_000_000_000 {
		n *= 1000
	}
	return n, true
}

func rooIntValue(v any) (int64, bool) {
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
	case float32:
		return rooIntValue(float64(n))
	}
	return 0, false
}

func beforeSince(sess *contract.Session, sinceMillis int64) bool {
	if sinceMillis <= 0 || sess == nil {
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

// ── API conversation history ────────────────────────────────────────

func isExcludedAPIMessage(msg map[string]any) bool {
	if b, ok := msg["isSummary"].(bool); ok && b {
		return true
	}
	if b, ok := msg["isTruncationMarker"].(bool); ok && b {
		return true
	}
	if typ, ok := msg["type"].(string); ok && strings.EqualFold(strings.TrimSpace(typ), "reasoning") {
		return true
	}
	return false
}

func (p *taskParser) processAPI(messages []any) {
	for idx, raw := range messages {
		if idx >= maxMessages {
			p.countMessages(1)
			break
		}
		p.msgSeen++
		msg, ok := raw.(map[string]any)
		if !ok {
			p.diag.AddCount("malformed-api-message", 1, "Roo-family API history message skipped")
			continue
		}
		if isExcludedAPIMessage(msg) {
			continue
		}
		roleRaw, hasRole := msg["role"]
		role := ""
		if hasRole && roleRaw != nil {
			s, ok := roleRaw.(string)
			if !ok {
				p.diag.AddCount("malformed-api-message", 1, "Roo-family API message role skipped")
				continue
			}
			role = strings.ToLower(strings.TrimSpace(s))
		}
		msgMS, hasTS := rooMillis(msg["ts"])
		msgTS := p.endedTS
		if hasTS {
			msgTS = msToTS(msgMS)
		}
		switch role {
		case "user":
			p.sawContent = true
			p.processAPIUserContent(msg["content"], msgTS, msgMS, hasTS)
		case "assistant":
			p.sawContent = true
			p.processAPIAssistantContent(msg["content"], msgTS, msgMS, hasTS)
		default:
			// Unknown/system roles are skipped without scanning or emitting.
		}
	}
}

func (p *taskParser) processAPIUserContent(content any, msgTS string, msgMS int64, hasTS bool) {
	switch c := content.(type) {
	case string:
		if p.promptEligible {
			scanUserPromptText(c, p.prompts)
		}
	case []any:
		for _, raw := range c {
			switch block := raw.(type) {
			case string:
				if p.promptEligible {
					scanUserPromptText(block, p.prompts)
				}
			case map[string]any:
				typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
				switch typ {
				case "text":
					textRaw, exists := block["text"]
					if !exists || textRaw == nil {
						continue
					}
					text, ok := textRaw.(string)
					if !ok {
						p.diag.AddCount("malformed-api-message", 1, "Roo-family API text block skipped")
						continue
					}
					if p.promptEligible {
						scanUserPromptText(text, p.prompts)
					}
				case "tool_result":
					p.processToolResult(block, msgTS, msgMS, hasTS)
				case "image", "thinking", "redacted_thinking", "reasoning", "thoughtsignature":
					// Images and reasoning are never scanned or emitted.
				case "":
					if text, ok := block["text"].(string); ok && p.promptEligible {
						scanUserPromptText(text, p.prompts)
					}
				}
			}
		}
	case nil:
	default:
		p.diag.AddCount("malformed-api-message", 1, "Roo-family API user content skipped")
	}
}

func (p *taskParser) processAPIAssistantContent(content any, msgTS string, msgMS int64, hasTS bool) {
	switch c := content.(type) {
	case string:
		// Assistant text is never scanned or emitted.
	case []any:
		for _, raw := range c {
			block, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			typ := strings.ToLower(strings.TrimSpace(sources.Str(block, "type")))
			if typ != "tool_use" {
				continue
			}
			name, _ := block["name"].(string)
			name = strings.TrimSpace(name)
			if name == "" {
				p.diag.AddCount("malformed-api-message", 1, "Roo-family API tool_use without name skipped")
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
							p.diag.AddCount("malformed-api-message", 1, "Roo-family API tool input JSON skipped")
						}
					}
				default:
					p.diag.AddCount("malformed-api-message", 1, "Roo-family API tool input shape skipped")
				}
			}
			p.builder.addCall(id, name, args, msgTS, msgMS, hasTS)
		}
	case nil:
	default:
		p.diag.AddCount("malformed-api-message", 1, "Roo-family API assistant content skipped")
	}
}

func (p *taskParser) processToolResult(block map[string]any, msgTS string, msgMS int64, hasTS bool) {
	callID := firstNonEmpty(
		sources.Str(block, "tool_use_id"),
		sources.Str(block, "toolUseId"),
	)
	if callID == "" {
		p.diag.AddCount("malformed-api-message", 1, "Roo-family tool_result without tool_use_id skipped")
		return
	}
	isError := false
	if b, ok := block["is_error"].(bool); ok {
		isError = b
	} else if b, ok := block["isError"].(bool); ok {
		isError = b
	}
	content := rooFlattenText(block["content"])
	if p.promptEligible {
		scanApprovalFeedback(content, p.prompts)
	}
	p.builder.addResult(resultSpec{
		callID:  strings.TrimSpace(callID),
		isError: isError,
		content: content,
		tsMS:    msgMS,
		hasTS:   hasTS,
		ts:      msgTS,
	})
}

func rooFlattenText(v any) string {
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
				if s, ok := item["content"].(string); ok && strings.TrimSpace(s) != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if typ := strings.ToLower(strings.TrimSpace(sources.Str(x, "type"))); typ == "image" || (typ != "" && typ != "text") {
			return ""
		}
		if s, ok := x["text"].(string); ok {
			return s
		}
		if content, ok := x["content"]; ok {
			return rooFlattenText(content)
		}
	}
	return ""
}

// ── prompt gating ───────────────────────────────────────────────────

func stripEnvironmentDetails(text string) string {
	const openTag = "<environment_details>"
	const closeTag = "</environment_details>"
	for {
		start := strings.Index(text, openTag)
		if start < 0 {
			return text
		}
		relEnd := strings.Index(text[start:], closeTag)
		if relEnd < 0 {
			// Unterminated environment details block: do not scan its content.
			return text[:start]
		}
		end := start + relEnd + len(closeTag)
		text = text[:start] + text[end:]
	}
}

func unwrapUserMessages(text string) ([]string, bool) {
	const openTag = "<user_message>"
	const closeTag = "</user_message>"
	var segments []string
	found := false
	rest := text
	for {
		start := strings.Index(rest, openTag)
		if start < 0 {
			break
		}
		found = true
		rest = rest[start+len(openTag):]
		end := strings.Index(rest, closeTag)
		if end < 0 {
			if strings.TrimSpace(rest) != "" {
				segments = append(segments, rest)
			}
			break
		}
		segments = append(segments, rest[:end])
		rest = rest[end+len(closeTag):]
	}
	return segments, found
}

func extractWrappedUserMessages(text string) []string {
	segments, wrapped := unwrapUserMessages(text)
	if !wrapped {
		return nil
	}
	return segments
}

func isSyntheticToolResultText(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	return strings.HasPrefix(lower, "tool result:\n") || strings.HasPrefix(lower, "tool result:\r\n")
}

func scanUserPromptText(text string, prompts *sources.PromptScanner) {
	if prompts == nil || strings.TrimSpace(text) == "" {
		return
	}
	cleaned := strings.TrimSpace(stripEnvironmentDetails(text))
	if cleaned == "" || isSyntheticToolResultText(cleaned) {
		return
	}
	segments, wrapped := unwrapUserMessages(cleaned)
	if !wrapped {
		segments = []string{cleaned}
	}
	for _, segment := range segments {
		segment = strings.TrimSpace(segment)
		if segment == "" || isSyntheticToolResultText(segment) {
			continue
		}
		prompts.ScanText(segment)
	}
}

func scanApprovalFeedback(content string, prompts *sources.PromptScanner) {
	if prompts == nil {
		return
	}
	s := strings.TrimSpace(content)
	for i := 0; i < maxLeadingJSONObjs && strings.HasPrefix(s, "{"); i++ {
		dec := json.NewDecoder(strings.NewReader(s))
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return
		}
		status := ""
		if v, ok := obj["status"].(string); ok {
			status = strings.ToLower(strings.TrimSpace(v))
		}
		if feedback, ok := obj["feedback"].(string); ok &&
			(status == "approved" || status == "denied") && strings.TrimSpace(feedback) != "" {
			prompts.ScanText(feedback)
		}
		offset := dec.InputOffset()
		if offset <= 0 || int(offset) >= len(s) {
			return
		}
		s = strings.TrimSpace(s[offset:])
	}
}

// ── UI fallback, prompts, and usage ─────────────────────────────────

func uiStringField(m map[string]any, key string) (string, bool) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return "", true
	}
	s, ok := raw.(string)
	if !ok {
		return "", false
	}
	return s, true
}

func (p *taskParser) processUI(messages []any, apiUsable bool, uiPath string) ([]*rooUsageEntry, string) {
	allowFallbackActions := p.builder.toolCalls == 0
	if allowFallbackActions && uiPath != "" {
		p.builder.sourcePath = uiPath
	}
	var usageEntries []*rooUsageEntry
	var usageStack []*rooUsageEntry
	lastProvider := ""
	uiFirstTextSeen := false
	for idx, raw := range messages {
		if idx >= maxMessages {
			p.countMessages(1)
			break
		}
		p.msgSeen++
		msg, ok := raw.(map[string]any)
		if !ok {
			p.diag.AddCount("malformed-ui-message", 1, "Roo-family UI message skipped")
			continue
		}
		typ, okType := uiStringField(msg, "type")
		say, okSay := uiStringField(msg, "say")
		ask, okAsk := uiStringField(msg, "ask")
		text, okText := uiStringField(msg, "text")
		if !okType || !okSay || !okAsk || !okText {
			p.diag.AddCount("malformed-ui-message", 1, "Roo-family UI message fields skipped")
		}
		msgMS, hasTS := int64(0), false
		if rawTS, exists := msg["ts"]; exists && rawTS != nil {
			if ms, valid := rooMillis(rawTS); valid {
				msgMS, hasTS = ms, true
			} else {
				p.diag.AddCount("malformed-ui-message", 1, "Roo-family UI message timestamp skipped")
			}
		}
		partial := false
		if v, ok := msg["partial"].(bool); ok {
			partial = v
		}
		p.sawContent = true
		kind := strings.ToLower(strings.TrimSpace(typ))
		sayLower := strings.ToLower(strings.TrimSpace(say))
		askLower := strings.ToLower(strings.TrimSpace(ask))
		if p.promptEligible {
			if kind == "say" && sayLower == "user_feedback" && text != "" {
				p.prompts.ScanText(text)
			}
			if !partial && kind == "say" && sayLower == "text" && !apiUsable && !uiFirstTextSeen {
				uiFirstTextSeen = true
				if text != "" {
					p.prompts.ScanText(text)
				}
			}
		}
		if partial {
			continue
		}
		msgTS := p.endedTS
		if hasTS {
			msgTS = msToTS(msgMS)
		}
		if kind == "say" && (sayLower == "api_req_started" || sayLower == "api_req_finished") {
			fields := parseRooUsageFields(msg, p.diag)
			if fields.provider != "" {
				lastProvider = fields.provider
			}
			if sayLower == "api_req_started" {
				entry := &rooUsageEntry{fields: fields, tsMS: msgMS, hasTS: hasTS, msgIndex: idx}
				usageEntries = append(usageEntries, entry)
				usageStack = append(usageStack, entry)
			} else if len(usageStack) > 0 {
				entry := usageStack[len(usageStack)-1]
				usageStack = usageStack[:len(usageStack)-1]
				entry.merge(fields)
				if hasTS && !entry.hasTS {
					entry.tsMS = msgMS
					entry.hasTS = true
				}
			} else {
				usageEntries = append(usageEntries, &rooUsageEntry{
					fields: fields, tsMS: msgMS, hasTS: hasTS, msgIndex: idx,
				})
			}
			continue
		}
		if !allowFallbackActions {
			continue
		}
		switch {
		case kind == "ask" && askLower == "command", kind == "say" && sayLower == "command":
			command := strings.TrimSpace(text)
			if command != "" {
				p.builder.addCall("", "execute_command", map[string]any{"command": command}, msgTS, msgMS, false)
			}
		case (kind == "ask" && askLower == "tool"), (kind == "say" && sayLower == "tool"):
			p.processUIToolMessage(text, msgTS, msgMS)
		case kind == "ask" && askLower == "use_mcp_server":
			p.processUIMCPMessage(text, msgTS, msgMS)
		}
	}
	return usageEntries, lastProvider
}

func parseRooUsageFields(msg map[string]any, diag *sources.Diagnostics) rooUsageFields {
	var fields rooUsageFields
	var textMap map[string]any
	if raw, ok := msg["text"]; ok && raw != nil {
		s, ok := raw.(string)
		if !ok {
			diag.AddCount("malformed-task-usage", 1, "Roo-family usage text shape skipped")
		} else if strings.TrimSpace(s) != "" {
			var parsed any
			if err := json.Unmarshal([]byte(s), &parsed); err != nil {
				diag.AddCount("malformed-task-usage", 1, "Roo-family usage JSON skipped")
			} else if obj, ok := parsed.(map[string]any); ok {
				textMap = obj
			} else {
				diag.AddCount("malformed-task-usage", 1, "Roo-family usage JSON shape skipped")
			}
		}
	}
	readField := func(m map[string]any, key string) (int64, bool) {
		raw, ok := m[key]
		if !ok || raw == nil {
			return 0, false
		}
		n, ok := rooIntValue(raw)
		if !ok || n < 0 {
			diag.AddCount("malformed-task-usage", 1, "Roo-family usage token field skipped")
			return 0, false
		}
		return n, true
	}
	setField := func(dst *int64, flag *bool, key string) {
		if textMap != nil {
			if n, ok := readField(textMap, key); ok {
				*dst = n
				*flag = true
				return
			}
		}
		if n, ok := readField(msg, key); ok {
			*dst = n
			*flag = true
		}
	}
	setField(&fields.tokensIn, &fields.hasIn, "tokensIn")
	setField(&fields.tokensOut, &fields.hasOut, "tokensOut")
	setField(&fields.cacheWrites, &fields.hasCW, "cacheWrites")
	setField(&fields.cacheReads, &fields.hasCR, "cacheReads")
	if textMap != nil {
		if raw, ok := textMap["apiProtocol"]; ok && raw != nil {
			s, ok := raw.(string)
			if !ok {
				diag.AddCount("malformed-task-usage", 1, "Roo-family usage apiProtocol skipped")
			} else if s = strings.TrimSpace(s); s != "" {
				fields.provider = s
			}
		}
	}
	if fields.provider == "" {
		if raw, ok := msg["apiProtocol"]; ok && raw != nil {
			if s, ok := raw.(string); ok {
				fields.provider = strings.TrimSpace(s)
			}
		}
	}
	return fields
}

type rooUsageFields struct {
	tokensIn    int64
	tokensOut   int64
	cacheWrites int64
	cacheReads  int64
	hasIn       bool
	hasOut      bool
	hasCW       bool
	hasCR       bool
	provider    string
}

func (f rooUsageFields) hasUsage() bool {
	return f.tokensIn > 0 || f.tokensOut > 0 || f.cacheWrites > 0 || f.cacheReads > 0
}

type rooUsageEntry struct {
	fields   rooUsageFields
	tsMS     int64
	hasTS    bool
	msgIndex int
}

func (e *rooUsageEntry) merge(other rooUsageFields) {
	if other.hasIn {
		e.fields.tokensIn = other.tokensIn
		e.fields.hasIn = true
	}
	if other.hasOut {
		e.fields.tokensOut = other.tokensOut
		e.fields.hasOut = true
	}
	if other.hasCW {
		e.fields.cacheWrites = other.cacheWrites
		e.fields.hasCW = true
	}
	if other.hasCR {
		e.fields.cacheReads = other.cacheReads
		e.fields.hasCR = true
	}
	if other.provider != "" {
		e.fields.provider = other.provider
	}
}

func (p *taskParser) buildUsageTurns(entries []*rooUsageEntry) []contract.Turn {
	var turns []contract.Turn
	for _, entry := range entries {
		fields := entry.fields
		if !fields.hasUsage() {
			continue
		}
		if len(turns) >= maxTurns {
			if !p.turnLimitDiag {
				p.turnLimitDiag = true
				p.diag.AddCount("parse-limit-reached", 1, "additional Roo-family usage turns skipped")
			}
			continue
		}
		ts := p.endedTS
		if entry.hasTS {
			ts = msToTS(entry.tsMS)
		}
		fresh := fields.tokensIn - fields.cacheWrites - fields.cacheReads
		if fresh < 0 {
			fresh = 0
		}
		turn := contract.Turn{
			TurnID:           redact.Cap(p.taskID+":req:"+strconv.Itoa(entry.msgIndex), 200),
			TS:               ts,
			ModelProvider:    redact.Cap(redact.Text(strings.ToLower(strings.TrimSpace(fields.provider))), 200),
			InputTokens:      fresh,
			OutputTokens:     fields.tokensOut,
			CacheReadTokens:  fields.cacheReads,
			CacheWriteTokens: fields.cacheWrites,
		}
		turns = append(turns, turn)
	}
	return turns
}

func (p *taskParser) processUIToolMessage(text, msgTS string, msgMS int64) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err != nil || obj == nil {
		p.diag.AddCount("malformed-ui-message", 1, "Roo-family UI tool JSON skipped")
		return
	}
	rawTool := strings.TrimSpace(sources.Str(obj, "tool"))
	if rawTool == "" {
		p.diag.AddCount("malformed-ui-message", 1, "Roo-family UI tool message missing tool")
		return
	}
	name, args := rooUIToolMapping(rawTool, obj)
	if name == "" {
		return
	}
	p.builder.addCall("", name, args, msgTS, msgMS, false)
}

func rooUIToolMapping(rawTool string, obj map[string]any) (string, map[string]any) {
	switch strings.ToLower(strings.TrimSpace(rawTool)) {
	case "readfile":
		return "read_file", map[string]any{"path": rooReadFileInput(obj)}
	case "newfilecreated":
		return "write_to_file", map[string]any{"path": rooUIString(obj, "path", "file_path")}
	case "editedexistingfile":
		return "write_to_file", map[string]any{"path": rooUIString(obj, "path", "file_path")}
	case "applieddiff":
		return "apply_diff", map[string]any{"path": rooUIString(obj, "path", "file_path")}
	case "searchfiles":
		return "search_files", map[string]any{"regex": rooUIString(obj, "regex", "query", "path", "filePattern")}
	case "listfilestoplevel", "listfilesrecursive":
		return "list_files", map[string]any{"path": rooUIString(obj, "path")}
	case "codebasesearch":
		return "codebase_search", map[string]any{"query": rooUIString(obj, "query", "path")}
	case "newtask":
		return "new_task", map[string]any{"mode": rooUIString(obj, "mode")}
	case "updatetodolist":
		return "update_todo_list", map[string]any{"todos": obj["todos"]}
	case "finishtask":
		return "attempt_completion", nil
	case "switchmode":
		return "switch_mode", map[string]any{"mode_slug": rooUIString(obj, "mode_slug", "mode")}
	case "usemcptool":
		return "use_mcp_tool", map[string]any{
			"server_name": rooUIString(obj, "serverName", "server_name"),
			"tool_name":   rooUIString(obj, "toolName", "tool_name"),
		}
	case "accessmcpresource":
		return "access_mcp_resource", map[string]any{
			"server_name": rooUIString(obj, "serverName", "server_name"),
			"uri":         rooUIString(obj, "uri"),
		}
	case "executecommand":
		return "execute_command", map[string]any{"command": rooUIString(obj, "command")}
	default:
		lower := strings.ToLower(strings.TrimSpace(rawTool))
		if isKnownRooTool(lower) {
			return lower, obj
		}
		return "", nil
	}
}

func rooUIString(obj map[string]any, keys ...string) string {
	for _, key := range keys {
		if s, ok := obj[key].(string); ok {
			if strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

func (p *taskParser) processUIMCPMessage(text, msgTS string, msgMS int64) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err != nil || obj == nil {
		p.diag.AddCount("malformed-ui-message", 1, "Roo-family UI MCP JSON skipped")
		return
	}
	typ := strings.ToLower(strings.TrimSpace(sources.Str(obj, "type")))
	name := ""
	switch typ {
	case "use_mcp_tool":
		name = "use_mcp_tool"
	case "access_mcp_resource":
		name = "access_mcp_resource"
	case "":
		if rooUIString(obj, "toolName", "tool_name") != "" || obj["arguments"] != nil {
			name = "use_mcp_tool"
		} else if rooUIString(obj, "uri") != "" {
			name = "access_mcp_resource"
		}
	}
	if name == "" {
		p.diag.AddCount("malformed-ui-message", 1, "Roo-family UI MCP message shape skipped")
		return
	}
	args := map[string]any{"server_name": rooUIString(obj, "serverName", "server_name")}
	if name == "use_mcp_tool" {
		args["tool_name"] = rooUIString(obj, "toolName", "tool_name")
	} else {
		args["uri"] = rooUIString(obj, "uri")
	}
	p.builder.addCall("", name, args, msgTS, msgMS, false)
}

// ── tool classification, inputs, and result pairing ─────────────────

type callMeta struct {
	tool   string
	kind   string
	class  string
	callID string
	tsMS   int64
	hasTS  bool
}

type resultSpec struct {
	callID  string
	isError bool
	content string
	tsMS    int64
	hasTS   bool
	ts      string
}

type actionBuilder struct {
	sessionID      string
	sourcePath     string
	subAgentID     string
	diag           *sources.Diagnostics
	prompts        *sources.PromptScanner
	promptEligible bool
	actions        []contract.ActionEvent
	calls          map[string]callMeta
	pending        map[string]resultSpec
	resultSeen     map[string]bool
	seq            int
	syntheticID    int
	toolCalls      int
	limitDiag      bool
}

func newActionBuilder(sessionID, sourcePath, subAgentID string, diag *sources.Diagnostics, prompts *sources.PromptScanner, promptEligible bool) *actionBuilder {
	return &actionBuilder{
		sessionID:      sessionID,
		sourcePath:     sourcePath,
		subAgentID:     subAgentID,
		diag:           diag,
		prompts:        prompts,
		promptEligible: promptEligible,
		calls:          map[string]callMeta{},
		pending:        map[string]resultSpec{},
		resultSeen:     map[string]bool{},
	}
}

func (b *actionBuilder) sourceRef() *contract.SourceRef {
	if b.sourcePath == "" {
		return nil
	}
	return &contract.SourceRef{SourcePath: redact.Cap(b.sourcePath, 1024)}
}

func (b *actionBuilder) canEmit() bool {
	if len(b.actions) < maxActions {
		return true
	}
	if !b.limitDiag {
		b.limitDiag = true
		b.diag.AddCount("parse-limit-reached", 1, "additional Roo-family actions skipped")
	}
	return false
}

func (b *actionBuilder) addCall(id, name string, args map[string]any, ts string, tsMS int64, hasTS bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	callID := strings.TrimSpace(id)
	if callID == "" {
		b.syntheticID++
		callID = "roofamily:call:" + strconv.Itoa(b.syntheticID)
	}
	key := strings.ToLower(callID)
	if _, exists := b.calls[key]; exists {
		return
	}
	b.toolCalls++
	normalized := rooNormalizeToolName(name)
	input := rooActionInput(name, args)
	kind, class, redactedInput, signals := sources.Classify(normalized, input)
	toolName := redact.Cap(redact.Text(name), 200)
	capCallID := redact.Cap(redact.Text(callID), 200)
	meta := callMeta{
		tool: toolName, kind: kind, class: class, callID: capCallID,
		tsMS: tsMS, hasTS: hasTS,
	}
	b.calls[key] = meta
	if b.canEmit() {
		action := contract.ActionEvent{
			EventID:     sources.EventID(b.sessionID, "task", b.seq),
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
			action.SubAgentID = b.subAgentID
		}
		if kind == "fetch" {
			action.TargetHost = sources.TargetHost(redactedInput)
		}
		if kind == "read" || kind == "edit" || kind == "write" {
			action.TargetPath = sources.TargetPath(redactedInput)
		}
		b.actions = append(b.actions, action)
		b.seq++
	}
	if pending, ok := b.pending[key]; ok {
		delete(b.pending, key)
		b.emitResult(key, meta, pending)
	}
}

func (b *actionBuilder) addResult(spec resultSpec) {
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

func (b *actionBuilder) emitResult(key string, meta callMeta, spec resultSpec) {
	if b.resultSeen[key] {
		return
	}
	b.resultSeen[key] = true
	if b.promptEligible && b.prompts != nil && rooResultCarriesUserMessage(meta.tool) {
		for _, inner := range extractWrappedUserMessages(spec.content) {
			if text := strings.TrimSpace(inner); text != "" {
				b.prompts.ScanText(text)
			}
		}
	}
	if !b.canEmit() {
		return
	}
	eventType := "tool.result"
	if meta.kind == "bash" {
		eventType = "command.result"
	}
	result := contract.ActionEvent{
		EventID:    sources.EventID(b.sessionID, "task", b.seq),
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
		result.SubAgentID = b.subAgentID
	}
	if exit := rooResultExit(meta.kind, spec); exit != nil {
		v := *exit
		result.ExitCode = &v
	}
	if meta.hasTS && spec.hasTS {
		if ms := spec.tsMS - meta.tsMS; ms > 0 && ms <= maxDurationMS {
			v := ms
			result.DurationMS = &v
		}
	}
	b.actions = append(b.actions, result)
	b.seq++
}

func rooResultCarriesUserMessage(toolName string) bool {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	return lower == "ask_followup_question" || lower == "execute_command"
}

func rooNormalizeToolName(name string) string {
	raw := strings.TrimSpace(name)
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "mcp__") {
		return raw
	}
	if strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(lower, "mcp:") {
		rest := raw
		if strings.HasPrefix(lower, "mcp:") {
			rest = raw[4:]
		} else {
			rest = raw
		}
		rest = strings.ReplaceAll(rest, ":", "__")
		return "mcp__" + rest
	}
	switch lower {
	case "execute_command", "bash", "shell", "terminal":
		return "Bash"
	case "read_file":
		return "Read"
	case "write_to_file", "write_file":
		return "Write"
	case "apply_diff", "edit", "edit_file", "search_replace", "search_and_replace", "apply_patch":
		return "Edit"
	case "search_files", "codebase_search":
		return "Grep"
	case "list_files":
		return "Glob"
	case "use_mcp_tool", "access_mcp_resource":
		return "mcp__" + raw
	default:
		return raw
	}
}

func isKnownRooTool(lower string) bool {
	switch lower {
	case "execute_command", "read_file", "write_to_file", "write_file", "apply_diff",
		"edit", "edit_file", "search_replace", "search_and_replace", "apply_patch",
		"search_files", "codebase_search", "list_files", "use_mcp_tool",
		"access_mcp_resource", "ask_followup_question", "new_task", "switch_mode",
		"read_command_output", "run_slash_command", "skill", "generate_image",
		"update_todo_list", "attempt_completion":
		return true
	}
	return false
}

var safeMapInputKeys = []string{
	"command", "cmd", "path", "file_path", "filePath", "url", "uri", "query",
	"pattern", "question", "description", "title", "name", "id", "mode",
	"mode_slug", "server_name", "tool_name", "artifact_id", "skill", "regex", "cwd",
}

func rooActionInput(rawName string, args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	get := func(keys ...string) string {
		for _, key := range keys {
			if s := rooScalarString(args[key]); s != "" {
				return s
			}
		}
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(rawName)) {
	case "execute_command", "executecommand":
		return get("command", "cmd")
	case "read_file", "readfile":
		return rooReadFileInput(args)
	case "write_to_file", "write_file", "newfilecreated", "editedexistingfile":
		return get("path", "file_path")
	case "apply_diff", "applieddiff", "edit", "edit_file", "search_replace", "search_and_replace":
		return get("path", "file_path")
	case "apply_patch":
		patch, _ := args["patch"].(string)
		return rooApplyPatchPath(patch)
	case "search_files", "searchfiles":
		return get("regex", "query", "pattern", "path", "file_pattern")
	case "codebase_search", "codebasesearch":
		return get("query", "search", "path")
	case "list_files", "listfilestoplevel", "listfilesrecursive":
		return get("path", "dir", "directory")
	case "use_mcp_tool", "usemcptool":
		return rooMCPInput(get("server_name", "serverName"), get("tool_name", "toolName"))
	case "access_mcp_resource", "accessmcpresource":
		return rooMCPInput(get("server_name", "serverName"), get("uri"))
	case "ask_followup_question":
		return get("question")
	case "new_task", "newtask":
		return get("mode")
	case "switch_mode", "switchmode":
		return get("mode_slug", "mode")
	case "read_command_output":
		return get("artifact_id", "search")
	case "run_slash_command":
		return get("command")
	case "skill":
		return get("skill", "name")
	case "generate_image":
		return get("path", "file_path")
	case "update_todo_list", "updatetodolist":
		return rooScalarList(args["todos"])
	case "attempt_completion", "finishtask":
		return get("result")
	default:
		return rooSafeScalarMapInput(args)
	}
}

func rooReadFileInput(args map[string]any) string {
	if path := firstScalar(args, "path", "file_path"); path != "" {
		return path
	}
	for _, key := range []string{"files", "batchFiles"} {
		raw, ok := args[key]
		if !ok || raw == nil {
			continue
		}
		var paths []string
		switch list := raw.(type) {
		case string:
			if strings.TrimSpace(list) != "" {
				paths = append(paths, strings.TrimSpace(list))
			}
		case []any:
			for _, item := range list {
				switch entry := item.(type) {
				case string:
					if strings.TrimSpace(entry) != "" {
						paths = append(paths, strings.TrimSpace(entry))
					}
				case map[string]any:
					if s := rooUIString(entry, "path", "file_path"); s != "" {
						paths = append(paths, s)
					}
				}
			}
		}
		if len(paths) > 0 {
			return strings.Join(paths, ", ")
		}
	}
	return ""
}

func rooMCPInput(server, value string) string {
	server = strings.TrimSpace(server)
	value = strings.TrimSpace(value)
	switch {
	case server != "" && value != "":
		return server + "/" + value
	case value != "":
		return value
	default:
		return server
	}
}

func rooSafeScalarMapInput(args map[string]any) string {
	for _, key := range safeMapInputKeys {
		if s := rooScalarString(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func rooApplyPatchPath(patch string) string {
	if patch == "" {
		return ""
	}
	markers := []string{"*** Add File: ", "*** Delete File: ", "*** Update File: "}
	for _, rawLine := range strings.Split(patch, "\n") {
		line := strings.TrimSpace(rawLine)
		for _, marker := range markers {
			if !strings.HasPrefix(line, marker) {
				continue
			}
			if path := strings.TrimSpace(strings.TrimPrefix(line, marker)); path != "" {
				return path
			}
		}
	}
	return ""
}

func rooScalarString(v any) string {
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

func firstScalar(args map[string]any, keys ...string) string {
	for _, key := range keys {
		if s := rooScalarString(args[key]); s != "" {
			return s
		}
	}
	return ""
}

func rooScalarList(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case []any:
		var parts []string
		for _, item := range x {
			switch entry := item.(type) {
			case string:
				if s := strings.TrimSpace(entry); s != "" {
					parts = append(parts, s)
				}
			case map[string]any:
				if s := rooUIString(entry, "content", "text", "title"); s != "" {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "; ")
	default:
		return rooScalarString(v)
	}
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

// ── terminal result outcomes ────────────────────────────────────────

func rooResultExit(kind string, spec resultSpec) *int {
	lower := strings.ToLower(spec.content)
	status := rooResultStatus(spec.content)
	resultError := spec.isError ||
		(status == "error" || status == "denied") ||
		(kind == "bash" && strings.Contains(lower, "command execution was not successful"))
	if kind == "bash" {
		if code, ok := rooLastExitCode(spec.content); ok {
			v := code
			return &v
		}
		if rooIsNoExitAcknowledgement(lower) {
			return nil
		}
		if resultError {
			v := 1
			return &v
		}
		v := 0
		return &v
	}
	if resultError {
		v := 1
		return &v
	}
	return nil
}

func rooResultStatus(content string) string {
	s := strings.TrimSpace(content)
	for i := 0; i < maxLeadingJSONObjs && strings.HasPrefix(s, "{"); i++ {
		dec := json.NewDecoder(strings.NewReader(s))
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return ""
		}
		if v, ok := obj["status"].(string); ok {
			st := strings.ToLower(strings.TrimSpace(v))
			if st != "" && st != "approved" {
				return st
			}
		}
		offset := dec.InputOffset()
		if offset <= 0 || int(offset) >= len(s) {
			return ""
		}
		s = strings.TrimSpace(s[offset:])
	}
	return ""
}

func rooLastExitCode(text string) (int, bool) {
	if text == "" {
		return 0, false
	}
	matches := rooExitCodeRe.FindAllStringSubmatch(text, -1)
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

func rooIsNoExitAcknowledgement(lower string) bool {
	for _, marker := range []string{
		"command is still running",
		"still running in terminal",
		"you will be updated on the terminal status",
		"terminated after exceeding",
		"timed out",
		"timeout",
		"process terminated by signal",
		"terminated by signal",
		"<undefined, notify user>",
		"exit code is undefined",
		"exitdetails == undefined",
		"<vsce exit code is undefined",
		"command cancelled",
		"command canceled",
		"user stopped this command",
		"terminated unexpectedly",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
